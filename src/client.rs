use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::process::Command;

use crate::config::Config;
use crate::error::Error;
use crate::protocol::{read_message, write_message, CacheStats, Request, Response};
use crate::spawn::ensure_daemon_running;

/// How long to wait for the daemon to answer a request. A healthy daemon
/// answers within a few milliseconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Client {
    config: Config,
    /// Set once the cache has failed during this command, so later reads go
    /// straight to `op` instead of waiting on the daemon again.
    cache_unavailable: AtomicBool,
}

impl Client {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            cache_unavailable: AtomicBool::new(false),
        }
    }

    async fn connect(&self) -> Result<UnixStream, Error> {
        UnixStream::connect(&self.config.socket_path)
            .await
            .map_err(Error::ConnectionFailed)
    }

    async fn send_request(&self, request: Request) -> Result<Response, Error> {
        let exchange = async {
            let mut stream = self.connect().await?;
            write_message(&mut stream, &request).await?;
            let response: Response = read_message(&mut stream).await?;
            Ok::<_, Error>(response)
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                Error::ConnectionFailed(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "daemon did not respond within {}s",
                        REQUEST_TIMEOUT.as_secs()
                    ),
                ))
            })?
    }

    /// Resolve the effective account: explicit flag wins, then OP_ACCOUNT env var.
    fn effective_account(explicit: Option<&str>) -> Option<String> {
        if let Some(acct) = explicit {
            return Some(acct.to_string());
        }
        std::env::var("OP_ACCOUNT").ok().filter(|v| !v.is_empty())
    }

    /// Hash the reference (and optional account) for use as cache key
    fn cache_key(reference: &str, account: Option<&str>) -> String {
        let input = match account {
            Some(acct) => format!("{}\0{}", acct, reference),
            None => reference.to_string(),
        };
        let hash = blake3::hash(input.as_bytes());
        hash.to_hex().to_string()
    }

    /// Read a secret, using cache if available
    pub async fn read(&self, reference: &str, account: Option<&str>) -> Result<String, Error> {
        // Validate reference format
        if !reference.starts_with("op://") {
            return Err(Error::InvalidReference(format!(
                "reference must start with 'op://': {}",
                reference
            )));
        }

        let effective = Self::effective_account(account);
        let key = Self::cache_key(reference, effective.as_deref());

        self.read_through_cache(reference, key, effective.as_deref())
            .await
    }

    /// Look `key` up in the cache, running `op read` and storing the result
    /// on a miss. If the cache can't be used, run `op read` directly instead,
    /// so a broken cache never breaks a read.
    async fn read_through_cache(
        &self,
        reference: &str,
        key: String,
        account: Option<&str>,
    ) -> Result<String, Error> {
        if !self.cache_unavailable.load(Ordering::Relaxed) {
            match self.cache_get(&key).await {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {
                    let value = self.execute_op_read(reference, account).await?;

                    // A failure to store the value doesn't affect this read.
                    let _ = self
                        .send_request(Request::Set {
                            key,
                            value: value.clone(),
                        })
                        .await;

                    return Ok(value);
                }
                // Only errors that mean the daemon can't be started or
                // reached fall back to `op`. Any other error is returned, so
                // a new kind of error fails closed.
                Err(
                    e @ (Error::ConnectionFailed(_)
                    | Error::SpawnFailed(_)
                    | Error::DaemonStartTimeout
                    | Error::Protocol(_)),
                ) => {
                    if !self.cache_unavailable.swap(true, Ordering::Relaxed) {
                        eprintln!(
                            "op-cache: cache unavailable, reading from op directly: {}",
                            e
                        );
                    }
                }
                Err(e) => return Err(e),
            }
        }

        self.execute_op_read(reference, account).await
    }

    /// Start the daemon if needed and look `key` up in the cache.
    async fn cache_get(&self, key: &str) -> Result<Option<String>, Error> {
        ensure_daemon_running(&self.config)?;

        let response = self
            .send_request(Request::Get {
                key: key.to_string(),
            })
            .await?;

        match response {
            Response::Hit { value } => Ok(Some(value)),
            Response::Miss => Ok(None),
            _ => Err(Error::Protocol("unexpected response".to_string())),
        }
    }

    /// Execute op read command
    async fn execute_op_read(
        &self,
        reference: &str,
        account: Option<&str>,
    ) -> Result<String, Error> {
        let timeout = Duration::from_secs(self.config.op_timeout_seconds);
        let mut cmd = Command::new(&self.config.op_path);
        cmd.arg("read").arg(reference);
        if let Some(acct) = account {
            cmd.arg("--account").arg(acct);
        }
        let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| {
            Error::OpFailed(format!(
                "op read timed out after {}s for {}",
                self.config.op_timeout_seconds, reference
            ))
        })?
        .map_err(|e| Error::OpFailed(format!("failed to execute op: {}", e)))?;

        if output.status.success() {
            let value = String::from_utf8_lossy(&output.stdout)
                .trim_end()
                .to_string();
            Ok(value)
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(Error::OpFailed(stderr.trim().to_string()))
        }
    }

    /// Get cache statistics
    pub async fn stats(&self) -> Result<CacheStats, Error> {
        ensure_daemon_running(&self.config)?;

        let response = self.send_request(Request::GetStats).await?;
        match response {
            Response::Stats(stats) => Ok(stats),
            _ => Err(Error::Protocol("unexpected response".to_string())),
        }
    }

    /// Clear the cache
    pub async fn clear(&self) -> Result<(), Error> {
        ensure_daemon_running(&self.config)?;

        let response = self.send_request(Request::ClearCache).await?;
        match response {
            Response::CacheCleared => Ok(()),
            _ => Err(Error::Protocol("unexpected response".to_string())),
        }
    }

    /// Stop the daemon
    pub async fn stop(&self) -> Result<(), Error> {
        let response = self.send_request(Request::Shutdown).await?;
        match response {
            Response::ShuttingDown => Ok(()),
            _ => Err(Error::Protocol("unexpected response".to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    use super::*;

    #[test]
    fn cache_key_without_account() {
        let key = Client::cache_key("op://vault/item/field", None);
        let expected = blake3::hash(b"op://vault/item/field").to_hex().to_string();
        assert_eq!(key, expected);
    }

    #[test]
    fn cache_key_with_account() {
        let key = Client::cache_key("op://vault/item/field", Some("my.1password.com"));
        let expected = blake3::hash(b"my.1password.com\0op://vault/item/field")
            .to_hex()
            .to_string();
        assert_eq!(key, expected);
    }

    #[test]
    fn cache_key_different_accounts_differ() {
        let key_a = Client::cache_key("op://vault/item/field", Some("a.1password.com"));
        let key_b = Client::cache_key("op://vault/item/field", Some("b.1password.com"));
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn cache_key_account_vs_none_differ() {
        let with = Client::cache_key("op://vault/item/field", Some("my.1password.com"));
        let without = Client::cache_key("op://vault/item/field", None);
        assert_ne!(with, without);
    }

    #[test]
    fn effective_account_explicit_wins() {
        std::env::set_var("OP_ACCOUNT", "env.1password.com");
        let result = Client::effective_account(Some("explicit.1password.com"));
        std::env::remove_var("OP_ACCOUNT");
        assert_eq!(result.as_deref(), Some("explicit.1password.com"));
    }

    #[test]
    fn effective_account_falls_back_to_env() {
        std::env::set_var("OP_ACCOUNT", "env.1password.com");
        let result = Client::effective_account(None);
        std::env::remove_var("OP_ACCOUNT");
        assert_eq!(result.as_deref(), Some("env.1password.com"));
    }

    #[test]
    fn effective_account_none_when_unset() {
        std::env::remove_var("OP_ACCOUNT");
        let result = Client::effective_account(None);
        assert_eq!(result, None);
    }

    #[test]
    fn effective_account_ignores_empty_env() {
        std::env::set_var("OP_ACCOUNT", "");
        let result = Client::effective_account(None);
        std::env::remove_var("OP_ACCOUNT");
        assert_eq!(result, None);
    }

    const REFERENCE: &str = "op://vault/item/field";

    /// What `read` returns when `op_path` is `echo`.
    const ECHOED: &str = "read op://vault/item/field";

    /// A client whose daemon socket is in `dir` and whose pid file names this
    /// test process, so `ensure_daemon_running` never spawns a daemon.
    fn test_client(dir: &tempfile::TempDir, op_path: &str) -> Client {
        let config = Config {
            socket_path: dir.path().join("op-cache.sock"),
            op_path: op_path.to_string(),
            ..Config::default()
        };
        std::fs::write(config.pid_path(), std::process::id().to_string()).unwrap();
        Client::new(config)
    }

    #[tokio::test]
    async fn read_falls_back_when_daemon_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let client = test_client(&dir, "echo");

        let value = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await
            .unwrap();
        assert_eq!(value, ECHOED);
    }

    #[tokio::test]
    async fn read_falls_back_when_daemon_does_not_reply() {
        let dir = tempfile::tempdir().unwrap();
        let client = test_client(&dir, "echo");
        let listener = tokio::net::UnixListener::bind(&client.config.socket_path).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                // Hold the connection open without ever answering.
                open.push(stream);
            }
        });

        for _ in 0..2 {
            let value = client
                .read_through_cache(REFERENCE, "key".to_string(), None)
                .await
                .unwrap();
            assert_eq!(value, ECHOED);
        }
        // The second read went straight to `op`.
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn read_reports_op_failure_after_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let client = test_client(&dir, "false");

        let result = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await;
        assert!(matches!(result, Err(Error::OpFailed(_))));
    }

    #[tokio::test]
    async fn read_uses_cache_hit() {
        let dir = tempfile::tempdir().unwrap();
        // `op` fails if it runs, so a value can only have come from the cache.
        let client = test_client(&dir, "false");
        let listener = tokio::net::UnixListener::bind(&client.config.socket_path).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _: Request = read_message(&mut stream).await.unwrap();
            let hit = Response::Hit {
                value: "cached".to_string(),
            };
            write_message(&mut stream, &hit).await.unwrap();
        });

        let value = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await
            .unwrap();
        assert_eq!(value, "cached");
    }
}
