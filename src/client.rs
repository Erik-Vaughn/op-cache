use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::error::Error;
use crate::fsutil;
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
        fsutil::validate_private_dir(self.config.socket_dir())?;
        let stream = UnixStream::connect(&self.config.socket_path)
            .await
            .map_err(Error::ConnectionFailed)?;
        // Check who is listening before any secret is sent to them.
        fsutil::verify_peer(&stream)?;
        Ok(stream)
    }

    async fn send_request(&self, request: Request) -> Result<Response, Error> {
        let exchange = async {
            let mut stream = self.connect().await?;
            write_message(&mut stream, &request)
                .await
                .map_err(Error::RequestFailed)?;
            let response: Response = read_message(&mut stream)
                .await
                .map_err(Error::RequestFailed)?;
            Ok::<_, Error>(response)
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                Error::RequestFailed(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "daemon did not respond within {}s",
                        REQUEST_TIMEOUT.as_secs()
                    ),
                ))
            })?
    }

    /// The account to use given the `--account` flag and the value of
    /// `OP_ACCOUNT`. Taking the value as an argument lets tests check this
    /// without changing the process environment, which all test threads share.
    fn resolve_account(explicit: Option<&str>, env_account: Option<OsString>) -> Option<OsString> {
        if let Some(acct) = explicit {
            return Some(acct.into());
        }
        env_account.filter(|v| !v.is_empty())
    }

    /// Hash the reference and the identity for use as the cache key. Each
    /// field is written as a presence byte followed, when set, by its length
    /// and its bytes, so different combinations of fields never produce the
    /// same input. Values are hashed as raw bytes, so one that isn't valid
    /// UTF-8 still gets its own key. The daemon receives only the hash, never
    /// the tokens.
    fn cache_key(reference: &str, identity: &Identity) -> String {
        let fields = [
            Some(reference.as_bytes()),
            identity.account.as_deref().map(OsStrExt::as_bytes),
            identity
                .service_account_token
                .as_deref()
                .map(OsStrExt::as_bytes),
            identity.connect_host.as_deref().map(OsStrExt::as_bytes),
            identity.connect_token.as_deref().map(OsStrExt::as_bytes),
            identity.config_dir.as_deref().map(OsStrExt::as_bytes),
        ];
        let mut hasher = blake3::Hasher::new();
        for field in fields {
            match field {
                Some(value) => {
                    hasher.update(&[1]);
                    hasher.update(&(value.len() as u64).to_le_bytes());
                    hasher.update(value);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Read a secret, using cache if available
    pub async fn read(&self, reference: &str, account: Option<&str>) -> Result<Vec<u8>, Error> {
        // Validate reference format
        if !reference.starts_with("op://") {
            return Err(Error::InvalidReference(format!(
                "reference must start with 'op://': {}",
                reference
            )));
        }

        let identity = Identity::from_env(account);

        // One-time passwords expire in seconds, so never serve one from the cache.
        if !is_cacheable(reference) {
            return self
                .execute_op_read(reference, identity.account.as_deref())
                .await;
        }

        let key = Self::cache_key(reference, &identity);
        self.read_through_cache(reference, key, identity.account.as_deref())
            .await
    }

    /// Look `key` up in the cache, running `op read` and storing the result
    /// on a miss. If the cache can't be used, run `op read` directly instead,
    /// so a broken cache never breaks a read.
    async fn read_through_cache(
        &self,
        reference: &str,
        key: String,
        account: Option<&OsStr>,
    ) -> Result<Vec<u8>, Error> {
        if !self.cache_unavailable.load(Ordering::Relaxed) {
            match self.cache_get(&key).await {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {
                    let value = self.execute_op_read(reference, account).await?;

                    // A failure to store the value doesn't affect this read.
                    let _ = self
                        .send_request(Request::Set {
                            key,
                            value: Zeroizing::new(value.clone()),
                        })
                        .await;

                    return Ok(value);
                }
                // Fall back to `op` only when the cache can't be used: the
                // daemon can't be started or reached, doesn't answer properly,
                // or its socket directory isn't safe. The directory is checked
                // before connecting, so nothing has been sent. A socket served
                // by another user's process is returned as an error, and so is
                // any other error, so a new kind of error fails closed.
                Err(
                    e @ (Error::ConnectionFailed(_)
                    | Error::RequestFailed(_)
                    | Error::SpawnFailed(_)
                    | Error::DaemonStartTimeout(_)
                    | Error::Protocol(_)
                    | Error::InsecurePath(_)),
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

    /// Look `key` up in the cache, starting the daemon if none is listening.
    async fn cache_get(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        let get = || Request::Get {
            key: key.to_string(),
        };
        // A running daemon is asked directly. One is started only if nothing
        // is listening or the socket directory doesn't exist yet.
        let response = match self.send_request(get()).await {
            Err(Error::ConnectionFailed(_)) => {
                ensure_daemon_running(&self.config)?;
                self.send_request(get()).await?
            }
            result => result?,
        };

        match response {
            Response::Hit { value } => Ok(Some(value.to_vec())),
            Response::Miss => Ok(None),
            other => Err(unexpected(other)),
        }
    }

    /// Execute op read command
    async fn execute_op_read(
        &self,
        reference: &str,
        account: Option<&OsStr>,
    ) -> Result<Vec<u8>, Error> {
        let timeout = Duration::from_secs(self.config.op_timeout_seconds);
        let mut cmd = Command::new(&self.config.op_path);
        cmd.arg("read").arg("--no-newline").arg(reference);
        if let Some(acct) = account {
            cmd.arg("--account").arg(acct);
        }
        // Kill `op` if the timeout below gives up on it. Otherwise it keeps
        // running, for example waiting on a 1Password approval whose result
        // nobody will read.
        cmd.kill_on_drop(true);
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
            // --no-newline makes stdout exactly the secret, so multi-line
            // secrets such as SSH keys keep their exact bytes.
            Ok(output.stdout)
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(Error::OpFailed(stderr.trim().to_string()))
        }
    }

    /// Check that the daemon answers. This goes through the same checks as
    /// every other request: a private socket directory, a peer that is this
    /// user, and the request timeout.
    pub async fn ping(&self) -> Result<(), Error> {
        match self.send_request(Request::Ping).await? {
            Response::Pong => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// Get cache statistics
    pub async fn stats(&self) -> Result<CacheStats, Error> {
        match self.send_request(Request::GetStats).await? {
            Response::Stats(stats) => Ok(stats),
            other => Err(unexpected(other)),
        }
    }

    /// Clear the cache
    pub async fn clear(&self) -> Result<(), Error> {
        match self.send_request(Request::ClearCache).await? {
            Response::CacheCleared => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// Stop the daemon
    pub async fn stop(&self) -> Result<(), Error> {
        match self.send_request(Request::Shutdown).await? {
            Response::ShuttingDown => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}

/// The error for a response that doesn't answer the request. Its Debug form
/// names the response but never a secret value.
fn unexpected(response: Response) -> Error {
    Error::Protocol(format!("unexpected response: {:?}", response))
}

/// Whether a reference's value may be served from the cache. One-time
/// passwords (`?attribute=otp`, or the short form `?attr=otp`) change every
/// few seconds.
fn is_cacheable(reference: &str) -> bool {
    let Some((_, query)) = reference.split_once('?') else {
        return true;
    };
    !query.split('&').any(|param| {
        param.split_once('=').is_some_and(|(key, value)| {
            let is_attribute =
                key.eq_ignore_ascii_case("attribute") || key.eq_ignore_ascii_case("attr");
            is_attribute && value.eq_ignore_ascii_case("otp")
        })
    })
}

/// The settings that decide which 1Password identity `op read` uses: the
/// account, a service-account token, a Connect server, and the config
/// directory, which holds the default account. Reads under different
/// identities never share a cache entry. All of these go into the cache key
/// even where `op` would ignore one of them, because an extra input can only
/// cause a cache miss, never a wrong value.
///
/// There is deliberately no `Debug` impl, so the tokens can't end up in a log.
#[derive(Default)]
struct Identity {
    account: Option<OsString>,
    service_account_token: Option<OsString>,
    connect_host: Option<OsString>,
    connect_token: Option<OsString>,
    config_dir: Option<OsString>,
}

impl Identity {
    /// The identity given the `--account` flag and the process environment.
    /// Values are kept as they are, so one that isn't valid UTF-8 still
    /// counts as set.
    fn from_env(explicit_account: Option<&str>) -> Self {
        Self::resolve(explicit_account, |name| std::env::var_os(name))
    }

    /// The identity given the `--account` flag and a lookup for environment
    /// variables. Empty values count as unset.
    fn resolve(explicit_account: Option<&str>, env: impl Fn(&str) -> Option<OsString>) -> Self {
        let var = |name: &str| env(name).filter(|v| !v.is_empty());
        Self {
            account: Client::resolve_account(explicit_account, env("OP_ACCOUNT")),
            service_account_token: var("OP_SERVICE_ACCOUNT_TOKEN"),
            connect_host: var("OP_CONNECT_HOST"),
            connect_token: var("OP_CONNECT_TOKEN"),
            config_dir: var("OP_CONFIG_DIR"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    use super::*;
    use std::collections::{HashMap, HashSet};

    const REFERENCE: &str = "op://vault/item/field";

    /// A lookup over a fixed set of variables, standing in for the process
    /// environment.
    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let vars: HashMap<String, OsString> = vars
            .iter()
            .map(|(name, value)| (name.to_string(), OsString::from(value)))
            .collect();
        move |name| vars.get(name).cloned()
    }

    fn with_account(account: &str) -> Identity {
        Identity {
            account: Some(account.into()),
            ..Default::default()
        }
    }

    #[test]
    fn cache_key_same_identity_same_key() {
        let key_a = Client::cache_key(REFERENCE, &with_account("my.1password.com"));
        let key_b = Client::cache_key(REFERENCE, &with_account("my.1password.com"));
        assert_eq!(key_a, key_b);
    }

    #[test]
    fn cache_key_different_references_differ() {
        let key_a = Client::cache_key("op://vault/item/a", &Identity::default());
        let key_b = Client::cache_key("op://vault/item/b", &Identity::default());
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn cache_key_different_accounts_differ() {
        let key_a = Client::cache_key(REFERENCE, &with_account("a.1password.com"));
        let key_b = Client::cache_key(REFERENCE, &with_account("b.1password.com"));
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn cache_key_account_vs_none_differ() {
        let with = Client::cache_key(REFERENCE, &with_account("my.1password.com"));
        let without = Client::cache_key(REFERENCE, &Identity::default());
        assert_ne!(with, without);
    }

    #[test]
    fn cache_key_different_service_account_tokens_differ() {
        let token = |value: &str| Identity {
            service_account_token: Some(value.into()),
            ..Default::default()
        };
        let key_a = Client::cache_key(REFERENCE, &token("token-a"));
        let key_b = Client::cache_key(REFERENCE, &token("token-b"));
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn cache_key_each_identity_field_changes_key() {
        let set = || Some(OsString::from("x"));
        let identities = [
            Identity::default(),
            Identity {
                account: set(),
                ..Default::default()
            },
            Identity {
                service_account_token: set(),
                ..Default::default()
            },
            Identity {
                connect_host: set(),
                ..Default::default()
            },
            Identity {
                connect_token: set(),
                ..Default::default()
            },
            Identity {
                config_dir: set(),
                ..Default::default()
            },
        ];
        let keys: HashSet<String> = identities
            .iter()
            .map(|identity| Client::cache_key(REFERENCE, identity))
            .collect();
        assert_eq!(keys.len(), identities.len());
    }

    #[test]
    fn cache_key_field_boundaries_matter() {
        let connect = |host: &str, token: &str| Identity {
            connect_host: Some(host.into()),
            connect_token: Some(token.into()),
            ..Default::default()
        };
        let key_a = Client::cache_key(REFERENCE, &connect("ab", "c"));
        let key_b = Client::cache_key(REFERENCE, &connect("a", "bc"));
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn identity_reads_each_variable() {
        let identity = Identity::resolve(
            None,
            lookup(&[
                ("OP_ACCOUNT", "my.1password.com"),
                ("OP_SERVICE_ACCOUNT_TOKEN", "token"),
                ("OP_CONNECT_HOST", "https://connect.example.com"),
                ("OP_CONNECT_TOKEN", "connect-token"),
                ("OP_CONFIG_DIR", "/home/user/.config/op"),
            ]),
        );
        assert_eq!(
            identity.account.as_deref(),
            Some(OsStr::new("my.1password.com"))
        );
        assert_eq!(
            identity.service_account_token.as_deref(),
            Some(OsStr::new("token"))
        );
        assert_eq!(
            identity.connect_host.as_deref(),
            Some(OsStr::new("https://connect.example.com"))
        );
        assert_eq!(
            identity.connect_token.as_deref(),
            Some(OsStr::new("connect-token"))
        );
        assert_eq!(
            identity.config_dir.as_deref(),
            Some(OsStr::new("/home/user/.config/op"))
        );
    }

    #[test]
    fn identity_explicit_account_wins() {
        let identity = Identity::resolve(
            Some("explicit.1password.com"),
            lookup(&[("OP_ACCOUNT", "env.1password.com")]),
        );
        assert_eq!(
            identity.account.as_deref(),
            Some(OsStr::new("explicit.1password.com"))
        );
    }

    #[test]
    fn non_utf8_config_dir_gets_its_own_key() {
        let resolve = |bytes: &[u8]| {
            let value = OsString::from_vec(bytes.to_vec());
            Identity::resolve(None, move |name| {
                (name == "OP_CONFIG_DIR").then(|| value.clone())
            })
        };
        // An empty value counts as unset, so the first is the default identity.
        let identities = [resolve(b""), resolve(b"/cfg\xff"), resolve(b"/cfg\xfe")];
        let keys: HashSet<String> = identities
            .iter()
            .map(|identity| Client::cache_key(REFERENCE, identity))
            .collect();
        assert_eq!(keys.len(), identities.len());
    }

    #[test]
    fn identity_treats_empty_as_unset() {
        let identity = Identity::resolve(
            None,
            lookup(&[
                ("OP_ACCOUNT", ""),
                ("OP_SERVICE_ACCOUNT_TOKEN", ""),
                ("OP_CONNECT_HOST", ""),
                ("OP_CONNECT_TOKEN", ""),
                ("OP_CONFIG_DIR", ""),
            ]),
        );
        assert_eq!(identity.account, None);
        assert_eq!(identity.service_account_token, None);
        assert_eq!(identity.connect_host, None);
        assert_eq!(identity.connect_token, None);
        assert_eq!(identity.config_dir, None);
    }

    #[test]
    fn resolve_account_explicit_wins() {
        let result = Client::resolve_account(
            Some("explicit.1password.com"),
            Some("env.1password.com".into()),
        );
        assert_eq!(
            result.as_deref(),
            Some(OsStr::new("explicit.1password.com"))
        );
    }

    #[test]
    fn resolve_account_falls_back_to_env() {
        let result = Client::resolve_account(None, Some("env.1password.com".into()));
        assert_eq!(result.as_deref(), Some(OsStr::new("env.1password.com")));
    }

    #[test]
    fn resolve_account_none_when_unset() {
        let result = Client::resolve_account(None, None);
        assert_eq!(result, None);
    }

    #[test]
    fn plain_references_are_cacheable() {
        assert!(is_cacheable("op://vault/item/field"));
        assert!(is_cacheable("op://vault/item/section/field"));
    }

    #[test]
    fn otp_references_are_not_cacheable() {
        assert!(!is_cacheable(
            "op://vault/item/one-time password?attribute=otp"
        ));
        assert!(!is_cacheable("op://vault/item/field?Attribute=OTP"));
        assert!(!is_cacheable(
            "op://vault/item/field?ssh-format=openssh&attribute=otp"
        ));
        assert!(!is_cacheable("op://vault/item/one-time password?attr=otp"));
        assert!(!is_cacheable("op://vault/item/field?Attr=OTP"));
    }

    #[test]
    fn other_query_parameters_are_cacheable() {
        assert!(is_cacheable("op://vault/item/key?ssh-format=openssh"));
        assert!(is_cacheable("op://vault/item/field?attribute=type"));
        assert!(is_cacheable("op://vault/item/field?attr=type"));
        assert!(is_cacheable("op://vault/item/field?other=attribute=otp"));
    }

    #[test]
    fn resolve_account_ignores_empty_env() {
        let result = Client::resolve_account(None, Some(OsString::new()));
        assert_eq!(result, None);
    }

    /// What `read` returns when `op_path` is `echo`: its arguments and a
    /// newline, because `op read` output is passed through untrimmed.
    const ECHOED: &[u8] = b"read --no-newline op://vault/item/field\n";

    /// A client whose daemon socket is in `dir`. Tests never start a daemon
    /// (see `spawn::spawn_daemon`), so with no listener in `dir` the cache is
    /// unavailable.
    fn test_client(dir: &tempfile::TempDir, op_path: &str) -> Client {
        let config = Config {
            socket_path: dir.path().join("op-cache.sock"),
            op_path: op_path.to_string(),
            ..Config::default()
        };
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
        // The first read connected once and timed out. The second read went
        // straight to `op`.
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
            while let Ok((mut stream, _)) = listener.accept().await {
                let Ok(_request) = read_message::<_, Request>(&mut stream).await else {
                    continue;
                };
                let hit = Response::Hit {
                    value: Zeroizing::new(b"cached".to_vec()),
                };
                write_message(&mut stream, &hit).await.unwrap();
            }
        });

        let value = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await
            .unwrap();
        assert_eq!(value, b"cached");
    }

    #[tokio::test]
    async fn read_falls_back_when_socket_dir_is_insecure() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let client = test_client(&dir, "echo");
        assert!(matches!(
            client.cache_get("key").await,
            Err(Error::InsecurePath(_))
        ));

        let value = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await
            .unwrap();
        assert_eq!(value, ECHOED);
    }

    #[tokio::test]
    async fn ping_refuses_an_insecure_socket_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let client = test_client(&dir, "false");
        assert!(matches!(client.ping().await, Err(Error::InsecurePath(_))));
    }

    #[tokio::test]
    async fn ping_succeeds_when_the_daemon_answers() {
        let dir = tempfile::tempdir().unwrap();
        let client = test_client(&dir, "false");
        let listener = tokio::net::UnixListener::bind(&client.config.socket_path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                if let Ok(Request::Ping) = read_message::<_, Request>(&mut stream).await {
                    let _ = write_message(&mut stream, &Response::Pong).await;
                }
            }
        });

        client.ping().await.unwrap();
    }

    #[tokio::test]
    async fn unexpected_response_is_named_without_its_value() {
        let dir = tempfile::tempdir().unwrap();
        let client = test_client(&dir, "false");
        let listener = tokio::net::UnixListener::bind(&client.config.socket_path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                if read_message::<_, Request>(&mut stream).await.is_ok() {
                    let hit = Response::Hit {
                        value: Zeroizing::new(b"hunter2-secret".to_vec()),
                    };
                    let _ = write_message(&mut stream, &hit).await;
                }
            }
        });

        let result = client.stats().await;
        assert!(
            matches!(&result, Err(Error::Protocol(m)) if m.contains("Hit") && !m.contains("hunter2")),
            "{:?}",
            result
        );
    }

    #[tokio::test]
    async fn read_falls_back_when_socket_dir_cannot_be_created() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let client = Client::new(Config {
            socket_path: file.join("sub").join("op-cache.sock"),
            op_path: "echo".to_string(),
            ..Config::default()
        });
        assert!(matches!(
            client.cache_get("key").await,
            Err(Error::SpawnFailed(m)) if m.contains("failed to create")
        ));

        let value = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await
            .unwrap();
        assert_eq!(value, ECHOED);
    }

    #[tokio::test]
    async fn daemon_closing_without_reply_is_a_request_failure() {
        let dir = tempfile::tempdir().unwrap();
        let client = test_client(&dir, "false");
        let listener = tokio::net::UnixListener::bind(&client.config.socket_path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                // Read the request, then close the connection without answering.
                let _ = read_message::<_, Request>(&mut stream).await;
            }
        });

        let result = client.send_request(Request::Ping).await;

        assert!(
            matches!(&result, Err(Error::RequestFailed(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "{:?}",
            result
        );
    }

    /// The state letter from `/proc/<pid>/stat`, or `None` once the process
    /// is gone.
    #[cfg(target_os = "linux")]
    fn process_state(pid: u32) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
        // The command name is in parentheses and may contain spaces, so the
        // state is the first field after the last ')'.
        stat[stat.rfind(')')? + 1..].trim_start().chars().next()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timed_out_op_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let op = dir.path().join("op");
        let pid_file = dir.path().join("op.pid");
        // A fake `op` that records its pid and then hangs. It is written by
        // `sh` so that this process never holds it open for writing: a
        // process forked by another test at that moment would keep the
        // descriptor until it execs, and running the script would then fail
        // with ETXTBSY.
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"printf '#!/bin/sh\necho $$ > "%s"\nexec sleep 60\n' "$1" > "$2" && chmod 700 "$2""#)
            .arg("sh")
            .arg(&pid_file)
            .arg(&op)
            .status()
            .unwrap();
        assert!(status.success());
        let mut client = test_client(&dir, op.to_str().unwrap());
        client.config.op_timeout_seconds = 1;

        let result = client.execute_op_read(REFERENCE, None).await;
        assert!(
            matches!(&result, Err(Error::OpFailed(msg)) if msg.contains("timed out")),
            "{:?}",
            result
        );

        // The kill is sent when the timeout drops the child; give the kernel a
        // moment to carry it out.
        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match process_state(pid) {
                None | Some('Z') => break,
                Some(state) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "op is still running (state {})",
                        state
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
}
