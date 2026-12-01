use std::time::Duration;

use tokio::net::UnixStream;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::error::Error;
use crate::fsutil;
use crate::protocol::{read_message, write_message, CacheStats, Request, Response};
use crate::spawn::ensure_daemon_running;

pub struct Client {
    config: Config,
}

impl Client {
    pub fn new(config: Config) -> Self {
        Self { config }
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
        let mut stream = self.connect().await?;
        write_message(&mut stream, &request).await?;
        let response: Response = read_message(&mut stream).await?;
        Ok(response)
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

        // One-time passwords expire in seconds, so never serve one from the cache.
        if !is_cacheable(reference) {
            return self.execute_op_read(reference, effective.as_deref()).await;
        }

        // Ensure daemon is running
        ensure_daemon_running(&self.config)?;

        let key = Self::cache_key(reference, effective.as_deref());

        // Check cache first
        let response = self.send_request(Request::Get { key: key.clone() }).await?;

        match response {
            Response::Hit { value } => Ok(String::clone(&value)),
            Response::Miss => {
                // Cache miss - execute op read ourselves
                let value = self.execute_op_read(reference, effective.as_deref()).await?;

                // Store in cache
                let _ = self
                    .send_request(Request::Set {
                        key,
                        value: Zeroizing::new(value.clone()),
                    })
                    .await;

                Ok(value)
            }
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
        cmd.arg("read").arg("--no-newline").arg(reference);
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
            // --no-newline makes stdout exactly the secret, so multi-line
            // secrets such as SSH keys keep their exact bytes.
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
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

#[cfg(test)]
mod tests {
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
    fn effective_account_ignores_empty_env() {
        std::env::set_var("OP_ACCOUNT", "");
        let result = Client::effective_account(None);
        std::env::remove_var("OP_ACCOUNT");
        assert_eq!(result, None);
    }
}
