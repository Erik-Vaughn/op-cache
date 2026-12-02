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

    /// The account to use given the `--account` flag and the value of
    /// `OP_ACCOUNT`. Taking the value as an argument lets tests check this
    /// without changing the process environment, which all test threads share.
    fn resolve_account(explicit: Option<&str>, env_account: Option<String>) -> Option<String> {
        if let Some(acct) = explicit {
            return Some(acct.to_string());
        }
        env_account.filter(|v| !v.is_empty())
    }

    /// Hash the reference and the identity for use as the cache key. Each
    /// field is written as a presence byte followed, when set, by its length
    /// and its bytes, so different combinations of fields never produce the
    /// same input. The daemon receives only the hash, never the tokens.
    fn cache_key(reference: &str, identity: &Identity) -> String {
        let fields = [
            Some(reference),
            identity.account.as_deref(),
            identity.service_account_token.as_deref(),
            identity.connect_host.as_deref(),
            identity.connect_token.as_deref(),
            identity.config_dir.as_deref(),
        ];
        let mut hasher = blake3::Hasher::new();
        for field in fields {
            match field {
                Some(value) => {
                    hasher.update(&[1]);
                    hasher.update(&(value.len() as u64).to_le_bytes());
                    hasher.update(value.as_bytes());
                }
                None => {
                    hasher.update(&[0]);
                }
            }
        }
        hasher.finalize().to_hex().to_string()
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

        let identity = Identity::from_env(account);

        // One-time passwords expire in seconds, so never serve one from the cache.
        if !is_cacheable(reference) {
            return self
                .execute_op_read(reference, identity.account.as_deref())
                .await;
        }

        // Ensure daemon is running
        ensure_daemon_running(&self.config)?;

        let key = Self::cache_key(reference, &identity);

        // Check cache first
        let response = self.send_request(Request::Get { key: key.clone() }).await?;

        match response {
            Response::Hit { value } => Ok(String::clone(&value)),
            Response::Miss => {
                // Cache miss - execute op read ourselves
                let value = self
                    .execute_op_read(reference, identity.account.as_deref())
                    .await?;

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
    account: Option<String>,
    service_account_token: Option<String>,
    connect_host: Option<String>,
    connect_token: Option<String>,
    config_dir: Option<String>,
}

impl Identity {
    /// The identity given the `--account` flag and the process environment.
    fn from_env(explicit_account: Option<&str>) -> Self {
        Self::resolve(explicit_account, |name| std::env::var(name).ok())
    }

    /// The identity given the `--account` flag and a lookup for environment
    /// variables. Empty values count as unset.
    fn resolve(explicit_account: Option<&str>, env: impl Fn(&str) -> Option<String>) -> Self {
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
    use super::*;
    use std::collections::{HashMap, HashSet};

    const REFERENCE: &str = "op://vault/item/field";

    /// A lookup over a fixed set of variables, standing in for the process
    /// environment.
    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        move |name| vars.get(name).cloned()
    }

    fn with_account(account: &str) -> Identity {
        Identity {
            account: Some(account.to_string()),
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
            service_account_token: Some(value.to_string()),
            ..Default::default()
        };
        let key_a = Client::cache_key(REFERENCE, &token("token-a"));
        let key_b = Client::cache_key(REFERENCE, &token("token-b"));
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn cache_key_each_identity_field_changes_key() {
        let set = || Some("x".to_string());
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
            connect_host: Some(host.to_string()),
            connect_token: Some(token.to_string()),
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
        assert_eq!(identity.account.as_deref(), Some("my.1password.com"));
        assert_eq!(identity.service_account_token.as_deref(), Some("token"));
        assert_eq!(
            identity.connect_host.as_deref(),
            Some("https://connect.example.com")
        );
        assert_eq!(identity.connect_token.as_deref(), Some("connect-token"));
        assert_eq!(
            identity.config_dir.as_deref(),
            Some("/home/user/.config/op")
        );
    }

    #[test]
    fn identity_explicit_account_wins() {
        let identity = Identity::resolve(
            Some("explicit.1password.com"),
            lookup(&[("OP_ACCOUNT", "env.1password.com")]),
        );
        assert_eq!(identity.account.as_deref(), Some("explicit.1password.com"));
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
    fn effective_account_explicit_wins() {
        let result = Client::resolve_account(
            Some("explicit.1password.com"),
            Some("env.1password.com".to_string()),
        );
        assert_eq!(result.as_deref(), Some("explicit.1password.com"));
    }

    #[test]
    fn effective_account_falls_back_to_env() {
        let result = Client::resolve_account(None, Some("env.1password.com".to_string()));
        assert_eq!(result.as_deref(), Some("env.1password.com"));
    }

    #[test]
    fn effective_account_none_when_unset() {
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
    fn effective_account_ignores_empty_env() {
        let result = Client::resolve_account(None, Some(String::new()));
        assert_eq!(result, None);
    }
}
