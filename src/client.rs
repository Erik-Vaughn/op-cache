use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::process::Command;
use tokio::sync::OnceCell;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::daemon;
use crate::error::Error;
use crate::platform::{fs, ipc};
use crate::protocol::{
    read_message, write_message, CacheStats, Request, Response, Secret, VERSION,
};
use crate::spawn::ensure_daemon_running;

/// How long to wait for the daemon to answer a request. A healthy daemon
/// answers within a few milliseconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// How long to wait for a daemon to stop listening after it agrees to stop,
/// and how often to check.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(10);

pub struct Client {
    config: Config,
    /// Set once the cache has failed during this command, so later reads go
    /// straight to `op` instead of waiting on the daemon again.
    cache_unavailable: AtomicBool,
    /// Set once the daemon's version has been checked, so a command that
    /// reads several secrets checks it only once.
    version_checked: OnceCell<()>,
}

impl Client {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            cache_unavailable: AtomicBool::new(false),
            version_checked: OnceCell::new(),
        }
    }

    async fn connect(&self) -> Result<ipc::ClientStream, Error> {
        fs::validate_private_dir(&self.config.socket_dir())?;
        let stream = ipc::connect(&self.config.socket_path)
            .await
            .map_err(Error::ConnectionFailed)?;
        // Check who is listening before sending them a secret or trusting a
        // value they send back.
        ipc::verify_server(&stream)?;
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

    /// Hash the reference and the identity for use as the cache key. Each
    /// field is written as a presence byte followed, when set, by its length
    /// and its bytes. The session variable names follow as a count and then
    /// each name's length and bytes. So different combinations of fields
    /// never produce the same input. Values are hashed as raw bytes, so one
    /// that isn't valid UTF-8 still gets its own key. The daemon receives only
    /// the hash, never the tokens.
    fn cache_key(reference: &str, identity: &Identity) -> String {
        let fields = [
            Some(reference.as_bytes()),
            identity.account.as_deref().map(OsStr::as_encoded_bytes),
            identity
                .service_account_token
                .as_deref()
                .map(OsStr::as_encoded_bytes),
            identity
                .connect_host
                .as_deref()
                .map(OsStr::as_encoded_bytes),
            identity
                .connect_token
                .as_deref()
                .map(OsStr::as_encoded_bytes),
            identity.config_dir.as_deref().map(OsStr::as_encoded_bytes),
            identity
                .config_file
                .as_ref()
                .map(|hash| hash.as_bytes().as_slice()),
        ];
        fn update_with_length(hasher: &mut blake3::Hasher, value: &[u8]) {
            hasher.update(&(value.len() as u64).to_le_bytes());
            hasher.update(value);
        }

        let mut hasher = blake3::Hasher::new();
        for field in fields {
            match field {
                Some(value) => {
                    hasher.update(&[1]);
                    update_with_length(&mut hasher, value);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
        }
        hasher.update(&(identity.session_names.len() as u64).to_le_bytes());
        for name in &identity.session_names {
            update_with_length(&mut hasher, name.as_encoded_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Read a secret, from the cache when possible. One-time passwords always
    /// come from `op`.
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
                            value: Secret::new(value.clone()),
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
    /// A daemon from another version is stopped first.
    async fn cache_get(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.check_version().await?;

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
            Response::Hit { value } => Ok(Some(value.as_bytes().to_vec())),
            Response::Miss => Ok(None),
            other => Err(unexpected(other)),
        }
    }

    /// Run `stop_other_version` once for this client. Reads that arrive while
    /// it runs wait for it, so none of them uses a daemon that is stopping.
    /// Only the read that ran it gets its error.
    async fn check_version(&self) -> Result<(), Error> {
        let mut result = Ok(());
        self.version_checked
            .get_or_init(|| async { result = self.stop_other_version().await })
            .await;
        result
    }

    /// Stop the daemon if it is from another version, and wait until it is no
    /// longer listening, so that a new one can be started.
    async fn stop_other_version(&self) -> Result<(), Error> {
        match self.send_request(Request::Version).await {
            // Nothing is listening.
            Err(Error::ConnectionFailed(_)) => return Ok(()),
            Ok(Response::Version(version)) if version == VERSION => return Ok(()),
            Ok(Response::Version(_)) => {}
            // A daemon that doesn't know `Version` closes the connection.
            Err(e) if closed_without_reply(&e) => {}
            Ok(other) => return Err(unexpected(other)),
            Err(e) => return Err(e),
        }

        match self.stop().await {
            Ok(()) => {}
            // Something else stopped it first.
            Err(Error::ConnectionFailed(_)) => {}
            Err(e) if closed_without_reply(&e) => {}
            Err(e) => return Err(e),
        }

        let stopped = async {
            while daemon::is_running(&self.config) {
                tokio::time::sleep(STOP_POLL_INTERVAL).await;
            }
        };
        tokio::time::timeout(STOP_TIMEOUT, stopped)
            .await
            .map_err(|_| {
                Error::RequestFailed(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "a daemon from another version did not stop",
                ))
            })
    }

    /// Run `op read` and return the secret's exact bytes.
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

    /// Get the daemon's cache statistics.
    pub async fn stats(&self) -> Result<CacheStats, Error> {
        match self.send_request(Request::GetStats).await? {
            Response::Stats(stats) => Ok(stats),
            other => Err(unexpected(other)),
        }
    }

    /// Clear the daemon's cache.
    pub async fn clear(&self) -> Result<(), Error> {
        match self.send_request(Request::ClearCache).await? {
            Response::CacheCleared => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// Ask the daemon to stop.
    pub async fn stop(&self) -> Result<(), Error> {
        match self.send_request(Request::Shutdown).await? {
            Response::ShuttingDown => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}

/// Whether the daemon closed the connection instead of answering.
fn closed_without_reply(error: &Error) -> bool {
    matches!(error, Error::RequestFailed(e) if e.kind() == std::io::ErrorKind::UnexpectedEof)
}

/// The error for a response that doesn't answer the request. Its Debug form
/// names the response but never a secret value.
fn unexpected(response: Response) -> Error {
    Error::Protocol(format!("unexpected response: {:?}", response))
}

/// Whether a reference's value may be served from the cache. One-time
/// passwords (`?attribute=otp`, or the short form `?attr=otp`) usually
/// change every 30 seconds. `op` also accepts `totp` in place of `otp`.
fn is_cacheable(reference: &str) -> bool {
    let Some((_, query)) = reference.split_once('?') else {
        return true;
    };
    !query.split('&').any(|param| {
        param.split_once('=').is_some_and(|(key, value)| {
            let is_attribute =
                key.eq_ignore_ascii_case("attribute") || key.eq_ignore_ascii_case("attr");
            let is_otp = value.eq_ignore_ascii_case("otp") || value.eq_ignore_ascii_case("totp");
            is_attribute && is_otp
        })
    })
}

/// The settings that decide which 1Password identity `op read` uses: the
/// account, a service-account token, a Connect server, the config directory,
/// the contents of the config file in it, which records the account `op`
/// signed in to most recently, and the names of the session variables a
/// manual `op signin` sets. Reads under different identities never share a
/// cache entry. All of these go into the cache key even where `op` would
/// ignore one of them, because an extra input can only cause a cache miss,
/// never a wrong value.
///
/// There is deliberately no `Debug` impl, so the tokens can't end up in a log.
#[derive(Default)]
struct Identity {
    account: Option<OsString>,
    service_account_token: Option<OsString>,
    connect_host: Option<OsString>,
    connect_token: Option<OsString>,
    config_dir: Option<OsString>,
    /// A hash of `op`'s config file, or `None` if it can't be read. Signing
    /// in to another account rewrites the file, so the hash changes.
    config_file: Option<blake3::Hash>,
    /// The names of the `OP_SESSION_*` variables that are set, sorted. Each
    /// is named after an account, so the names tell which accounts this
    /// process has sessions for. Their values are left out, so signing in to
    /// the same account again keeps using the cache.
    session_names: Vec<OsString>,
}

impl Identity {
    /// The identity given the `--account` flag and the process environment.
    /// Values are kept as they are, so one that isn't valid UTF-8 still
    /// counts as set.
    fn from_env(explicit_account: Option<&str>) -> Self {
        Self::resolve(
            explicit_account,
            |name| std::env::var_os(name),
            std::env::vars_os(),
        )
    }

    /// The identity given the `--account` flag, which takes precedence over
    /// `OP_ACCOUNT`, a lookup for one environment variable, and a list of
    /// them all. Empty variables count as unset. Taking the environment as
    /// arguments lets tests check this without changing the process
    /// environment, which all test threads share.
    fn resolve(
        explicit_account: Option<&str>,
        env: impl Fn(&str) -> Option<OsString>,
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Self {
        let var = |name: &str| env(name).filter(|v| !v.is_empty());
        let config_dir = var("OP_CONFIG_DIR");
        let config_file = op_config_file(
            config_dir.as_deref(),
            var("XDG_CONFIG_HOME").as_deref(),
            var("HOME").as_deref(),
        )
        .and_then(|path| std::fs::read(path).ok())
        // The file can hold account secrets, so wipe the copy.
        .map(|contents| blake3::hash(&Zeroizing::new(contents)));

        let mut session_names: Vec<OsString> = vars
            .into_iter()
            .filter(|(name, value)| !value.is_empty() && is_session_var(name))
            .map(|(name, _)| name)
            .collect();
        session_names.sort();

        Self {
            account: explicit_account
                .map(OsString::from)
                .or_else(|| var("OP_ACCOUNT")),
            service_account_token: var("OP_SERVICE_ACCOUNT_TOKEN"),
            connect_host: var("OP_CONNECT_HOST"),
            connect_token: var("OP_CONNECT_TOKEN"),
            config_dir,
            config_file,
            session_names,
        }
    }
}

/// Where `op` keeps its config file: `config` in `OP_CONFIG_DIR`, or else in
/// the first of these folders that exists, which is the order `op` checks
/// them in: `~/.op`, `$XDG_CONFIG_HOME/.op`, `~/.config/op`,
/// `$XDG_CONFIG_HOME/op`. 1Password doesn't document where `op` keeps it on
/// Windows, so there this finds none.
fn op_config_file(
    config_dir: Option<&OsStr>,
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if cfg!(windows) {
        return None;
    }
    if let Some(dir) = config_dir {
        return Some(Path::new(dir).join("config"));
    }
    let home = home.map(Path::new);
    let xdg_config_home = xdg_config_home.map(Path::new);
    [
        home.map(|home| home.join(".op")),
        xdg_config_home.map(|xdg| xdg.join(".op")),
        home.map(|home| home.join(".config").join("op")),
        xdg_config_home.map(|xdg| xdg.join("op")),
    ]
    .into_iter()
    .flatten()
    .find(|dir| dir.is_dir())
    .map(|dir| dir.join("config"))
}

/// Whether `name` starts with `OP_SESSION_`, the prefix of the variables a
/// manual `op signin` sets. Windows ignores case in variable names, so there
/// this does too.
fn is_session_var(name: &OsStr) -> bool {
    const PREFIX: &[u8] = b"OP_SESSION_";
    match name.as_encoded_bytes().get(..PREFIX.len()) {
        Some(prefix) if cfg!(windows) => prefix.eq_ignore_ascii_case(PREFIX),
        Some(prefix) => prefix == PREFIX,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::test_support::{TestDir, TestListener};
    use std::collections::{HashMap, HashSet};

    const REFERENCE: &str = "op://vault/item/field";

    /// The identity for the `--account` flag and a fixed set of variables,
    /// which stand in for the process environment.
    fn resolve_with(account: Option<&str>, vars: &[(&str, &str)]) -> Identity {
        let vars: Vec<(OsString, OsString)> = vars
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect();
        let lookup: HashMap<OsString, OsString> = vars.iter().cloned().collect();
        Identity::resolve(account, |name| lookup.get(OsStr::new(name)).cloned(), vars)
    }

    /// Write `contents` to the file `config` in `dir`, creating `dir`.
    #[cfg(unix)]
    fn write_op_config(dir: &Path, contents: &[u8]) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("config"), contents).unwrap();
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
    fn cache_key_each_identity_field_and_value_changes_key() {
        // Each field is set alone to each of two values, so this checks both
        // that a set field differs from an unset one and that different
        // values differ.
        let mut identities = vec![Identity::default()];
        for value in ["x", "y"] {
            let set = || Some(OsString::from(value));
            identities.extend([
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
                Identity {
                    config_file: Some(blake3::hash(value.as_bytes())),
                    ..Default::default()
                },
                Identity {
                    session_names: vec![value.into()],
                    ..Default::default()
                },
            ]);
        }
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
    fn cache_key_session_name_boundaries_matter() {
        let sessions = |names: &[&str]| Identity {
            session_names: names.iter().map(OsString::from).collect(),
            ..Default::default()
        };
        let identities = [
            sessions(&["ab", "c"]),
            sessions(&["a", "bc"]),
            sessions(&["abc"]),
        ];
        let keys: HashSet<String> = identities
            .iter()
            .map(|identity| Client::cache_key(REFERENCE, identity))
            .collect();
        assert_eq!(keys.len(), identities.len());
    }

    #[test]
    fn identity_reads_each_variable() {
        let identity = resolve_with(
            None,
            &[
                ("OP_ACCOUNT", "my.1password.com"),
                ("OP_SERVICE_ACCOUNT_TOKEN", "token"),
                ("OP_CONNECT_HOST", "https://connect.example.com"),
                ("OP_CONNECT_TOKEN", "connect-token"),
                ("OP_CONFIG_DIR", "/home/user/.config/op"),
            ],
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
        let identity = resolve_with(
            Some("explicit.1password.com"),
            &[("OP_ACCOUNT", "env.1password.com")],
        );
        assert_eq!(
            identity.account.as_deref(),
            Some(OsStr::new("explicit.1password.com"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_config_dir_gets_its_own_key() {
        let resolve = |bytes: &[u8]| {
            let value = OsString::from_vec(bytes.to_vec());
            Identity::resolve(
                None,
                move |name| (name == "OP_CONFIG_DIR").then(|| value.clone()),
                Vec::new(),
            )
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
        let identity = resolve_with(
            None,
            &[
                ("OP_ACCOUNT", ""),
                ("OP_SERVICE_ACCOUNT_TOKEN", ""),
                ("OP_CONNECT_HOST", ""),
                ("OP_CONNECT_TOKEN", ""),
                ("OP_CONFIG_DIR", ""),
                ("OP_SESSION_my", ""),
            ],
        );
        assert_eq!(identity.account, None);
        assert_eq!(identity.service_account_token, None);
        assert_eq!(identity.connect_host, None);
        assert_eq!(identity.connect_token, None);
        assert_eq!(identity.config_dir, None);
        assert!(identity.session_names.is_empty());
    }

    #[test]
    fn identity_lists_session_variable_names() {
        let identity = resolve_with(
            None,
            &[
                ("OP_SESSION_b", "token-b"),
                ("OP_SESSION_a", "token-a"),
                ("OP_ACCOUNT", "my.1password.com"),
                ("OTHER", "x"),
            ],
        );
        assert_eq!(
            identity.session_names,
            [
                OsString::from("OP_SESSION_a"),
                OsString::from("OP_SESSION_b")
            ]
        );
    }

    #[test]
    fn session_token_value_does_not_change_key() {
        let key = |name: &str, token: &str| {
            Client::cache_key(REFERENCE, &resolve_with(None, &[(name, token)]))
        };
        assert_eq!(key("OP_SESSION_a", "old"), key("OP_SESSION_a", "new"));
        assert_ne!(key("OP_SESSION_a", "old"), key("OP_SESSION_b", "old"));
    }

    #[cfg(unix)]
    #[test]
    fn identity_hashes_op_config_file() {
        let dir = TestDir::new();
        let home = dir.path().to_str().unwrap();
        let resolve = || resolve_with(None, &[("HOME", home)]);

        // Without a config file the key is the same as with no settings.
        assert!(resolve().config_file.is_none());
        assert_eq!(
            Client::cache_key(REFERENCE, &resolve()),
            Client::cache_key(REFERENCE, &Identity::default())
        );

        let op_dir = dir.path().join(".config").join("op");
        write_op_config(&op_dir, br#"{"latest_signin":"a"}"#);
        let signed_in_to_a = resolve();
        assert_eq!(
            signed_in_to_a.config_file,
            Some(blake3::hash(br#"{"latest_signin":"a"}"#))
        );

        write_op_config(&op_dir, br#"{"latest_signin":"b"}"#);
        assert_ne!(
            Client::cache_key(REFERENCE, &signed_in_to_a),
            Client::cache_key(REFERENCE, &resolve())
        );
    }

    #[cfg(unix)]
    #[test]
    fn op_config_dir_variable_picks_the_config_file() {
        let dir = TestDir::new();
        let custom = dir.path().join("custom");
        write_op_config(&dir.path().join(".config").join("op"), b"default");
        write_op_config(&custom, b"custom");

        let identity = resolve_with(
            None,
            &[
                ("HOME", dir.path().to_str().unwrap()),
                ("OP_CONFIG_DIR", custom.to_str().unwrap()),
            ],
        );
        assert_eq!(identity.config_file, Some(blake3::hash(b"custom")));
    }

    #[cfg(unix)]
    #[test]
    fn op_config_file_follows_op_search_order() {
        let dir = TestDir::new();
        let home = dir.path().join("home");
        let xdg = dir.path().join("xdg");
        let find = |config_dir: Option<&Path>| {
            op_config_file(
                config_dir.map(Path::as_os_str),
                Some(xdg.as_os_str()),
                Some(home.as_os_str()),
            )
        };

        assert_eq!(find(None), None);
        // Each folder takes precedence over the ones created before it.
        for folder in [
            xdg.join("op"),
            home.join(".config").join("op"),
            xdg.join(".op"),
            home.join(".op"),
        ] {
            std::fs::create_dir_all(&folder).unwrap();
            assert_eq!(find(None), Some(folder.join("config")));
        }
        // `OP_CONFIG_DIR` comes first, whether or not it exists.
        let config_dir = dir.path().join("custom");
        assert_eq!(find(Some(&config_dir)), Some(config_dir.join("config")));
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
        assert!(!is_cacheable("op://vault/item/field?attribute=totp"));
        assert!(!is_cacheable("op://vault/item/field?attr=TOTP"));
    }

    #[test]
    fn other_query_parameters_are_cacheable() {
        assert!(is_cacheable("op://vault/item/key?ssh-format=openssh"));
        assert!(is_cacheable("op://vault/item/field?attribute=type"));
        assert!(is_cacheable("op://vault/item/field?attr=type"));
        assert!(is_cacheable("op://vault/item/field?other=attribute=otp"));
    }

    /// What `read` returns when `op_path` echoes its arguments: those and a
    /// newline, because `op read` output is passed through untrimmed.
    #[cfg(unix)]
    const ECHOED: &[u8] = b"read --no-newline op://vault/item/field\n";
    #[cfg(windows)]
    const ECHOED: &[u8] = b"read --no-newline op://vault/item/field\r\n";

    /// A client for `dir`'s daemon endpoint. Tests never start a daemon (see
    /// `spawn::spawn_daemon`), so with nothing listening there the cache is
    /// unavailable.
    fn test_client(dir: &TestDir, op_path: &str) -> Client {
        let config = Config {
            op_path: op_path.to_string(),
            ..dir.config()
        };
        Client::new(config)
    }

    /// Serve `client`'s socket with a fake daemon that reads each request and
    /// sends back `answer(request)`, or closes the connection when that is
    /// `None`.
    fn fake_daemon(client: &Client, answer: impl Fn(Request) -> Option<Response> + Send + 'static) {
        let mut listener = TestListener::bind(&client.config.socket_path);
        tokio::spawn(async move {
            while let Ok(mut stream) = listener.accept().await {
                if let Ok(request) = read_message::<_, Request>(&mut stream).await {
                    if let Some(response) = answer(request) {
                        let _ = write_message(&mut stream, &response).await;
                    }
                }
            }
        });
    }

    #[tokio::test]
    async fn read_falls_back_when_daemon_unreachable() {
        let dir = TestDir::new();
        let client = test_client(&dir, &dir.echo_op());

        let value = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await
            .unwrap();
        assert_eq!(value, ECHOED);
    }

    #[tokio::test]
    async fn read_falls_back_when_daemon_does_not_reply() {
        let dir = TestDir::new();
        let client = test_client(&dir, &dir.echo_op());
        let mut listener = TestListener::bind(&client.config.socket_path);
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok(stream) = listener.accept().await {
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
        let dir = TestDir::new();
        let client = test_client(&dir, &dir.failing_op());

        let result = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await;
        assert!(matches!(result, Err(Error::OpFailed(_))));
    }

    #[tokio::test]
    async fn read_uses_cache_hit() {
        let dir = TestDir::new();
        // `op` fails if it runs, so a value can only have come from the cache.
        let client = test_client(&dir, &dir.failing_op());
        fake_daemon(&client, |request| {
            Some(match request {
                Request::Version => Response::Version(VERSION.to_string()),
                _ => Response::Hit {
                    value: Secret::new(b"cached".to_vec()),
                },
            })
        });

        let value = client
            .read_through_cache(REFERENCE, "key".to_string(), None)
            .await
            .unwrap();
        assert_eq!(value, b"cached");
    }

    /// Like `fake_daemon`, for a daemon of `version`, or one that doesn't
    /// know `Version` when that is `None`. It answers `Get` with a hit and
    /// stops listening on `Shutdown`. Returns the requests it has received.
    fn versioned_daemon(client: &Client, version: Option<&'static str>) -> Arc<Mutex<Vec<String>>> {
        let mut listener = TestListener::bind(&client.config.socket_path);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok(mut stream) = listener.accept().await {
                // `daemon::is_running` connects without sending anything.
                let Ok(request) = read_message::<_, Request>(&mut stream).await else {
                    continue;
                };
                log.lock().unwrap().push(format!("{:?}", request));
                let response = match request {
                    Request::Version => match version {
                        Some(version) => Response::Version(version.to_string()),
                        None => continue,
                    },
                    Request::Shutdown => Response::ShuttingDown,
                    _ => Response::Hit {
                        value: Secret::new(b"cached".to_vec()),
                    },
                };
                let stop = matches!(response, Response::ShuttingDown);
                let _ = write_message(&mut stream, &response).await;
                if stop {
                    break;
                }
            }
        });
        requests
    }

    #[tokio::test]
    async fn daemon_of_this_version_is_checked_once_and_used() {
        let dir = TestDir::new();
        let client = test_client(&dir, &dir.failing_op());
        let requests = versioned_daemon(&client, Some(VERSION));

        for _ in 0..2 {
            assert_eq!(
                client.cache_get("key").await.unwrap(),
                Some(b"cached".to_vec())
            );
        }
        let get = r#"Get { key: "key" }"#;
        assert_eq!(*requests.lock().unwrap(), ["Version", get, get]);
    }

    #[tokio::test]
    async fn daemon_of_another_version_is_stopped() {
        // `None` is a daemon from before `Version` existed.
        for version in [Some("0.0.0"), None] {
            let dir = TestDir::new();
            let client = test_client(&dir, &dir.failing_op());
            let requests = versioned_daemon(&client, version);

            // The old daemon is gone, so a new one is started, which tests
            // refuse to do.
            let result = client.cache_get("key").await;
            assert!(
                matches!(result, Err(Error::SpawnFailed(_))),
                "{:?}: {:?}",
                version,
                result
            );
            assert_eq!(*requests.lock().unwrap(), ["Version", "Shutdown"]);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_falls_back_when_socket_dir_is_insecure() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let client = test_client(&dir, &dir.echo_op());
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

    #[cfg(unix)]
    #[tokio::test]
    async fn ping_refuses_an_insecure_socket_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let client = test_client(&dir, &dir.failing_op());
        assert!(matches!(client.ping().await, Err(Error::InsecurePath(_))));
    }

    #[tokio::test]
    async fn ping_succeeds_when_the_daemon_answers() {
        let dir = TestDir::new();
        let client = test_client(&dir, &dir.failing_op());
        fake_daemon(&client, |request| {
            matches!(request, Request::Ping).then_some(Response::Pong)
        });

        client.ping().await.unwrap();
    }

    #[tokio::test]
    async fn unexpected_response_is_named_without_its_value() {
        let dir = TestDir::new();
        let client = test_client(&dir, &dir.failing_op());
        fake_daemon(&client, |_| {
            Some(Response::Hit {
                value: Secret::new(b"hunter2-secret".to_vec()),
            })
        });

        let result = client.stats().await;
        assert!(
            matches!(&result, Err(Error::Protocol(m)) if m.contains("Hit") && !m.contains("hunter2")),
            "{:?}",
            result
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_falls_back_when_socket_dir_cannot_be_created() {
        let dir = TestDir::new();
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let mut client = test_client(&dir, &dir.echo_op());
        // A path under a regular file, so the socket's directory cannot be created.
        client.config.socket_path = file.join("sub").join("op-cache.sock");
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
        let dir = TestDir::new();
        let client = test_client(&dir, &dir.failing_op());
        // Read the request, then close the connection without answering.
        fake_daemon(&client, |_| None);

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
        let dir = TestDir::new();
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
