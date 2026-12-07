use std::ffi::OsStr;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::daemon;
use crate::error::Error;
use crate::platform::process::SpawnedDaemon;
use crate::platform::{fs, process};

const SPAWN_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Spawn the daemon if not already running
pub fn ensure_daemon_running(config: &Config) -> Result<(), Error> {
    // Never talk to a socket in a directory other users can write to. A
    // directory that can't be created means the daemon can't be started, so
    // that is reported as `SpawnFailed`, and `read` falls back to `op`.
    fs::ensure_private_dir(&config.socket_dir()).map_err(|e| match e {
        Error::Internal(msg) => Error::SpawnFailed(msg),
        other => other,
    })?;

    if daemon::is_running(config) {
        return Ok(());
    }

    let spawned = start_daemon()?;
    wait_for_daemon(config, spawned)
}

/// Start a daemon process.
fn start_daemon() -> Result<SpawnedDaemon, Error> {
    // Under `cargo test`, `current_exe()` is the test binary, and running it
    // with `daemon` runs every test whose name contains "daemon" instead of
    // starting one. Some of those tests reach this function themselves, so
    // each run would start another. Tests therefore never start a daemon.
    if cfg!(test) {
        return Err(Error::SpawnFailed("tests never start a daemon".to_string()));
    }

    // The daemon never runs `op`, so it gets none of `op`'s variables. They
    // can hold tokens, which it would otherwise keep until it stops.
    process::spawn_daemon(is_op_var)
}

/// Whether `name` starts with `OP_`, the prefix of every variable `op` reads
/// its settings and tokens from. Windows ignores case in variable names, so
/// there this does too.
fn is_op_var(name: &OsStr) -> bool {
    match name.as_encoded_bytes().get(..3) {
        Some(prefix) if cfg!(windows) => prefix.eq_ignore_ascii_case(b"OP_"),
        Some(prefix) => prefix == b"OP_",
        None => false,
    }
}

fn wait_for_daemon(config: &Config, mut spawned: SpawnedDaemon) -> Result<(), Error> {
    let start = Instant::now();

    // The request that follows checks the peer before sending anything, so a
    // socket another user listens on still fails closed.
    while start.elapsed() < SPAWN_TIMEOUT {
        if daemon::is_running(config) {
            return Ok(());
        }
        if let Some(reason) = spawned.early_exit() {
            return Err(Error::SpawnFailed(reason));
        }
        std::thread::sleep(POLL_INTERVAL);
    }

    Err(Error::DaemonStartTimeout(config.log_path()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    fn config_in(dir: &Path) -> Config {
        Config {
            socket_path: dir.join("op-cache.sock"),
            ..Config::default()
        }
    }

    #[test]
    fn running_daemon_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        let _listener = std::os::unix::net::UnixListener::bind(&config.socket_path).unwrap();

        // `start_daemon` always fails under test, so Ok means none was started.
        ensure_daemon_running(&config).unwrap();
    }

    #[test]
    fn insecure_socket_dir_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();

        let result = ensure_daemon_running(&config_in(dir.path()));
        assert!(
            matches!(result, Err(Error::InsecurePath(_))),
            "{:?}",
            result
        );
    }

    #[test]
    fn op_variables_are_recognized() {
        for name in [
            "OP_ACCOUNT",
            "OP_SERVICE_ACCOUNT_TOKEN",
            "OP_CONNECT_HOST",
            "OP_CONNECT_TOKEN",
            "OP_CONFIG_DIR",
            "OP_SESSION_abc123",
        ] {
            assert!(is_op_var(OsStr::new(name)), "{}", name);
        }
        assert!(is_op_var(OsStr::from_bytes(b"OP_\xff")));
        for name in ["PATH", "HOME", "OPENSSL_CONF", "OP", "MY_OP_TOKEN"] {
            assert!(!is_op_var(OsStr::new(name)), "{}", name);
        }
        assert_eq!(is_op_var(OsStr::new("op_account")), cfg!(windows));
    }
}
