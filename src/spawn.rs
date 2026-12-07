use std::ffi::OsStr;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::daemon;
use crate::error::Error;
use crate::platform::fs;

const SPAWN_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Spawn the daemon if not already running
pub fn ensure_daemon_running(config: &Config) -> Result<(), Error> {
    // Never talk to a socket in a directory other users can write to. A
    // directory that can't be created means the daemon can't be started, so
    // that is reported as `SpawnFailed`, and `read` falls back to `op`.
    fs::ensure_private_dir(config.socket_dir()).map_err(|e| match e {
        Error::Internal(msg) => Error::SpawnFailed(msg),
        other => other,
    })?;

    if daemon::is_running(config) {
        return Ok(());
    }

    spawn_daemon()?;
    wait_for_daemon(config)
}

#[cfg(not(test))]
fn spawn_daemon() -> Result<(), Error> {
    let exe_path = std::env::current_exe()
        .map_err(|e| Error::SpawnFailed(format!("failed to get executable path: {}", e)))?;

    let mut cmd = std::process::Command::new(exe_path);
    cmd.arg("daemon");
    // The daemon never runs `op`, so it gets none of `op`'s variables. They
    // can hold tokens, which it would otherwise keep until it stops.
    for (name, _) in std::env::vars_os() {
        if is_op_var(&name) {
            cmd.env_remove(name);
        }
    }

    // The launcher forks the daemon and exits at once. Waiting for it means
    // it never lingers as a defunct child of the command `run` executes, and
    // a launcher that fails is reported now instead of after SPAWN_TIMEOUT.
    let status = cmd
        .status()
        .map_err(|e| Error::SpawnFailed(e.to_string()))?;
    if !status.success() {
        return Err(Error::SpawnFailed(format!(
            "the launcher failed ({})",
            status
        )));
    }
    Ok(())
}

/// Whether `name` starts with `OP_`, the prefix of every variable `op` reads
/// its settings and tokens from.
fn is_op_var(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b"OP_")
}

/// Under `cargo test`, `current_exe()` is the test binary, and running it
/// with `daemon` runs every test whose name contains "daemon" instead of
/// starting one. Some of those tests reach this function themselves, so each
/// run would start another. Tests therefore never start a daemon.
#[cfg(test)]
fn spawn_daemon() -> Result<(), Error> {
    Err(Error::SpawnFailed("tests never start a daemon".to_string()))
}

fn wait_for_daemon(config: &Config) -> Result<(), Error> {
    let start = Instant::now();

    // The request that follows checks the peer before sending anything, so a
    // socket another user listens on still fails closed.
    while start.elapsed() < SPAWN_TIMEOUT {
        if daemon::is_running(config) {
            return Ok(());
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

        // `spawn_daemon` always fails under test, so Ok means none was started.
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
        for name in ["PATH", "HOME", "OPENSSL_CONF", "op_account", "MY_OP_TOKEN"] {
            assert!(!is_op_var(OsStr::new(name)), "{}", name);
        }
    }
}
