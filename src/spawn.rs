use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::daemon;
use crate::error::Error;
use crate::fsutil;

const SPAWN_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Spawn the daemon if not already running
pub fn ensure_daemon_running(config: &Config) -> Result<(), Error> {
    // Never talk to a socket in a directory other users can write to. A
    // directory that can't be created means the daemon can't be started, so
    // that is reported as `SpawnFailed`, and `read` falls back to `op`.
    fsutil::ensure_private_dir(config.socket_dir()).map_err(|e| match e {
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

/// Whether `name` is one of the variables `op` reads its settings and
/// tokens from, which all start with `OP_`.
fn is_op_var(name: &OsStr) -> bool {
    name.as_bytes().starts_with(b"OP_")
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

    while start.elapsed() < SPAWN_TIMEOUT {
        if config.socket_path.exists() {
            if let Ok(stream) = std::os::unix::net::UnixStream::connect(&config.socket_path) {
                // Don't keep polling a socket that someone else owns.
                fsutil::verify_peer(&stream)?;
                return Ok(());
            }
        }
        std::thread::sleep(POLL_INTERVAL);
    }

    Err(Error::DaemonStartTimeout(config.log_path()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
