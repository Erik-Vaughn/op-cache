use std::time::{Duration, Instant};

use crate::config::Config;
use crate::daemon;
use crate::error::Error;
use crate::fsutil;

const SPAWN_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Spawn the daemon if not already running
pub fn ensure_daemon_running(config: &Config) -> Result<(), Error> {
    // Never talk to a socket in a directory other users can write to.
    fsutil::ensure_private_dir(config.socket_dir())?;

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

    // Spawn the daemon process - it will fork and daemonize itself
    std::process::Command::new(exe_path)
        .arg("daemon")
        .spawn()
        .map_err(|e| Error::SpawnFailed(format!("failed to spawn daemon: {}", e)))?;

    Ok(())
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
