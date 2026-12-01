pub mod cache;
pub mod server;

use std::io::Write;

use fork::{daemon, Fork};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::error::Error;
use crate::fsutil;

use self::server::Server;

/// Daemonize and run the server.
/// Uses traditional double-fork daemonization which is safe because
/// the daemon is just a cache server - it doesn't need D-Bus or any
/// session resources.
pub fn daemonize(config: Config) -> Result<(), Error> {
    // Validate before forking so a failure reaches the terminal.
    fsutil::ensure_private_dir(config.socket_dir())?;

    match daemon(false, false) {
        Ok(Fork::Parent(_)) => {
            // Parent exits immediately
            Ok(())
        }
        Ok(Fork::Child) => {
            // Child continues as daemon
            run_daemon(config)
        }
        Err(e) => Err(Error::SpawnFailed(format!("fork failed: {}", e))),
    }
}

/// Run the daemon in the foreground (for testing/debugging)
pub fn run_foreground(config: Config) -> Result<(), Error> {
    fsutil::ensure_private_dir(config.socket_dir())?;

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::from_default_env().add_directive("op_cache=debug".parse().unwrap()),
        )
        .init();

    run_daemon_inner(config)
}

fn run_daemon(config: Config) -> Result<(), Error> {
    // Setup logging to file
    let log_path = config.log_path();
    let file = fsutil::open_private_file(&log_path)
        .and_then(|file| file.set_len(0).map(|()| file))
        .map_err(|e| Error::Internal(format!("failed to create log file: {}", e)))?;

    tracing_subscriber::fmt()
        .with_writer(std::sync::Mutex::new(file))
        .with_env_filter(
            EnvFilter::from_default_env().add_directive("op_cache=info".parse().unwrap()),
        )
        .init();

    run_daemon_inner(config)
}

fn run_daemon_inner(config: Config) -> Result<(), Error> {
    harden_process(&config);

    // The pid file doubles as a lock so only one daemon runs. Take it before
    // touching the socket, and hold it (by keeping `pid_file` open) until exit.
    let pid_path = config.pid_path();
    let mut pid_file = fsutil::open_private_file(&pid_path)
        .map_err(|e| Error::Internal(format!("failed to open pid file: {}", e)))?;
    if !fsutil::try_lock_exclusive(&pid_file)
        .map_err(|e| Error::Internal(format!("failed to lock pid file: {}", e)))?
    {
        return Err(Error::Internal("another daemon is already running".into()));
    }
    pid_file
        .set_len(0)
        .map_err(|e| Error::Internal(format!("failed to truncate pid file: {}", e)))?;
    writeln!(pid_file, "{}", std::process::id())
        .map_err(|e| Error::Internal(format!("failed to write pid: {}", e)))?;

    info!("daemon starting with pid {}", std::process::id());

    // Create tokio runtime
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Internal(format!("failed to create runtime: {}", e)))?;

    // Run server
    rt.block_on(async {
        let server = Server::new(config);
        server.run().await
    })
}

/// Keep secrets out of core dumps, out of ptrace/`/proc/<pid>/mem` reach of
/// other same-user processes, and (optionally) out of swap. Each step is best
/// effort: a failure is logged and the daemon keeps running.
fn harden_process(config: &Config) {
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `no_core` is a valid rlimit that lives for the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        warn!(
            "could not disable core dumps: {}",
            std::io::Error::last_os_error()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: PR_SET_DUMPABLE takes one integer argument.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            warn!(
                "could not mark the daemon non-dumpable: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    if config.lock_memory {
        lock_all_memory();
    }
}

/// Lock all current and future pages so secrets never reach swap. With
/// MCL_FUTURE every later allocation must be locked too, and an allocation
/// past a finite RLIMIT_MEMLOCK fails and aborts the daemon, so lock only
/// when the limit can be made unlimited.
fn lock_all_memory() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable rlimit for the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        warn!(
            "lock_memory is set but RLIMIT_MEMLOCK could not be read: {}; memory is not locked",
            std::io::Error::last_os_error()
        );
        return;
    }

    if limit.rlim_max != libc::RLIM_INFINITY {
        warn!(
            "lock_memory is set but the RLIMIT_MEMLOCK hard limit is {} KiB, not unlimited; \
             memory is not locked",
            limit.rlim_max / 1024
        );
        return;
    }

    if limit.rlim_cur != libc::RLIM_INFINITY {
        let unlimited = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: `unlimited` is a valid rlimit that lives for the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited) } != 0 {
            warn!(
                "lock_memory is set but RLIMIT_MEMLOCK could not be raised to unlimited: {}; \
                 memory is not locked",
                std::io::Error::last_os_error()
            );
            return;
        }
    }

    // SAFETY: mlockall only takes flags.
    if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
        warn!(
            "lock_memory is set but mlockall failed: {}",
            std::io::Error::last_os_error()
        );
    } else {
        info!("locked all daemon memory");
    }
}

/// Check if a daemon is running by connecting to its socket. A leftover
/// socket file or pid file from a crashed daemon does not count, and neither
/// does a recycled pid.
pub fn is_running(config: &Config) -> bool {
    std::os::unix::net::UnixStream::connect(&config.socket_path).is_ok()
}

/// Get the PID of the running daemon
pub fn get_pid(config: &Config) -> Option<i32> {
    let pid_path = config.pid_path();

    if let Ok(contents) = std::fs::read_to_string(&pid_path) {
        contents.trim().parse::<i32>().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn config_in(dir: &std::path::Path) -> Config {
        Config {
            socket_path: dir.join("op-cache.sock"),
            ..Config::default()
        }
    }

    #[test]
    fn not_running_without_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_running(&config_in(dir.path())));
    }

    #[test]
    fn running_when_something_listens_on_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        let _listener = UnixListener::bind(&config.socket_path).unwrap();

        assert!(is_running(&config));
    }

    #[test]
    fn not_running_when_only_a_stale_socket_file_remains() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        drop(UnixListener::bind(&config.socket_path).unwrap());
        assert!(config.socket_path.exists());

        assert!(!is_running(&config));
    }

    #[test]
    fn not_running_when_pid_file_names_a_live_process_but_no_socket() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        std::fs::write(config.pid_path(), format!("{}\n", std::process::id())).unwrap();

        assert!(!is_running(&config));
    }
}
