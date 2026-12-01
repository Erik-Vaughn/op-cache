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

    // Write PID file
    let pid_path = config.pid_path();
    let mut pid_file = fsutil::open_private_file(&pid_path)
        .and_then(|file| file.set_len(0).map(|()| file))
        .map_err(|e| Error::Internal(format!("failed to create pid file: {}", e)))?;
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
        // SAFETY: mlockall only takes flags.
        if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
            warn!(
                "lock_memory is set but mlockall failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Check if daemon is running by checking PID file and process
pub fn is_running(config: &Config) -> bool {
    let pid_path = config.pid_path();

    if !pid_path.exists() {
        return false;
    }

    if let Ok(contents) = std::fs::read_to_string(&pid_path) {
        if let Ok(pid) = contents.trim().parse::<i32>() {
            unsafe {
                return libc::kill(pid, 0) == 0;
            }
        }
    }

    false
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
