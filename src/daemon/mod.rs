pub mod cache;
pub mod server;

use std::fs::File;
use std::io::Write;
use std::time::{Duration, Instant};

use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::error::Error;
use crate::platform::process::Detached;
use crate::platform::{fs, ipc, process};

use self::server::Server;

/// How long to wait for the pid file lock while no daemon is listening. A
/// daemon that is stopping holds the lock briefly after it stops listening.
const LOCK_TIMEOUT: Duration = Duration::from_secs(1);
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// Start the daemon in the background. `process::detach` describes how it is
/// separated from this process.
pub fn daemonize(config: Config) -> Result<(), Error> {
    // The socket, log, and pid file go in this directory, so create it if
    // it's missing and refuse it if it isn't private. A failure makes this
    // process exit with an error, so a client that started it reports that at
    // once instead of after SPAWN_TIMEOUT.
    fs::ensure_private_dir(&config.socket_dir())?;

    match process::detach()? {
        Detached::Daemon => run_daemon(config),
        Detached::Launcher => Ok(()),
    }
}

/// Run the daemon in the foreground (for debugging).
pub fn run_foreground(config: Config) -> Result<(), Error> {
    fs::ensure_private_dir(&config.socket_dir())?;

    init_logging(tracing::Level::DEBUG, true);

    let pid_lock = lock_pid_file(&config)?;
    run_daemon_inner(config, &pid_lock)
}

fn run_daemon(config: Config) -> Result<(), Error> {
    // Until stdio is redirected, an error here still reaches the terminal of
    // the client that started the daemon.
    let log = fs::open_private_file(&config.log_path())
        .map_err(|e| Error::Internal(format!("failed to open log file: {}", e)))?;
    process::redirect_stdio(&log)
        .map_err(|e| Error::Internal(format!("failed to redirect output to the log: {}", e)))?;

    // The log is a file, so it gets no terminal color codes.
    init_logging(tracing::Level::INFO, false);

    // Only the daemon that wins the lock clears the previous run's log; one
    // that loses appends its error to the running daemon's log instead.
    let pid_lock = lock_pid_file(&config)?;
    fs::truncate(&log, &config.log_path())
        .map_err(|e| Error::Internal(format!("failed to truncate log file: {}", e)))?;

    run_daemon_inner(config, &pid_lock)
}

/// Log to stderr: op-cache's own events at `level` and above, plus whatever
/// `RUST_LOG` adds. With `colors` false there are no terminal color codes;
/// otherwise tracing-subscriber's default applies, which honors `NO_COLOR`.
fn init_logging(level: tracing::Level, colors: bool) {
    let filter =
        EnvFilter::from_default_env().add_directive(format!("op_cache={}", level).parse().unwrap());
    let mut builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter);
    if !colors {
        builder = builder.with_ansi(false);
    }
    builder.init();
}

/// Take the pid file lock that keeps a second daemon from starting and write
/// this process's pid into it. The lock lasts as long as the returned file
/// stays open, so callers hold it until the daemon exits.
///
/// If a daemon is listening, a held lock fails at once. Otherwise the holder
/// may be on its way out, so this retries for up to `LOCK_TIMEOUT`.
fn lock_pid_file(config: &Config) -> Result<File, Error> {
    let deadline = Instant::now() + LOCK_TIMEOUT;
    let mut pid_file = loop {
        let file = fs::open_private_file(&config.pid_path())
            .map_err(|e| Error::Internal(format!("failed to open pid file: {}", e)))?;
        if fs::try_lock_exclusive(&file)
            .map_err(|e| Error::Internal(format!("failed to lock pid file: {}", e)))?
        {
            break file;
        }
        if is_running(config) || Instant::now() >= deadline {
            return Err(Error::AlreadyRunning);
        }
        std::thread::sleep(LOCK_RETRY_INTERVAL);
    };
    fs::truncate(&pid_file, &config.pid_path())
        .map_err(|e| Error::Internal(format!("failed to truncate pid file: {}", e)))?;
    writeln!(pid_file, "{}", std::process::id())
        .map_err(|e| Error::Internal(format!("failed to write pid: {}", e)))?;
    Ok(pid_file)
}

/// Run the server, then empty the pid file. The file itself stays, so every
/// daemon locks the same one: if it were deleted, one daemon could lock the
/// deleted file while another locks its replacement. The caller must already
/// hold the lock on `pid_lock`.
fn run_daemon_inner(config: Config, pid_lock: &File) -> Result<(), Error> {
    process::harden(config.lock_memory);

    info!("daemon starting with pid {}", std::process::id());

    let rt = crate::runtime()
        .map_err(|e| Error::Internal(format!("failed to create runtime: {}", e)))?;

    let pid_path = config.pid_path();
    let result = rt.block_on(async {
        let server = Server::new(config);
        server.run().await
    });

    if let Err(e) = fs::truncate(pid_lock, &pid_path) {
        warn!("failed to empty pid file: {}", e);
    }
    result
}

/// Check if a daemon is running by connecting to its socket. A leftover
/// socket file or pid file from a crashed daemon does not count, and neither
/// does a recycled pid.
pub fn is_running(config: &Config) -> bool {
    ipc::is_listening(&config.socket_path)
}

/// The pid recorded in the pid file, if any. Use `is_running` to tell whether
/// a daemon is running.
pub fn get_pid(config: &Config) -> Option<u32> {
    let pid_path = config.pid_path();

    if let Ok(contents) = std::fs::read_to_string(&pid_path) {
        contents.trim().parse::<u32>().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestDir, TestListener};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::path::Path;

    /// Create a socket file with nothing listening on it, which is what a
    /// daemon that crashed leaves behind. Binding a listener and closing it
    /// isn't enough: a process another test starts at that moment can hold a
    /// copy of the listener until it runs its program, and while it does,
    /// connecting succeeds.
    ///
    /// Linux and Android only: other systems may not let `mknod` create a
    /// socket file.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn create_stale_socket(path: &Path) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `path` is a NUL-terminated string that lives for the call.
        if unsafe { libc::mknod(path.as_ptr(), libc::S_IFSOCK | 0o600, 0) } != 0 {
            panic!("mknod failed: {}", std::io::Error::last_os_error());
        }
    }

    #[test]
    fn not_running_without_a_socket() {
        let dir = TestDir::new();
        assert!(!is_running(&dir.config()));
    }

    #[tokio::test]
    async fn running_when_something_listens_on_the_socket() {
        let dir = TestDir::new();
        let config = dir.config();
        let _listener = TestListener::bind(&config.socket_path);

        assert!(is_running(&config));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn not_running_when_only_a_stale_socket_file_remains() {
        use std::os::unix::fs::FileTypeExt;

        let dir = TestDir::new();
        let config = dir.config();
        create_stale_socket(&config.socket_path);
        assert!(config.socket_path.exists());
        let meta = std::fs::symlink_metadata(&config.socket_path).unwrap();
        assert!(meta.file_type().is_socket());

        assert!(!is_running(&config));
    }

    #[test]
    fn pid_lock_is_exclusive() {
        let dir = TestDir::new();
        let config = dir.config();

        let _held = lock_pid_file(&config).unwrap();
        assert_eq!(
            std::fs::read_to_string(config.pid_path()).unwrap(),
            format!("{}\n", std::process::id())
        );

        let err = lock_pid_file(&config).unwrap_err();
        assert!(err
            .to_string()
            .contains("another daemon is already running"));
    }

    #[test]
    fn pid_lock_waits_for_a_holder_that_is_not_listening() {
        let dir = TestDir::new();
        let config = dir.config();

        let held = lock_pid_file(&config).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });

        lock_pid_file(&config).unwrap();
        release.join().unwrap();
    }
}
