pub mod cache;
pub mod server;

use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::error::Error;
use crate::fsutil;

use self::server::Server;

/// Start the daemon in the background with the traditional double fork: the
/// first child starts a new session, and its own child, which isn't a session
/// leader and so can never gain a controlling terminal, becomes the daemon.
/// The daemon never runs `op` and reads no input, so it needs no terminal.
/// This process waits for the first child, so it exits with an error if any
/// step before the daemon exists fails.
pub fn daemonize(config: Config) -> Result<(), Error> {
    // The socket, log, and pid file go in this directory, so create it if
    // it's missing and refuse it if it isn't private. A failure makes this
    // process exit with an error, so a client that started it reports that at
    // once instead of after SPAWN_TIMEOUT.
    fsutil::ensure_private_dir(config.socket_dir())?;

    // stdin, stdout, and stderr stay open across both forks, so an error
    // still reaches the terminal; `run_daemon` redirects them once the log
    // file is open.
    if let Some(child) = fork_process()? {
        let status = wait_for(child)?;
        if !status.success() {
            // The child has already printed its error.
            std::process::exit(status.code().unwrap_or(1));
        }
        return Ok(());
    }

    // SAFETY: setsid takes no arguments.
    if unsafe { libc::setsid() } == -1 {
        return Err(Error::SpawnFailed(format!(
            "setsid failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // Run from / so the daemon doesn't keep the client's working directory in
    // use.
    std::env::set_current_dir("/")
        .map_err(|e| Error::SpawnFailed(format!("failed to change to /: {}", e)))?;

    match fork_process()? {
        // The first child's work is done.
        Some(_) => Ok(()),
        None => run_daemon(config),
    }
}

/// fork(2): the child's pid in the parent, and `None` in the child.
fn fork_process() -> Result<Option<libc::pid_t>, Error> {
    // SAFETY: `main` calls `daemonize` before it starts a runtime or any other
    // thread, so the process is single-threaded and the child can keep
    // running Rust code.
    match unsafe { libc::fork() } {
        -1 => Err(Error::SpawnFailed(format!(
            "fork failed: {}",
            std::io::Error::last_os_error()
        ))),
        0 => Ok(None),
        pid => Ok(Some(pid)),
    }
}

/// Wait for the child `pid` to exit.
fn wait_for(pid: libc::pid_t) -> Result<ExitStatus, Error> {
    let mut status = 0;
    // SAFETY: `status` is a valid, writable int for the call.
    if unsafe { libc::waitpid(pid, &mut status, 0) } == -1 {
        return Err(Error::SpawnFailed(format!(
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(ExitStatus::from_raw(status))
}

/// Run the daemon in the foreground (for testing/debugging)
pub fn run_foreground(config: Config) -> Result<(), Error> {
    fsutil::ensure_private_dir(config.socket_dir())?;

    init_logging(tracing::Level::DEBUG, true);

    let _pid_lock = lock_pid_file(&config)?;
    run_daemon_inner(config)
}

fn run_daemon(config: Config) -> Result<(), Error> {
    // Until stdio is redirected, an error here still reaches the terminal of
    // the client that started the daemon.
    let log = fsutil::open_private_file(&config.log_path())
        .map_err(|e| Error::Internal(format!("failed to open log file: {}", e)))?;
    redirect_stdio(&log)
        .map_err(|e| Error::Internal(format!("failed to redirect output to the log: {}", e)))?;

    // The log is a file, so it gets no terminal color codes.
    init_logging(tracing::Level::INFO, false);

    // Only the daemon that wins the lock clears the previous run's log; one
    // that loses appends its error to the running daemon's log instead.
    let _pid_lock = lock_pid_file(&config)?;
    log.set_len(0)
        .map_err(|e| Error::Internal(format!("failed to truncate log file: {}", e)))?;

    run_daemon_inner(config)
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

/// Point stdin at /dev/null and stdout and stderr at `log`. The daemon then
/// stops holding the client's terminal or pipe open, and what it prints
/// (returned errors, panics, allocation-failure aborts) lands in the log.
fn redirect_stdio(log: &File) -> std::io::Result<()> {
    let null = File::open("/dev/null")?;
    for (source, target) in [
        (null.as_raw_fd(), libc::STDIN_FILENO),
        (log.as_raw_fd(), libc::STDOUT_FILENO),
        (log.as_raw_fd(), libc::STDERR_FILENO),
    ] {
        // SAFETY: both fds are open for the duration of the call.
        if unsafe { libc::dup2(source, target) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Take the pid file lock that keeps a second daemon from starting and write
/// this process's pid into it. The lock lasts as long as the returned file
/// stays open, so callers hold it until the daemon exits.
fn lock_pid_file(config: &Config) -> Result<File, Error> {
    let mut pid_file = fsutil::open_private_file(&config.pid_path())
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
    Ok(pid_file)
}

/// Run the server. The caller must already hold the pid file lock.
fn run_daemon_inner(config: Config) -> Result<(), Error> {
    harden_process(&config);

    info!("daemon starting with pid {}", std::process::id());

    let rt = crate::runtime()
        .map_err(|e| Error::Internal(format!("failed to create runtime: {}", e)))?;

    rt.block_on(async {
        let server = Server::new(config);
        server.run().await
    })
}

/// Keep secrets out of core dumps, out of ptrace/`/proc/<pid>/mem` reach of
/// other same-user processes (Linux and Android only), and (optionally) out
/// of swap. Each step is best effort: a failure is logged and the daemon
/// keeps running.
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
    use std::path::Path;

    fn config_in(dir: &Path) -> Config {
        Config {
            socket_path: dir.join("op-cache.sock"),
            ..Config::default()
        }
    }

    /// Create a socket file with nothing listening on it, which is what a
    /// daemon that crashed leaves behind. Binding a listener and closing it
    /// isn't enough: a process another test starts at that moment can hold a
    /// copy of the listener until it runs its program, and while it does,
    /// connecting succeeds.
    ///
    /// Linux and Android only: other systems, such as macOS, may not let
    /// `mknod` create a socket file.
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

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn not_running_when_only_a_stale_socket_file_remains() {
        use std::os::unix::fs::FileTypeExt;

        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        create_stale_socket(&config.socket_path);
        assert!(config.socket_path.exists());
        let meta = std::fs::symlink_metadata(&config.socket_path).unwrap();
        assert!(meta.file_type().is_socket());

        assert!(!is_running(&config));
    }

    #[test]
    fn not_running_when_pid_file_names_a_live_process_but_no_socket() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        std::fs::write(config.pid_path(), format!("{}\n", std::process::id())).unwrap();

        assert!(!is_running(&config));
    }

    #[test]
    fn pid_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());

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
}
