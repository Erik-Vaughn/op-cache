//! Process-level operations: starting and detaching the daemon, redirecting
//! its output, hardening it, catching SIGTERM, running a command in place of
//! this one, and the settings that depend on the user and the system, such as
//! the default socket path.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command, ExitStatus};

use anyhow::bail;
use tokio::signal::unix::{signal, Signal, SignalKind};
use tracing::{info, warn};

use super::effective_uid;
use super::ipc::MAX_SOCKET_PATH_LEN;
use crate::error::Error;

/// A daemon that `spawn_daemon` started.
pub struct SpawnedDaemon;

impl SpawnedDaemon {
    /// Why the daemon exited before it started listening, if that is known.
    /// Here it never is: the daemon is a grandchild of this process, and
    /// `spawn_daemon` has already waited for the launcher.
    pub fn early_exit(&mut self) -> Option<String> {
        None
    }
}

/// Run this executable's `daemon` command, leaving out of its environment
/// each variable whose name `remove` accepts.
pub fn spawn_daemon(remove: fn(&OsStr) -> bool) -> Result<SpawnedDaemon, Error> {
    let exe_path = std::env::current_exe()
        .map_err(|e| Error::SpawnFailed(format!("failed to get executable path: {}", e)))?;

    let mut cmd = Command::new(exe_path);
    cmd.arg("daemon");
    for (name, _) in std::env::vars_os() {
        if remove(&name) {
            cmd.env_remove(name);
        }
    }

    // The launcher forks the daemon and exits at once. Waiting for it means
    // it never lingers as a defunct child of the command `run` executes, and
    // a launcher that fails is reported now instead of when the wait for the
    // daemon times out.
    let status = cmd
        .status()
        .map_err(|e| Error::SpawnFailed(e.to_string()))?;
    if !status.success() {
        return Err(Error::SpawnFailed(format!(
            "the launcher failed ({})",
            status
        )));
    }
    Ok(SpawnedDaemon)
}

/// What the calling process does after `detach`.
pub enum Detached {
    /// Carry on as the daemon.
    Daemon,
    /// Return: the daemon is a different process.
    Launcher,
}

/// Detach from the client with the traditional double fork: the first child
/// starts a new session, and its own child, which isn't a session leader and
/// so can never gain a controlling terminal, becomes the daemon. The daemon
/// never runs `op` and reads no input, so it needs no terminal. This process
/// waits for the first child, so it exits with an error if any step before the
/// daemon exists fails. Call this only while the process has a single thread.
pub fn detach() -> Result<Detached, Error> {
    // stdin, stdout, and stderr stay open across both forks, so an error
    // still reaches the terminal; the daemon redirects them once its log file
    // is open.
    if let Some(child) = fork_process()? {
        let status = wait_for(child)?;
        if !status.success() {
            // The child has already printed its error.
            std::process::exit(status.code().unwrap_or(1));
        }
        return Ok(Detached::Launcher);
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
        Some(_) => Ok(Detached::Launcher),
        None => Ok(Detached::Daemon),
    }
}

/// fork(2): the child's pid in the parent, and `None` in the child.
fn fork_process() -> Result<Option<libc::pid_t>, Error> {
    // SAFETY: only `detach` calls this, and `main` reaches it through
    // `daemonize` before it starts a runtime or any other thread, so the
    // process is single-threaded and the child can keep running Rust code.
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

/// Point stdin at /dev/null and stdout and stderr at `log`. The daemon then
/// stops holding the client's terminal or pipe open, and what it prints
/// (returned errors, panics, allocation-failure aborts) lands in the log.
pub fn redirect_stdio(log: &File) -> std::io::Result<()> {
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

/// Keep secrets out of core dumps, out of ptrace/`/proc/<pid>/mem` reach of
/// other same-user processes, and (with `lock_memory`) out of swap. Each step
/// is best effort: a failure is logged and the daemon keeps running.
pub fn harden(lock_memory: bool) {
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

    // SAFETY: PR_SET_DUMPABLE takes one integer argument.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        warn!(
            "could not mark the daemon non-dumpable: {}",
            std::io::Error::last_os_error()
        );
    }

    if lock_memory {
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

/// Start catching SIGTERM, the system's request to stop. This must run on a
/// Tokio runtime.
pub fn terminate_signal() -> Result<Signal, Error> {
    signal(SignalKind::terminate())
        .map_err(|e| Error::Internal(format!("failed to register SIGTERM handler: {}", e)))
}

/// Replace the current process with the given command and environment.
/// This function does not return on success.
pub fn run_command(
    program: &OsStr,
    args: &[OsString],
    env: &[(OsString, OsString)],
) -> anyhow::Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.env_clear();
    for (k, v) in env {
        cmd.env(k, v);
    }
    // exec replaces the process; if it returns, something went wrong
    let err = cmd.exec();
    bail!("failed to run command: {}", err)
}

/// An `OsString` holding exactly `bytes`, or `None` if the system can't hold
/// them. Unix holds any bytes.
pub fn os_string_from_bytes(bytes: Vec<u8>) -> Option<OsString> {
    Some(OsString::from_vec(bytes))
}

/// Prefer `$XDG_RUNTIME_DIR` (a per-user 0700 tmpfs); if it is unset,
/// relative, or too long to hold a socket, use a per-user directory under
/// `/tmp`, so the default always passes `ipc::check_socket_path`. Either way
/// op-cache gets a directory of its own, which `fs::ensure_private_dir`
/// creates with mode 0700. One that already exists and isn't private, such as
/// a `/tmp/op-cache-<uid>` made by another user, is refused.
pub fn default_socket_path() -> PathBuf {
    socket_path_for(std::env::var_os("XDG_RUNTIME_DIR"), effective_uid())
}

fn socket_path_for(xdg_runtime_dir: Option<OsString>, euid: u32) -> PathBuf {
    const FILE_NAME: &str = "op-cache.sock";

    xdg_runtime_dir
        .map(PathBuf::from)
        .filter(|xdg| xdg.is_absolute())
        .map(|xdg| xdg.join("op-cache").join(FILE_NAME))
        .filter(|path| path.as_os_str().len() <= MAX_SOCKET_PATH_LEN)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/op-cache-{}", euid)).join(FILE_NAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_command_reports_a_missing_program() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");

        let err = run_command(missing.as_os_str(), &[], &[]).unwrap_err();
        assert!(err.to_string().contains("failed to run command"), "{}", err);
    }

    #[test]
    fn socket_path_uses_xdg_runtime_dir() {
        let path = socket_path_for(Some("/run/user/1000".into()), 1000);
        assert_eq!(path, PathBuf::from("/run/user/1000/op-cache/op-cache.sock"));
    }

    #[test]
    fn socket_path_falls_back_to_per_user_tmp_dir() {
        let path = socket_path_for(None, 1234);
        assert_eq!(path, PathBuf::from("/tmp/op-cache-1234/op-cache.sock"));
    }

    #[test]
    fn socket_path_ignores_relative_xdg_runtime_dir() {
        let path = socket_path_for(Some("relative/dir".into()), 1234);
        assert_eq!(path, PathBuf::from("/tmp/op-cache-1234/op-cache.sock"));
    }

    #[test]
    fn socket_path_ignores_xdg_runtime_dir_too_long_for_a_socket() {
        let room = MAX_SOCKET_PATH_LEN - "/op-cache/op-cache.sock".len();
        let longest = format!("/{}", "a".repeat(room - 1));

        let path = socket_path_for(Some(longest.clone().into()), 1234);
        assert!(path.starts_with(&longest), "{:?}", path);
        assert_eq!(path.as_os_str().len(), MAX_SOCKET_PATH_LEN);

        let path = socket_path_for(Some(format!("{}a", longest).into()), 1234);
        assert_eq!(path, PathBuf::from("/tmp/op-cache-1234/op-cache.sock"));
    }

    #[test]
    fn socket_path_ignores_empty_xdg_runtime_dir() {
        let path = socket_path_for(Some("".into()), 1234);
        assert_eq!(path, PathBuf::from("/tmp/op-cache-1234/op-cache.sock"));
    }
}
