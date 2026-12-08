//! Process-level operations: starting the daemon, redirecting its output,
//! hardening it, catching the console closing, running a command, and the
//! default pipe name.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, IntoRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::process::Command;
use std::ptr;

use anyhow::anyhow;
use tokio::signal::windows::{ctrl_close, CtrlClose};
use tracing::warn;
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, SetStdHandle, CTRL_BREAK_EVENT, CTRL_C_EVENT, STD_ERROR_HANDLE,
    STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP,
    CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
};

use super::{current_identity, fs, ipc, owned, wide};
use crate::error::Error;

/// The exit code of a daemon that found another one holding the pid lock.
pub const ALREADY_RUNNING_EXIT_CODE: i32 = 3;

/// A daemon that `spawn_daemon` started.
pub struct SpawnedDaemon {
    process: OwnedHandle,
}

impl SpawnedDaemon {
    /// Why the daemon exited before it started listening, if it did. One that
    /// lost the race to another daemon is not a failure: the other one is
    /// about to listen.
    pub fn early_exit(&mut self) -> Option<String> {
        let process = self.process.as_raw_handle();
        // SAFETY: `process` is open while `self` is borrowed, and a zero
        // timeout only checks its state.
        if unsafe { WaitForSingleObject(process, 0) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0;
        // SAFETY: `process` is open and `code` is writable.
        if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
            return None;
        }
        if code == ALREADY_RUNNING_EXIT_CODE as u32 {
            return None;
        }
        Some(format!(
            "it exited with code {} before it started listening; see the log in {}",
            code,
            fs::app_dir().display()
        ))
    }
}

/// Run this executable's `daemon` command, leaving out of its environment
/// each variable whose name `remove` accepts.
///
/// The daemon gets no console and inherits no handles, so it never holds the
/// client's terminal or output pipe open. `std::process::Command` always lets
/// the child inherit handles, so this calls `CreateProcessW` itself.
pub fn spawn_daemon(remove: fn(&OsStr) -> bool) -> Result<SpawnedDaemon, Error> {
    let failed = |e: io::Error| Error::SpawnFailed(e.to_string());

    let exe_path = std::env::current_exe()
        .map_err(|e| Error::SpawnFailed(format!("failed to get executable path: {}", e)))?;
    let application = wide(exe_path.as_os_str()).map_err(failed)?;
    let mut command_line = OsString::from("\"");
    command_line.push(&exe_path);
    command_line.push("\" daemon");
    let mut command_line = wide(&command_line).map_err(failed)?;
    let environment = environment_block(std::env::vars_os(), remove);
    let directory = wide(fs::app_dir().as_os_str()).map_err(failed)?;

    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every string is NUL-terminated, the environment block ends in an
    // empty entry, and all of them and both structs live for the call.
    if unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &startup,
            &mut info,
        )
    } == 0
    {
        return Err(failed(io::Error::last_os_error()));
    }

    // SAFETY: CreateProcessW succeeded, so both handles are new and unowned.
    // The thread handle is not needed and is closed at once.
    let process = unsafe {
        drop(owned(info.hThread));
        owned(info.hProcess)
    }
    .map_err(failed)?;
    Ok(SpawnedDaemon { process })
}

/// The environment block `CreateProcessW` takes: `name=value` entries sorted
/// by name without regard to case, each ending in a NUL, then one more NUL.
fn environment_block(
    vars: impl Iterator<Item = (OsString, OsString)>,
    remove: fn(&OsStr) -> bool,
) -> Vec<u16> {
    let mut kept: Vec<_> = vars.filter(|(name, _)| !remove(name)).collect();
    kept.sort_by_cached_key(|(name, _)| name.to_string_lossy().to_uppercase());

    let mut block = Vec::new();
    for (name, value) in kept {
        block.extend(name.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// What the calling process does after `detach`.
pub enum Detached {
    /// Carry on as the daemon.
    Daemon,
    /// Return: the daemon is a different process. Windows never needs this.
    #[allow(dead_code)]
    Launcher,
}

/// `spawn_daemon` already started this process detached.
pub fn detach() -> Result<Detached, Error> {
    Ok(Detached::Daemon)
}

/// Point stdin at `NUL` and stdout and stderr at `log`, so what the daemon
/// prints (returned errors, panics) lands in the log. The handles stay open
/// for the life of the process.
pub fn redirect_stdio(log: &File) -> io::Result<()> {
    let handles = [
        (STD_INPUT_HANDLE, File::open("NUL")?),
        (STD_OUTPUT_HANDLE, log.try_clone()?),
        (STD_ERROR_HANDLE, log.try_clone()?),
    ];
    for (target, file) in handles {
        // SAFETY: the handle is open, and `into_raw_handle` means nothing
        // closes it.
        if unsafe { SetStdHandle(target, file.into_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Keep the daemon's heap, where the secrets are, out of Windows error
/// reports. Windows has no way to lock all of a process's memory, so
/// `lock_memory` only logs a warning.
pub fn harden(lock_memory: bool) {
    // SAFETY: WerSetFlags only takes flags.
    let result = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
    if result < 0 {
        warn!(
            "could not keep memory out of error reports: HRESULT {:#010x}",
            result
        );
    }
    if lock_memory {
        warn!("lock_memory is set but this system can't lock all memory; memory is not locked");
    }
}

/// Start catching the console closing, the system's request to stop. This must
/// run on a Tokio runtime.
pub fn terminate_signal() -> Result<CtrlClose, Error> {
    ctrl_close()
        .map_err(|e| Error::Internal(format!("failed to register console close handler: {}", e)))
}

/// Tells Windows that Ctrl+C and Ctrl+Break are handled. A handler function,
/// unlike the flag that turns Ctrl+C off, isn't inherited by child processes.
unsafe extern "system" fn ignore_interrupts(event: u32) -> BOOL {
    BOOL::from(event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT)
}

/// Run the given command and environment, then exit with its exit code.
/// Windows can't replace a process, so this one waits, leaving Ctrl+C to the
/// command. This function does not return on success.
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
    // SAFETY: the handler only compares its argument. If it can't be added,
    // Ctrl+C stops this process too, and the command still gets it.
    unsafe { SetConsoleCtrlHandler(Some(ignore_interrupts), 1) };
    let status = cmd
        .status()
        .map_err(|e| anyhow!("failed to run command: {}", e))?;
    std::process::exit(status.code().unwrap_or(1));
}

/// An `OsString` holding exactly `bytes`, or `None` if the system can't hold
/// them. Windows holds only text, so `bytes` must be UTF-8.
pub fn os_string_from_bytes(bytes: Vec<u8>) -> Option<OsString> {
    String::from_utf8(bytes).ok().map(OsString::from)
}

/// A pipe named after the user's SID. Pipe names are shared by the whole
/// machine, and an elevated process only trusts an elevated daemon, so it gets
/// a name of its own. If the identity can't be read, the name is generic, and
/// the peer checks still apply.
pub fn default_socket_path() -> PathBuf {
    let name = match current_identity() {
        Ok(us) if us.elevated => format!("op-cache-{}-elevated", us.sid),
        Ok(us) => format!("op-cache-{}", us.sid),
        Err(_) => "op-cache".to_string(),
    };
    PathBuf::from(format!("{}{}", ipc::PIPE_PREFIX, name))
}
