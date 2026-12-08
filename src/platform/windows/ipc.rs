//! The connection between client and daemon: a named pipe, with checks that
//! the process at the other end runs as the same user at the same elevation.

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, HANDLE};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

use super::{current_identity, owner_sid, process_identity, Identity, SecurityDescriptor};
use crate::error::Error;

/// The client's end of a connection.
pub type ClientStream = NamedPipeClient;
/// The daemon's end of a connection.
pub type ServerStream = NamedPipeServer;

pub(super) const PIPE_PREFIX: &str = r"\\.\pipe\";

/// The longest pipe name Windows accepts, prefix included, in UTF-16 units.
pub const MAX_SOCKET_PATH_LEN: usize = 256;

const BUSY_RETRY_DELAY: Duration = Duration::from_millis(10);
const BUSY_RETRIES: u32 = 100;

/// Check that `path` names a local pipe. The part after the prefix also names
/// the pid and log files, so it has to be usable as a file name.
pub fn check_socket_path(path: &Path) -> anyhow::Result<()> {
    let Some(text) = path.to_str() else {
        anyhow::bail!(
            "socket_path must be valid Unicode, not \"{}\"",
            path.display()
        );
    };
    let Some(name) = text.strip_prefix(PIPE_PREFIX) else {
        anyhow::bail!(
            "socket_path must start with {}, not \"{}\"",
            PIPE_PREFIX,
            text
        );
    };
    if name.is_empty() {
        anyhow::bail!(
            "socket_path must have a pipe name after {}, not \"{}\"",
            PIPE_PREFIX,
            text
        );
    }
    if name.contains(|c: char| c.is_control() || r#"\/:*?"<>|"#.contains(c)) {
        anyhow::bail!(
            "socket_path must have a pipe name that works as a file name, not \"{}\"",
            text
        );
    }
    let len = text.encode_utf16().count();
    if len > MAX_SOCKET_PATH_LEN {
        anyhow::bail!(
            "socket_path must be at most {} UTF-16 units long, not {}: \"{}\"",
            MAX_SOCKET_PATH_LEN,
            len,
            text
        );
    }
    Ok(())
}

/// The name of the pipe at `path`, without the prefix. The config only accepts
/// paths that have one.
pub(super) fn pipe_name(path: &Path) -> &str {
    path.to_str()
        .and_then(|text| text.strip_prefix(PIPE_PREFIX))
        .unwrap_or("op-cache")
}

/// Create one instance of the pipe, open to the current user only. Asking for
/// the `first` instance fails if the pipe already exists, so the daemon never
/// joins a pipe that another process created.
fn create_instance(path: &Path, first: bool) -> io::Result<NamedPipeServer> {
    let sid = current_identity()?.sid;
    let descriptor = SecurityDescriptor::from_sddl(&format!("O:{sid}D:P(A;;GA;;;{sid})"))?;
    let mut attributes = descriptor.attributes();
    // SAFETY: `attributes` and the descriptor it points to live for the call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .create_with_security_attributes_raw(
                path,
                ptr::from_mut(&mut attributes).cast::<c_void>(),
            )
    }
}

/// The daemon's end of the pipe. A pipe instance serves one connection, so an
/// unconnected one is always held for the next client.
pub struct Listener {
    path: PathBuf,
    next: NamedPipeServer,
}

impl Listener {
    /// Create the pipe. This must run on a Tokio runtime.
    pub fn bind(path: &Path) -> Result<Self, Error> {
        let next = create_instance(path, true)
            .map_err(|e| Error::Internal(format!("failed to bind socket: {}", e)))?;
        Ok(Self {
            path: path.to_path_buf(),
            next,
        })
    }

    /// Wait for a client. If the next instance can't be created, the connected
    /// one is kept, and a later call returns it.
    pub async fn accept(&mut self) -> io::Result<ServerStream> {
        self.next.connect().await?;
        let following = create_instance(&self.path, false)?;
        Ok(std::mem::replace(&mut self.next, following))
    }
}

/// Connect to the daemon, waiting a while if every instance is taken.
pub async fn connect(path: &Path) -> io::Result<ClientStream> {
    let mut retries = 0;
    loop {
        // `ClientOptions` lets the server identify this process but not act as
        // it.
        match ClientOptions::new().open(path) {
            Err(e) if is_busy(&e) && retries < BUSY_RETRIES => {
                retries += 1;
                tokio::time::sleep(BUSY_RETRY_DELAY).await;
            }
            result => return result,
        }
    }
}

fn is_busy(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
}

/// Whether something is listening at `path`. A pipe whose instances are all
/// taken counts.
pub fn is_listening(path: &Path) -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .map_or_else(|e| is_busy(&e), |_| true)
}

/// A pipe disappears when its last handle is closed, so there is nothing to
/// remove.
pub fn remove_endpoint(_path: &Path) {}

/// Verify that the pipe belongs to the current user and that the process
/// serving it runs as that user at the same elevation.
pub fn verify_server(stream: &ClientStream) -> Result<(), Error> {
    let handle: RawHandle = stream.as_raw_handle();
    let us = current_identity().map_err(untrusted)?;

    let owner = owner_sid(|owner, descriptor| {
        // SAFETY: the handle is open while `stream` is borrowed, and the
        // out-pointers are writable.
        unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                descriptor,
            )
        }
    })
    .map_err(untrusted)?;
    if owner != us.sid {
        return Err(Error::UntrustedPeer(
            "the pipe is owned by another user".to_string(),
        ));
    }

    // SAFETY: the handle is open while `stream` is borrowed.
    let server =
        unsafe { peer_identity(handle, GetNamedPipeServerProcessId) }.map_err(untrusted)?;
    if server != us {
        return Err(Error::UntrustedPeer(
            "the daemon runs as another user or at a different elevation level".to_string(),
        ));
    }
    Ok(())
}

/// Verify that the client runs as the current user at the same elevation.
pub fn verify_client(stream: &ServerStream) -> Result<(), Error> {
    let us = current_identity().map_err(untrusted)?;
    // SAFETY: the handle is open while `stream` is borrowed.
    let client = unsafe { peer_identity(stream.as_raw_handle(), GetNamedPipeClientProcessId) }
        .map_err(untrusted)?;
    if client != us {
        return Err(Error::UntrustedPeer(
            "the client runs as another user or at a different elevation level".to_string(),
        ));
    }
    Ok(())
}

/// The identity of the process at the other end of `pipe`, whose id
/// `process_id` reads.
///
/// # Safety
///
/// `pipe` must be an open pipe handle.
unsafe fn peer_identity(
    pipe: HANDLE,
    process_id: unsafe extern "system" fn(HANDLE, *mut u32) -> i32,
) -> io::Result<Identity> {
    let mut pid = 0;
    // SAFETY: the caller guarantees `pipe`, and `pid` is writable.
    if unsafe { process_id(pipe, &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    process_identity(pid)
}

fn untrusted(error: io::Error) -> Error {
    Error::UntrustedPeer(format!("could not check the other process: {}", error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    #[test]
    fn socket_path_is_checked() {
        check_socket_path(Path::new(r"\\.\pipe\op-cache")).unwrap();

        let too_long = format!(r"\\.\pipe\{}", "a".repeat(MAX_SOCKET_PATH_LEN));
        for (path, reason) in [
            ("op-cache", "must start with"),
            (r"\\.\pipe\", "must have a pipe name after"),
            (r"\\.\pipe\a\b", "works as a file name"),
            (too_long.as_str(), "must be at most"),
        ] {
            let err = check_socket_path(Path::new(path)).unwrap_err();
            assert!(err.to_string().contains(reason), "{}: {}", path, err);
        }
    }

    #[test]
    fn pipe_name_is_the_last_part_of_the_path() {
        assert_eq!(pipe_name(Path::new(r"\\.\pipe\op-cache")), "op-cache");
    }

    #[tokio::test]
    async fn name_that_is_already_held_cannot_be_bound() {
        let dir = TestDir::new();
        let path = dir.config().socket_path;
        let _first = Listener::bind(&path).unwrap();

        let err = Listener::bind(&path).err().unwrap();
        assert!(err.to_string().contains("failed to bind socket"), "{}", err);
    }
}
