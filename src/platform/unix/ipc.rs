//! The daemon's Unix socket: binding it, connecting to it, removing it, and
//! checking that the process on the other end is the same user.

use std::fs::{self, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;

use tokio::net::{UnixListener, UnixStream};

use super::effective_uid;
use crate::error::Error;

/// The client's end of a connection to the daemon.
pub type ClientStream = UnixStream;

/// The daemon's end of a connection from a client.
pub type ServerStream = UnixStream;

/// The longest path a Unix socket can be bound to: the size of
/// `sockaddr_un.sun_path`, less its terminating NUL. 107 bytes on Linux.
pub const MAX_SOCKET_PATH_LEN: usize = std::mem::size_of::<libc::sockaddr_un>()
    - std::mem::offset_of!(libc::sockaddr_un, sun_path)
    - 1;

/// Fail unless `path`, the `socket_path` setting, can name the daemon's
/// socket.
pub fn check_socket_path(path: &Path) -> anyhow::Result<()> {
    // The background daemon runs from `/`, so a relative path would name a
    // different file there than in the client.
    if !path.is_absolute() {
        anyhow::bail!("socket_path must be an absolute path, not {:?}", path);
    }

    // The socket, pid file, and log file are named after the last part of the
    // path and live in the directory above it, so `/` or a path ending in `..`
    // can't hold them.
    if path.file_name().is_none() {
        anyhow::bail!("socket_path must end in a file name, not {:?}", path);
    }

    // The pid and log files are named by replacing the socket's extension, so
    // with either of these one of them would be the socket itself.
    if path.extension().is_some_and(|e| e == "pid" || e == "log") {
        anyhow::bail!(
            "socket_path must not end in .pid or .log, which name the daemon's own files: {:?}",
            path
        );
    }

    // A longer path can't be bound or connected to, so a daemon could never
    // start.
    let len = path.as_os_str().len();
    if len > MAX_SOCKET_PATH_LEN {
        anyhow::bail!(
            "socket_path must be at most {} bytes long, not {}: {:?}",
            MAX_SOCKET_PATH_LEN,
            len,
            path
        );
    }

    Ok(())
}

/// The daemon's listening socket.
pub struct Listener(UnixListener);

impl Listener {
    /// Bind a socket at `path` with mode 0600, replacing a leftover socket
    /// there. This must run on the single-threaded Tokio runtime.
    pub fn bind(path: &Path) -> Result<Self, Error> {
        // Remove a leftover socket, but never anything that is not a socket.
        remove_stale_socket(path)?;

        // Bind under a umask that creates the socket 0600, so it never has
        // looser permissions, even briefly. umask is process-wide, but the
        // runtime is single-threaded and nothing is awaited between the two
        // calls, so no other file is created under it.
        // SAFETY: umask takes only a mode and can't fail.
        let old_umask = unsafe { libc::umask(0o177) };
        let bind_result = UnixListener::bind(path);
        // SAFETY: as above.
        unsafe { libc::umask(old_umask) };

        let listener =
            bind_result.map_err(|e| Error::Internal(format!("failed to bind socket: {}", e)))?;

        // Set 0600 explicitly as well (belt and suspenders)
        if let Err(e) = fs::set_permissions(path, Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(path);
            return Err(Error::Internal(format!(
                "failed to set socket permissions: {}",
                e
            )));
        }

        Ok(Self(listener))
    }

    /// Wait for the next client.
    pub async fn accept(&mut self) -> io::Result<ServerStream> {
        self.0.accept().await.map(|(stream, _addr)| stream)
    }
}

/// Connect to the daemon's socket at `path`.
pub async fn connect(path: &Path) -> io::Result<ClientStream> {
    UnixStream::connect(path).await
}

/// Whether something accepts connections at `path`.
pub fn is_listening(path: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

/// Remove the socket file when the daemon stops. A failure is ignored, since
/// the next daemon removes a leftover socket before binding.
pub fn remove_endpoint(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Fail unless the process serving `stream` runs as the current user. Call
/// this before exchanging any secret, so none is sent to another user's
/// process or accepted from one.
pub fn verify_server(stream: &ClientStream) -> Result<(), Error> {
    verify_peer(stream)
}

/// Fail unless the client on `stream` runs as the current user. Call this
/// before exchanging any secret, so none is sent to another user's process or
/// accepted from one.
pub fn verify_client(stream: &ServerStream) -> Result<(), Error> {
    verify_peer(stream)
}

/// UID of the process on the other end of a connected Unix socket, as
/// reported by the kernel.
fn peer_uid(socket: &impl AsRawFd) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writes, and `len` is the size of `cred`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

fn verify_peer(socket: &impl AsRawFd) -> Result<(), Error> {
    let peer = peer_uid(socket)
        .map_err(|e| Error::UntrustedPeer(format!("could not read peer credentials: {}", e)))?;
    check_peer_uid(peer, effective_uid())
}

fn check_peer_uid(peer: u32, euid: u32) -> Result<(), Error> {
    if peer == euid {
        Ok(())
    } else {
        Err(Error::UntrustedPeer(format!(
            "the socket peer runs as uid {}, not uid {}",
            peer, euid
        )))
    }
}

/// Remove a leftover socket at `path` so a new one can be bound. Anything
/// else at `path` (a regular file, directory, or symlink) is left alone and
/// reported as an error, so a mistyped `socket_path` cannot delete user data.
fn remove_stale_socket(path: &Path) -> Result<(), Error> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Error::Internal(format!(
                "failed to inspect {}: {}",
                path.display(),
                e
            )))
        }
    };

    if !meta.file_type().is_socket() {
        return Err(Error::Internal(format!(
            "refusing to remove {}: it exists and is not a socket",
            path.display()
        )));
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Internal(format!(
            "failed to remove stale socket {}: {}",
            path.display(),
            e
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn peer_uid_of_socket_pair_is_current_user() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), effective_uid());
        assert!(verify_peer(&b).is_ok());
    }

    #[test]
    fn peer_check_rejects_other_uid() {
        let result = check_peer_uid(0, 1000);
        assert!(matches!(result, Err(Error::UntrustedPeer(m)) if m.contains("uid 0")));
    }

    #[test]
    fn peer_uid_fails_on_non_socket() {
        let file = File::open("/dev/null").unwrap();
        assert!(peer_uid(&file).is_err());
        assert!(matches!(verify_peer(&file), Err(Error::UntrustedPeer(_))));
    }

    #[test]
    fn remove_stale_socket_accepts_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        assert!(remove_stale_socket(&dir.path().join("none")).is_ok());
    }

    #[test]
    fn remove_stale_socket_removes_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());

        remove_stale_socket(&path).unwrap();

        assert!(!path.exists());
    }

    #[test]
    fn remove_stale_socket_refuses_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, "keep").unwrap();

        let result = remove_stale_socket(&path);

        assert!(matches!(result, Err(Error::Internal(m)) if m.contains("not a socket")));
        assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
    }
}
