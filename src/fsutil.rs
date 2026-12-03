//! Helpers for the daemon's files and socket: keeping the socket directory
//! and the pid and log files private to the current user, removing a
//! leftover socket, locking the pid file, and checking that the process on
//! the other end of a socket is the same user.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::error::Error;

pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// UID of the process on the other end of a connected Unix socket, as
/// reported by the kernel.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_uid(socket: &impl AsRawFd) -> io::Result<u32> {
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

/// UID of the process on the other end of a connected Unix socket, as
/// reported by the kernel.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn peer_uid(socket: &impl AsRawFd) -> io::Result<u32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `uid` and `gid` are valid for writes.
    let rc = unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

/// Fail unless the process on the other end of `socket` runs as the current
/// user. Call this before exchanging any secret, so none is sent to another
/// user's process or accepted from one.
pub fn verify_peer(socket: &impl AsRawFd) -> Result<(), Error> {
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

/// Create `dir` (and any missing parents) with mode 0700, then verify it is
/// safe to hold the socket.
pub fn ensure_private_dir(dir: &Path) -> Result<(), Error> {
    match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(Error::Internal(format!(
                "failed to create {}: {}",
                dir.display(),
                e
            )))
        }
    }
    validate_private_dir(dir)
}

/// Verify that `dir` is a real directory (not a symlink) owned by the current
/// user that no other user can write to. If its metadata can't be read, for
/// example because it doesn't exist, the error is `Error::ConnectionFailed`,
/// so a client treats it like a daemon it can't reach.
pub fn validate_private_dir(dir: &Path) -> Result<(), Error> {
    let meta = fs::symlink_metadata(dir).map_err(Error::ConnectionFailed)?;
    check_dir_attributes(
        dir,
        meta.file_type().is_symlink(),
        meta.is_dir(),
        meta.uid(),
        meta.mode(),
        effective_uid(),
    )
}

fn check_dir_attributes(
    dir: &Path,
    is_symlink: bool,
    is_dir: bool,
    owner: u32,
    mode: u32,
    euid: u32,
) -> Result<(), Error> {
    let reason = if is_symlink {
        "it is a symlink"
    } else if !is_dir {
        "it is not a directory"
    } else if owner != euid {
        "it is not owned by the current user"
    } else if mode & 0o022 != 0 {
        "it is writable by other users"
    } else {
        return Ok(());
    };

    Err(Error::InsecurePath(format!(
        "{} is not safe to hold the socket because {}; set socket_path to a file in a directory only you can write to",
        dir.display(),
        reason
    )))
}

/// Remove a leftover socket at `path` so a new one can be bound. Anything
/// else at `path` (a regular file, directory, or symlink) is left alone and
/// reported as an error, so a mistyped `socket_path` cannot delete user data.
pub fn remove_stale_socket(path: &Path) -> Result<(), Error> {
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

/// Open `path` for writing with mode 0600, refusing to follow a symlink at the
/// final component. The file is not truncated; callers truncate once they
/// hold whatever lock they need. Writes always append, so after a truncation
/// they start at the beginning instead of past a run of zero bytes.
pub fn open_private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // The file may already exist with looser permissions.
    file.set_permissions(Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Take an exclusive advisory lock on `file` without blocking. Returns
/// `Ok(false)` if another open file description already holds it. The lock is
/// released when `file` is closed or the process exits.
pub fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    // SAFETY: the fd is valid for the lifetime of `file`.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn dir_with_mode(mode: u32) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(mode)).unwrap();
        dir
    }

    #[test]
    fn peer_uid_of_socket_pair_is_current_user() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), effective_uid());
        assert!(verify_peer(&b).is_ok());
    }

    #[test]
    fn peer_check_accepts_same_uid() {
        assert!(check_peer_uid(1000, 1000).is_ok());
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
    fn second_lock_attempt_fails_until_first_is_closed() {
        let dir = dir_with_mode(0o700);
        let path = dir.path().join("pid");

        let first = open_private_file(&path).unwrap();
        assert!(try_lock_exclusive(&first).unwrap());

        let second = open_private_file(&path).unwrap();
        assert!(!try_lock_exclusive(&second).unwrap());

        drop(first);
        assert!(try_lock_exclusive(&second).unwrap());
    }

    #[test]
    fn attributes_accept_private_dir() {
        let result = check_dir_attributes(Path::new("/d"), false, true, 1000, 0o40700, 1000);
        assert!(result.is_ok());
    }

    #[test]
    fn attributes_reject_symlink() {
        let result = check_dir_attributes(Path::new("/d"), true, false, 1000, 0o120777, 1000);
        assert!(matches!(result, Err(Error::InsecurePath(m)) if m.contains("symlink")));
    }

    #[test]
    fn attributes_reject_other_owner() {
        let result = check_dir_attributes(Path::new("/d"), false, true, 0, 0o40700, 1000);
        assert!(matches!(result, Err(Error::InsecurePath(m)) if m.contains("not owned")));
    }

    #[test]
    fn attributes_reject_group_or_other_writable() {
        for mode in [0o40770, 0o40707, 0o41777] {
            let result = check_dir_attributes(Path::new("/d"), false, true, 1000, mode, 1000);
            assert!(
                matches!(&result, Err(Error::InsecurePath(m)) if m.contains("writable")),
                "mode {:o} should be rejected",
                mode
            );
        }
    }

    #[test]
    fn attributes_accept_group_readable_dir() {
        let result = check_dir_attributes(Path::new("/d"), false, true, 1000, 0o40750, 1000);
        assert!(result.is_ok());
    }

    #[test]
    fn ensure_creates_dir_with_mode_0700() {
        let parent = dir_with_mode(0o700);
        let dir = parent.path().join("a").join("b");

        ensure_private_dir(&dir).unwrap();

        let mode = fs::metadata(&dir).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn ensure_rejects_world_writable_existing_dir() {
        let dir = dir_with_mode(0o777);
        let result = ensure_private_dir(dir.path());
        assert!(matches!(result, Err(Error::InsecurePath(_))));
    }

    #[test]
    fn validate_rejects_symlink_to_private_dir() {
        let real = dir_with_mode(0o700);
        let holder = dir_with_mode(0o700);
        let link = holder.path().join("link");
        symlink(real.path(), &link).unwrap();

        let result = validate_private_dir(&link);
        assert!(matches!(result, Err(Error::InsecurePath(m)) if m.contains("symlink")));
    }

    #[test]
    fn validate_reports_missing_dir_as_not_found() {
        let holder = dir_with_mode(0o700);
        let result = validate_private_dir(&holder.path().join("missing"));
        assert!(
            matches!(result, Err(Error::ConnectionFailed(e)) if e.kind() == io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn remove_stale_socket_accepts_missing_path() {
        let dir = dir_with_mode(0o700);
        assert!(remove_stale_socket(&dir.path().join("none")).is_ok());
    }

    #[test]
    fn remove_stale_socket_removes_a_socket() {
        let dir = dir_with_mode(0o700);
        let path = dir.path().join("s.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());

        remove_stale_socket(&path).unwrap();

        assert!(!path.exists());
    }

    #[test]
    fn remove_stale_socket_refuses_regular_file() {
        let dir = dir_with_mode(0o700);
        let path = dir.path().join("f");
        fs::write(&path, "keep").unwrap();

        let result = remove_stale_socket(&path);

        assert!(matches!(result, Err(Error::Internal(m)) if m.contains("not a socket")));
        assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
    }

    #[test]
    fn remove_stale_socket_refuses_symlink() {
        let dir = dir_with_mode(0o700);
        let target = dir.path().join("target");
        fs::write(&target, "keep").unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        assert!(remove_stale_socket(&link).is_err());
        assert!(fs::symlink_metadata(&link).is_ok());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn remove_stale_socket_refuses_directory() {
        let dir = dir_with_mode(0o700);
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();

        assert!(remove_stale_socket(&sub).is_err());
        assert!(sub.is_dir());
    }

    #[test]
    fn open_private_file_creates_with_mode_0600() {
        let dir = dir_with_mode(0o700);
        let path = dir.path().join("f");

        open_private_file(&path).unwrap();

        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn open_private_file_tightens_existing_permissions() {
        let dir = dir_with_mode(0o700);
        let path = dir.path().join("f");
        fs::write(&path, "x").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();

        open_private_file(&path).unwrap();

        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn open_private_file_refuses_symlink() {
        let dir = dir_with_mode(0o700);
        let target = dir.path().join("target");
        fs::write(&target, "keep").unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        assert!(open_private_file(&link).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn open_private_file_writes_from_start_after_truncation() {
        use std::io::Write;

        let dir = dir_with_mode(0o700);
        let path = dir.path().join("f");
        let mut file = open_private_file(&path).unwrap();
        file.write_all(b"first run\n").unwrap();

        file.set_len(0).unwrap();
        file.write_all(b"second\n").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
    }
}
