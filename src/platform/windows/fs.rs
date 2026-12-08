//! The daemon's files: a folder private to the current user that holds the pid
//! and log files, and the lock on the pid file.

use std::ffi::{c_void, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, LockFileEx, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::IO::OVERLAPPED;

use super::{current_identity, ipc, owner_sid, sid_to_string, wide, SecurityDescriptor};
use crate::error::Error;

/// Who may have access to the private folder besides the current user: SYSTEM
/// and Administrators, which can take access to any file anyway, and CREATOR
/// OWNER and OWNER RIGHTS, which stand for whoever creates or owns a file.
const TRUSTED_SIDS: [&str; 4] = ["S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4"];

/// `%LOCALAPPDATA%\op-cache`. If the system can't say where that is, this is a
/// folder at the root of `C:`, which is still absolute and still has to pass
/// `validate_private_dir`.
pub(super) fn app_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|dirs| dirs.data_local_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(r"C:\"))
        .join("op-cache")
}

/// Directory that holds the pid and log files. A pipe is not a file, so this
/// is the same whatever `socket_path` says.
pub fn socket_dir(_socket_path: &Path) -> PathBuf {
    app_dir()
}

pub fn pid_path(socket_path: &Path) -> PathBuf {
    file_for(socket_path, ".pid")
}

pub fn log_path(socket_path: &Path) -> PathBuf {
    file_for(socket_path, ".log")
}

/// A file named after the pipe. The suffix is appended, so pipe names that
/// differ only after a dot keep separate files.
fn file_for(socket_path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(ipc::pipe_name(socket_path));
    name.push(suffix);
    app_dir().join(name)
}

/// Create `dir` (and any missing parents) with access for the current user
/// only, which what is created inside it inherits, then verify it is safe.
pub fn ensure_private_dir(dir: &Path) -> Result<(), Error> {
    create_private_dir(dir)
        .map_err(|e| Error::Internal(format!("failed to create {}: {}", dir.display(), e)))?;
    validate_private_dir(dir)
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let sid = current_identity()?.sid;
    let descriptor = SecurityDescriptor::from_sddl(&format!("O:{sid}D:P(A;OICI;FA;;;{sid})"))?;
    let attributes = descriptor.attributes();
    let path = wide(dir.as_os_str())?;
    // SAFETY: `path` is NUL-terminated, and `attributes` and the descriptor it
    // points to live for the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    Ok(())
}

/// Verify that `dir` is a real directory (not a link or junction) owned by the
/// current user, which grants access to no one but that user and
/// `TRUSTED_SIDS`. If its metadata can't be read, for example because it
/// doesn't exist, the error is `Error::ConnectionFailed`, so a client treats it
/// like a daemon it can't reach.
pub fn validate_private_dir(dir: &Path) -> Result<(), Error> {
    let meta = fs::symlink_metadata(dir).map_err(Error::ConnectionFailed)?;

    let reason = if is_reparse_point(&meta) {
        "it is a link or junction"
    } else if !meta.is_dir() {
        "it is not a directory"
    } else {
        match (path_owner(dir), current_identity()) {
            (Ok(owner), Ok(us)) if owner != us.sid => "it is not owned by the current user",
            (Ok(_), Ok(us)) => match grants_only(dir, &us.sid) {
                Ok(true) => return Ok(()),
                Ok(false) => "it gives other users access",
                Err(_) => "its permissions could not be checked",
            },
            _ => "its owner could not be checked",
        }
    };

    Err(Error::InsecurePath(format!(
        "{} is not safe to hold the daemon's files because {}; remove it so op-cache can create it again",
        dir.display(),
        reason
    )))
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn path_owner(path: &Path) -> io::Result<String> {
    let path = wide(path.as_os_str())?;
    owner_sid(|owner, descriptor| {
        // SAFETY: `path` is NUL-terminated and the out-pointers are writable.
        unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                descriptor,
            )
        }
    })
}

/// Whether the access list of `path` grants access to `user` and
/// `TRUSTED_SIDS` only. Entries that deny access are ignored, and any other
/// kind of entry counts as granting access to someone else.
fn grants_only(path: &Path, user: &str) -> io::Result<bool> {
    let path = wide(path.as_os_str())?;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `path` is NUL-terminated and the out-pointers are writable.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // `dacl` points into the descriptor, so it is kept until this returns.
    let _descriptor = SecurityDescriptor(descriptor);

    // Without an access list, everyone has full access.
    if dacl.is_null() {
        return Ok(false);
    }
    // SAFETY: a non-null `dacl` is a valid access list.
    let count = unsafe { (*dacl).AceCount };
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: `dacl` is valid and `ace` is writable.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every entry starts with a header.
        let kind = u32::from(unsafe { (*ace.cast::<ACE_HEADER>()).AceType });
        if kind == ACCESS_DENIED_ACE_TYPE {
            continue;
        }
        if kind != ACCESS_ALLOWED_ACE_TYPE {
            return Ok(false);
        }
        // SAFETY: an entry of this type is an `ACCESS_ALLOWED_ACE`, whose SID
        // starts at `SidStart`.
        let sid = unsafe {
            let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
            sid_to_string(ptr::addr_of_mut!((*allowed).SidStart).cast())?
        };
        if sid != user && !TRUSTED_SIDS.contains(&sid.as_str()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Open `path` for reading and appending, refusing a link at the final
/// component. Access comes from the private folder. The file is not truncated;
/// callers truncate once they hold whatever lock they need.
pub fn open_private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if is_reparse_point(&file.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to open a link",
        ));
    }
    Ok(file)
}

/// Empty `file`, which `open_private_file` opened at `path`. An append-only
/// handle can't change a file's length, so this opens a second one.
pub fn truncate(_file: &File, path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?
        .set_len(0)
}

/// Take an exclusive lock on `file` without blocking. Returns `Ok(false)` if
/// another handle already holds it. The lock is released when `file` is closed
/// or the process exits.
///
/// Windows locks stop other handles from reading the locked bytes, so the lock
/// covers one byte far past the end, and the pid stays readable.
pub fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.OffsetHigh = 0x7fff_ffff;
    // SAFETY: the handle is open while `file` is borrowed, and `overlapped`
    // lives for the call, which completes before returning.
    if unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    } != 0
    {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_refused(path: &Path, reason: &str) {
        let err = validate_private_dir(path).unwrap_err();
        assert!(matches!(err, Error::InsecurePath(_)), "{:?}", err);
        assert!(err.to_string().contains(reason), "{}", err);
    }

    /// Create a directory owned by the current user whose access list is
    /// `entries`, in SDDL, and inherits nothing.
    fn create_dir_with_access(path: &Path, entries: &str) {
        let sid = current_identity().unwrap().sid;
        let descriptor = SecurityDescriptor::from_sddl(&format!("O:{sid}D:P{entries}")).unwrap();
        let attributes = descriptor.attributes();
        let path = wide(path.as_os_str()).unwrap();
        // SAFETY: `path` is NUL-terminated, and `attributes` and the descriptor
        // it points to live for the call.
        let created = unsafe { CreateDirectoryW(path.as_ptr(), &attributes) };
        assert_ne!(created, 0, "{}", io::Error::last_os_error());
    }

    #[test]
    fn directory_open_to_other_users_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        let sid = current_identity().unwrap().sid;
        // BU is the Users group.
        create_dir_with_access(&shared, &format!("(A;OICI;FA;;;{sid})(A;OICI;FR;;;BU)"));

        assert_refused(&shared, "it gives other users access");
    }

    #[test]
    fn directory_shared_with_system_and_administrators_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let usual = dir.path().join("usual");
        let sid = current_identity().unwrap().sid;
        // What a folder made under `%LOCALAPPDATA%` normally inherits: SY is
        // SYSTEM and BA is Administrators.
        create_dir_with_access(
            &usual,
            &format!("(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        );

        validate_private_dir(&usual).unwrap();
    }

    #[test]
    fn created_directory_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private");

        ensure_private_dir(&private).unwrap();
        // One that already exists is accepted too.
        ensure_private_dir(&private).unwrap();
        validate_private_dir(&private).unwrap();
    }

    #[test]
    fn missing_directory_is_a_connection_failure() {
        let dir = tempfile::tempdir().unwrap();
        let result = validate_private_dir(&dir.path().join("missing"));
        assert!(
            matches!(result, Err(Error::ConnectionFailed(_))),
            "{:?}",
            result
        );
    }

    #[test]
    fn file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();

        assert_refused(&file, "it is not a directory");
    }

    #[test]
    fn junction_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir(&target).unwrap();
        // Unlike a symlink, a junction needs no privilege to create.
        let output = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);

        assert_refused(&link, "it is a link or junction");
    }

    #[test]
    fn directory_of_another_owner_is_refused() {
        // The Windows directory belongs to TrustedInstaller.
        let windows = std::env::var_os("SystemRoot").unwrap();
        assert_refused(Path::new(&windows), "it is not owned by the current user");
    }
}
