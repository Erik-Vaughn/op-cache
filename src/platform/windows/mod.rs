//! The Windows implementation of the platform module, and what its parts
//! share: who a process runs as, and security descriptors.

pub mod fs;
pub mod ipc;
pub mod process;

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenUser, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// `text` as the NUL-terminated UTF-16 that Windows calls take. Text holding a
/// NUL is refused, because Windows would silently stop reading at it.
fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "text contains a NUL character",
        ));
    }
    units.push(0);
    Ok(units)
}

/// Who a process runs as. An elevated and a non-elevated process of one user
/// have the same SID but different rights, so both fields identify a peer.
#[derive(PartialEq, Eq)]
struct Identity {
    sid: String,
    elevated: bool,
}

/// Take ownership of a handle a Windows call returned, where null means the
/// call failed.
///
/// # Safety
///
/// A non-null `handle` must be open and owned by nothing else.
unsafe fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller guarantees the handle is open and unowned.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn current_identity() -> io::Result<Identity> {
    // SAFETY: GetCurrentProcess returns a pseudo handle that is always valid
    // and is not closed.
    unsafe { identity_of(GetCurrentProcess()) }
}

fn process_identity(pid: u32) -> io::Result<Identity> {
    // SAFETY: OpenProcess takes no pointers, and returns a new handle or null.
    let process = unsafe { owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid))? };
    // SAFETY: `process` stays open for the call.
    unsafe { identity_of(process.as_raw_handle()) }
}

/// The identity in the access token of `process`.
///
/// # Safety
///
/// `process` must be an open process handle with query access.
unsafe fn identity_of(process: HANDLE) -> io::Result<Identity> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the caller guarantees `process`, and `token` is writable.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded, so `token` is a new handle.
    let token = unsafe { owned(token)? };
    let token = token.as_raw_handle();

    let mut len = 0;
    // SAFETY: with no buffer, the call only writes the size it needs.
    unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // `u64` elements keep the buffer aligned for `TOKEN_USER`.
    let mut user = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `user` is writable and holds at least `len` bytes.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast::<c_void>(),
            len,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call filled `user` with a `TOKEN_USER` whose SID points into
    // the same buffer, which is alive here.
    let sid = unsafe { sid_to_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)? };

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: `elevation` is writable and `size` bytes long.
    if unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            ptr::from_mut(&mut elevation).cast::<c_void>(),
            size,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    Ok(Identity {
        sid,
        elevated: elevation.TokenIsElevated != 0,
    })
}

/// `sid` in its `S-1-5-...` form.
///
/// # Safety
///
/// `sid` must point to a valid SID.
unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: the caller guarantees `sid`, and `text` is writable.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success `text` is a NUL-terminated string, so every unit up to
    // the NUL is readable. It is freed once, after the copy.
    unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        result.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// The SID of an object's owner. `get` calls `GetSecurityInfo` or
/// `GetNamedSecurityInfoW` asking for the owner only, passing it the two
/// out-pointers, and returns its result.
fn owner_sid(get: impl FnOnce(*mut PSID, *mut PSECURITY_DESCRIPTOR) -> u32) -> io::Result<String> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let status = get(&mut owner, &mut descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // SAFETY: on success `owner` points into `descriptor`, which is freed once,
    // after the owner has been copied out.
    unsafe {
        let sid = sid_to_string(owner);
        LocalFree(descriptor);
        sid
    }
}

/// A security descriptor that Windows allocated, freed on drop.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(OsStr::new(sddl))?;
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and `descriptor` is writable.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// Attributes that create an object with this descriptor and a handle that
    /// child processes don't inherit. They are valid while `self` is.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated for `self` and is freed once.
        unsafe { LocalFree(self.0) };
    }
}
