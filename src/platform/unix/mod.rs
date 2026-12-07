//! The Unix implementation of the platform module.

pub mod fs;
pub mod ipc;
pub mod process;

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}
