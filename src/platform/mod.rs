//! The parts of op-cache that depend on the operating system. The rest of the
//! code reaches them through `fs`, `ipc`, and `process`.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod unix;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use unix::{fs, ipc, process};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{fs, ipc, process};

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
compile_error!("op-cache supports only Linux, Android, and Windows");
