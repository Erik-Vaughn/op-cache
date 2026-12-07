//! The parts of op-cache that depend on the operating system. The rest of the
//! code reaches them through `fs`, `ipc`, and `process`.

#[cfg(unix)]
mod unix;

#[cfg(unix)]
pub use unix::{fs, ipc, process};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{fs, ipc, process};
