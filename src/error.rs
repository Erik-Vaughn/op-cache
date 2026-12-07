use std::path::PathBuf;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("failed to connect to daemon: {0}")]
    ConnectionFailed(std::io::Error),

    /// Sending the request or reading the response failed, or the whole
    /// exchange, connecting included, didn't finish within the request
    /// timeout.
    #[error("daemon request failed: {0}")]
    RequestFailed(std::io::Error),

    #[error("failed to spawn daemon: {0}")]
    SpawnFailed(String),

    #[error("daemon failed to start within timeout; see {} for details", .0.display())]
    DaemonStartTimeout(PathBuf),

    #[error("op command failed: {0}")]
    OpFailed(String),

    #[error("invalid secret reference: {0}")]
    InvalidReference(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("refusing to use an untrusted daemon socket: {0}")]
    UntrustedPeer(String),

    #[error("insecure path: {0}")]
    InsecurePath(String),

    /// Another daemon holds the pid file lock.
    #[error("internal error: another daemon is already running")]
    AlreadyRunning,

    #[error("internal error: {0}")]
    Internal(String),
}
