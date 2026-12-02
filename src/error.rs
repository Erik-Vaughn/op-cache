use std::path::PathBuf;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("failed to connect to daemon: {0}")]
    ConnectionFailed(std::io::Error),

    /// The connection was made, but sending the request or reading the
    /// response failed or timed out.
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

    #[error("internal error: {0}")]
    Internal(String),
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Error::Internal(e.to_string())
    }
}
