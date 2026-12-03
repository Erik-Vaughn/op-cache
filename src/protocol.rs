use std::fmt;
use std::os::fd::AsRawFd;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Serialize, Deserialize)]
pub enum Request {
    Get { key: String },
    Set { key: String, value: String },
    Ping,
    ClearCache,
    GetStats,
    Shutdown,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Response {
    Hit { value: String },
    Miss,
    Stored,
    Pong,
    CacheCleared,
    Stats(CacheStats),
    ShuttingDown,
}

// Debug output for requests and responses replaces each secret value with
// its length, so logging a message never writes the secret itself.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Request::Get { key } => f.debug_struct("Get").field("key", key).finish(),
            Request::Set { key, value } => f
                .debug_struct("Set")
                .field("key", key)
                .field("value", &Redacted(value.len()))
                .finish(),
            Request::Ping => f.write_str("Ping"),
            Request::ClearCache => f.write_str("ClearCache"),
            Request::GetStats => f.write_str("GetStats"),
            Request::Shutdown => f.write_str("Shutdown"),
        }
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Response::Hit { value } => f
                .debug_struct("Hit")
                .field("value", &Redacted(value.len()))
                .finish(),
            Response::Miss => f.write_str("Miss"),
            Response::Stored => f.write_str("Stored"),
            Response::Pong => f.write_str("Pong"),
            Response::CacheCleared => f.write_str("CacheCleared"),
            Response::Stats(stats) => f.debug_tuple("Stats").field(stats).finish(),
            Response::ShuttingDown => f.write_str("ShuttingDown"),
        }
    }
}

/// Stands in for a secret value in Debug output, showing only its length.
struct Redacted(usize);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} bytes>", self.0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
    pub hit_rate: f64,
}

/// Wire format: [4-byte length (big-endian)][MessagePack payload]
pub async fn write_message<W, T>(writer: &mut W, msg: &T) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let payload = rmp_serde::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_message<R, T>(reader: &mut R) -> std::io::Result<T>
where
    R: AsyncReadExt + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    // Sanity check to prevent OOM
    if len > 10 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "message too large",
        ));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;

    rmp_serde::from_slice(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// UID of the process on the other end of a connected Unix socket, as
/// reported by the kernel.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_uid(socket: &impl AsRawFd) -> std::io::Result<u32> {
    let mut creds = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut creds as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };

    if rc == 0 {
        Ok(creds.uid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// UID of the process on the other end of a connected Unix socket, as
/// reported by the kernel.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn peer_uid(socket: &impl AsRawFd) -> std::io::Result<u32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) };

    if rc == 0 {
        Ok(uid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_request_debug_hides_value() {
        let request = Request::Set {
            key: "abc123".to_string(),
            value: "hunter2-secret".to_string(),
        };
        let debug = format!("{:?}", request);
        assert!(!debug.contains("hunter2-secret"), "{}", debug);
        assert!(debug.contains("abc123"), "{}", debug);
        assert!(debug.contains("<redacted 14 bytes>"), "{}", debug);
    }

    #[test]
    fn hit_response_debug_hides_value() {
        let response = Response::Hit {
            value: "hunter2-secret".to_string(),
        };
        let debug = format!("{:?}", response);
        assert!(!debug.contains("hunter2-secret"), "{}", debug);
        assert!(debug.contains("<redacted 14 bytes>"), "{}", debug);
    }

    #[test]
    fn peer_uid_reports_current_user() {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&socket).unwrap(), unsafe { libc::geteuid() });
    }
}
