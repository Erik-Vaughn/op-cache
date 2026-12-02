use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Secret values are bytes rather than text because `op` can return binary
// data, such as a file attachment. `serde_bytes` encodes them as a
// MessagePack `bin` field, which takes one byte per byte of the value.

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Get {
        key: String,
    },
    Set {
        key: String,
        #[serde(with = "serde_bytes")]
        value: Vec<u8>,
    },
    Ping,
    ClearCache,
    GetStats,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    Hit {
        #[serde(with = "serde_bytes")]
        value: Vec<u8>,
    },
    Miss,
    Stored,
    Pong,
    CacheCleared,
    Stats(CacheStats),
    ShuttingDown,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes that aren't valid UTF-8, including a NUL.
    const BINARY: &[u8] = &[0xff, 0x00, 0xfe, b'a'];

    #[tokio::test]
    async fn set_request_keeps_non_utf8_bytes() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let msg = Request::Set {
            key: "key".into(),
            value: BINARY.to_vec(),
        };

        write_message(&mut a, &msg).await.unwrap();
        let received: Request = read_message(&mut b).await.unwrap();

        match received {
            Request::Set { key, value } => {
                assert_eq!(key, "key");
                assert_eq!(value, BINARY);
            }
            other => panic!("unexpected request: {:?}", other),
        }
    }

    #[tokio::test]
    async fn hit_response_keeps_non_utf8_bytes() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let msg = Response::Hit {
            value: BINARY.to_vec(),
        };

        write_message(&mut a, &msg).await.unwrap();
        let received: Response = read_message(&mut b).await.unwrap();

        assert!(matches!(received, Response::Hit { value } if value == BINARY));
    }

    #[test]
    fn values_are_encoded_one_byte_per_byte() {
        // Encoded as a list of numbers, this value would take 2000 bytes.
        let msg = Response::Hit {
            value: vec![0xff; 1000],
        };

        let encoded = rmp_serde::to_vec(&msg).unwrap();

        assert!(encoded.len() < 1010, "encoded to {} bytes", encoded.len());
    }
}
