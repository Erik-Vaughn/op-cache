use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Get {
        key: String,
    },
    Set {
        key: String,
        value: Zeroizing<String>,
    },
    Ping,
    ClearCache,
    GetStats,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    Hit { value: Zeroizing<String> },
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
    let payload = encode(msg)?;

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

    let mut payload = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut payload).await?;

    rmp_serde::from_slice(&payload).map_err(invalid_data)
}

fn invalid_data(e: impl std::error::Error + Send + Sync + 'static) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}

/// Counts the bytes a value serializes to without keeping them.
#[derive(Default)]
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize into a buffer sized up front. Growing a `Vec` while encoding
/// would leave unwiped copies of the plaintext in freed memory.
fn encode<T: Serialize>(msg: &T) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut counter = ByteCounter::default();
    rmp_serde::encode::write(&mut counter, msg).map_err(invalid_data)?;

    let mut payload = Zeroizing::new(Vec::with_capacity(counter.0));
    rmp_serde::encode::write(&mut *payload, msg).map_err(invalid_data)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_allocates_exactly_the_serialized_size() {
        let msg = Request::Set {
            key: "k".repeat(64),
            value: Zeroizing::new("v".repeat(5000)),
        };

        let payload = encode(&msg).unwrap();

        assert_eq!(payload.capacity(), payload.len());
        assert_eq!(payload.as_slice(), rmp_serde::to_vec(&msg).unwrap());
    }

    #[tokio::test]
    async fn set_request_round_trips() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let msg = Request::Set {
            key: "key".into(),
            value: Zeroizing::new("secret value".into()),
        };

        write_message(&mut a, &msg).await.unwrap();
        let received: Request = read_message(&mut b).await.unwrap();

        match received {
            Request::Set { key, value } => {
                assert_eq!(key, "key");
                assert_eq!(value.as_str(), "secret value");
            }
            other => panic!("unexpected request: {:?}", other),
        }
    }

    #[tokio::test]
    async fn hit_response_round_trips() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let msg = Response::Hit {
            value: Zeroizing::new("secret value".into()),
        };

        write_message(&mut a, &msg).await.unwrap();
        let received: Response = read_message(&mut b).await.unwrap();

        assert!(matches!(received, Response::Hit { value } if value.as_str() == "secret value"));
    }

    #[tokio::test]
    async fn oversized_message_is_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(11u32 * 1024 * 1024).to_be_bytes())
            .await
            .unwrap();

        let result: std::io::Result<Request> = read_message(&mut b).await;

        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }
}
