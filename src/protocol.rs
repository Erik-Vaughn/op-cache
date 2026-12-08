use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// The op-cache version of this build. A client replaces a daemon whose
/// version differs, since its messages or its behavior may differ too.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// `Shutdown` and its reply, `ShuttingDown`, must encode the same way in
/// every version, so that a client can always stop another version's daemon.
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    Get { key: String },
    Set { key: String, value: Secret },
    Ping,
    ClearCache,
    GetStats,
    Shutdown,
    Version,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Response {
    Hit { value: Secret },
    Miss,
    Stored,
    Pong,
    CacheCleared,
    Stats(CacheStats),
    ShuttingDown,
    Version(String),
}

/// A secret value. It's bytes rather than text because `op` can return
/// binary data, such as a file attachment. It's wiped from memory when
/// dropped, and its Debug form shows only its length, so a logged message
/// never contains it. It's encoded as a MessagePack `bin` field, which takes
/// one byte per byte of the value.
#[derive(Clone)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} bytes>", self.0.len())
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(self.as_bytes(), serializer)
    }
}

/// Decoding copies the bytes once into a buffer of exactly their length, so
/// no partial copies are left in freed memory.
impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde_bytes::deserialize::<Vec<u8>, D>(deserializer).map(Secret::new)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
    pub hit_rate: f64,
}

/// The largest payload `read_message` accepts, so a bad length prefix can't
/// make it allocate without limit. `write_message` refuses to send anything
/// larger, since the other side would reject it.
const MAX_MESSAGE_LEN: usize = 10 * 1024 * 1024;

/// Send `msg` as a 4-byte big-endian length followed by its MessagePack
/// encoding.
pub async fn write_message<W, T>(writer: &mut W, msg: &T) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let payload = encode(msg)?;
    if payload.len() > MAX_MESSAGE_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "message too large",
        ));
    }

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

    // Refuse an oversized length before allocating a buffer for it.
    if len > MAX_MESSAGE_LEN {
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

    /// Bytes that aren't valid UTF-8, including a NUL.
    const BINARY: &[u8] = &[0xff, 0x00, 0xfe, b'a'];

    #[test]
    fn debug_output_never_contains_the_secret() {
        let set = Request::Set {
            key: "abc".into(),
            value: Secret::new(b"hunter2-secret".to_vec()),
        };
        let hit = Response::Hit {
            value: Secret::new(b"hunter2-secret".to_vec()),
        };

        for text in [format!("{:?}", set), format!("{:#?}", hit)] {
            assert!(!text.contains("hunter2"), "leaked: {}", text);
            assert!(
                text.contains("<redacted 14 bytes>"),
                "missing marker: {}",
                text
            );
        }
        assert!(format!("{:?}", set).contains("abc"));
    }

    #[test]
    fn shutdown_messages_keep_their_encoding() {
        // A MessagePack string: a byte holding the length, then the name.
        assert_eq!(
            rmp_serde::to_vec(&Request::Shutdown).unwrap(),
            b"\xa8Shutdown"
        );
        assert_eq!(
            rmp_serde::to_vec(&Response::ShuttingDown).unwrap(),
            b"\xacShuttingDown"
        );
    }

    #[test]
    fn encode_allocates_exactly_the_serialized_size() {
        let msg = Request::Set {
            key: "k".repeat(64),
            value: Secret::new(vec![b'v'; 5000]),
        };

        let payload = encode(&msg).unwrap();

        assert_eq!(payload.capacity(), payload.len());
        assert_eq!(payload.as_slice(), rmp_serde::to_vec(&msg).unwrap());
    }

    #[tokio::test]
    async fn set_request_keeps_non_utf8_bytes() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let msg = Request::Set {
            key: "key".into(),
            value: Secret::new(BINARY.to_vec()),
        };

        write_message(&mut a, &msg).await.unwrap();
        let received: Request = read_message(&mut b).await.unwrap();

        match received {
            Request::Set { key, value } => {
                assert_eq!(key, "key");
                assert_eq!(value.as_bytes(), BINARY);
            }
            other => panic!("unexpected request: {:?}", other),
        }
    }

    #[test]
    fn values_are_encoded_one_byte_per_byte() {
        // Encoded as a list of numbers, this value would take 2000 bytes.
        let msg = Response::Hit {
            value: Secret::new(vec![0xff; 1000]),
        };

        let encoded = rmp_serde::to_vec(&msg).unwrap();

        assert!(encoded.len() < 1010, "encoded to {} bytes", encoded.len());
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

    #[tokio::test]
    async fn oversized_message_is_not_sent() {
        let mut sent = Vec::new();
        let msg = Request::Set {
            key: "k".into(),
            value: Secret::new(vec![b'v'; 11 * 1024 * 1024]),
        };

        let result = write_message(&mut sent, &msg).await;

        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert!(sent.is_empty(), "{} bytes were sent", sent.len());
    }
}
