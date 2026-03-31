//! Message framing and protocol types shared by the relay, sender, and receiver.
//!
//! All messages on the wire use a simple length-prefix framing:
//! ```text
//! [4-byte big-endian length][data bytes]
//! ```
//! The first exchange with the relay uses plain JSON.  After the relay has
//! paired two peers, the sender and receiver communicate directly (proxied by
//! the relay) using the same framing: SPAKE2 messages are raw bytes; all
//! subsequent messages are encrypted (see [`crate::crypto`]).

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Maximum allowed single-message size (64 MiB).  Chunks are much smaller in
/// practice; this ceiling prevents malformed messages from exhausting memory.
const MAX_MSG_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Low-level framing
// ---------------------------------------------------------------------------

/// Read one length-prefixed message from `reader` and return its payload.
pub async fn read_msg<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_MSG_BYTES {
        bail!("incoming message is too large ({} bytes)", len);
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Write `data` as a length-prefixed message to `writer`.
///
/// The 4-byte big-endian length prefix and the payload are written in a single
/// call to minimise the number of syscalls for small messages.
pub async fn write_msg<W: AsyncWriteExt + Unpin>(writer: &mut W, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| anyhow::anyhow!("message too large"))?;
    // Combine length prefix and payload into one buffer to reduce syscalls.
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

/// Deserialise a length-prefixed JSON message.
pub async fn read_json<T, R>(reader: &mut R) -> Result<T>
where
    T: for<'de> Deserialize<'de>,
    R: AsyncReadExt + Unpin,
{
    let data = read_msg(reader).await?;
    Ok(serde_json::from_slice(&data)?)
}

/// Serialise and send a length-prefixed JSON message.
pub async fn write_json<T, W>(writer: &mut W, value: &T) -> Result<()>
where
    T: Serialize,
    W: AsyncWriteExt + Unpin,
{
    let data = serde_json::to_vec(value)?;
    write_msg(writer, &data).await
}

// ---------------------------------------------------------------------------
// Relay protocol messages
// ---------------------------------------------------------------------------

/// Sent by a connecting peer to claim a room on the relay.
#[derive(Serialize, Deserialize, Debug)]
pub struct JoinMsg {
    pub code: String,
    pub role: String, // "sender" | "receiver"
}

/// Sent by the relay to both peers once they have been matched.
#[derive(Serialize, Deserialize, Debug)]
pub struct ReadyMsg {
    pub ready: bool,
}

// ---------------------------------------------------------------------------
// Transfer protocol messages (encrypted JSON, sent after SPAKE2)
// ---------------------------------------------------------------------------

/// Metadata about a file that the sender is about to transmit.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FileInfo {
    /// Original file name (no path component).
    pub name: String,
    /// Total file size in bytes.
    pub size: u64,
    /// Lowercase hex-encoded SHA-256 of the complete plaintext file.
    pub hash: String,
    /// 1-based index of this file in the transfer batch.
    pub index: u32,
    /// Total number of files in the batch.
    pub total: u32,
}

/// A tagged, encrypted application-level message exchanged after SPAKE2.
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppMsg {
    FileInfo(FileInfo),
    Chunk { data: String }, // base64-encoded plaintext chunk (encrypted at the frame level)
    Done,
    Error { message: String },
}
