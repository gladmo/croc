//! File sender implementation.
//!
//! Connects to the relay, announces its room code, waits for a receiver, then
//! performs a SPAKE2 key exchange and streams each file encrypted with
//! ChaCha20-Poly1305.
//!
//! # Usage
//! ```text
//! croc send [--relay <host:port>] [--code <code>] <file> [<file>...]
//! ```

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use indicatif::{ProgressBar, ProgressStyle};
use tokio::{
    fs::File,
    io::AsyncReadExt,
    net::TcpStream,
};

use crate::{
    crypto::{sha256_file, spake_sender_start, Envelope},
    protocol::{read_json, write_json, AppMsg, FileInfo, JoinMsg, ReadyMsg},
    protocol::{read_msg, write_msg},
    words::generate_code,
};

/// Chunk size used when streaming a file (512 KiB).
///
/// Each chunk is base64-encoded before being placed in the encrypted JSON
/// envelope, resulting in ~683 KiB on the wire per chunk.  Tuning this value
/// trades off memory usage against the number of round-trips.
const CHUNK_SIZE: usize = 512 * 1024;

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Send one or more files through the relay.
///
/// Prints the code phrase to stdout so the receiver knows what to type.
pub async fn send(relay: &str, files: Vec<PathBuf>, code: Option<String>) -> Result<()> {
    // Validate files before touching the network.
    for path in &files {
        if !path.exists() {
            bail!("file not found: {}", path.display());
        }
        if !path.is_file() {
            bail!("not a regular file: {}", path.display());
        }
    }

    let code = code.unwrap_or_else(generate_code);
    println!("On the other computer run:");
    println!();
    println!("    croc receive {}", code);
    println!();

    // Connect to relay and announce the room.
    let mut stream = TcpStream::connect(relay)
        .await
        .with_context(|| format!("failed to connect to relay at {}", relay))?;

    write_json(
        &mut stream,
        &JoinMsg {
            code: code.clone(),
            role: "sender".to_string(),
        },
    )
    .await?;

    println!("Waiting for receiver...");

    // Block until the relay signals that a receiver has joined.
    let _ready: ReadyMsg = read_json(&mut stream).await?;
    println!("Receiver connected — starting key exchange...");

    // SPAKE2 key exchange: sender goes first.
    let (spake_state, msg_a) = spake_sender_start(&code);
    write_msg(&mut stream, &msg_a).await?;

    let msg_b = read_msg(&mut stream).await?;
    let session_key = spake_state
        .finish(&msg_b)
        .context("SPAKE2 key exchange failed — wrong code?")?;
    println!("Secure channel established.");

    // Send each file in sequence.
    let total = files.len() as u32;
    let mut seq: u64 = 0;

    for (idx, path) in files.iter().enumerate() {
        send_file(&mut stream, &session_key, &mut seq, path, idx as u32 + 1, total).await?;
    }

    // Signal that all files have been sent.
    let done_env = Envelope::seal(&session_key, seq, &AppMsg::Done)?;
    write_json(&mut stream, &done_env).await?;

    // Wait for the receiver's final acknowledgement.
    let env: Envelope = read_json(&mut stream).await?;
    let msg: AppMsg = env.open(&session_key)?;
    match msg {
        AppMsg::Done => {
            println!("Transfer complete.");
        }
        AppMsg::Error { message } => {
            bail!("receiver reported error: {}", message);
        }
        other => {
            bail!("unexpected final message: {:?}", other);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Per-file helper
// ---------------------------------------------------------------------------

async fn send_file(
    stream: &mut TcpStream,
    key: &[u8; 32],
    seq: &mut u64,
    path: &PathBuf,
    index: u32,
    total: u32,
) -> Result<()> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    // Pass 1: stream the file to compute SHA-256 without buffering the whole
    // file in memory.  Memory usage is O(CHUNK_SIZE) regardless of file size.
    let file_hash = sha256_file(path)
        .await
        .with_context(|| format!("cannot hash {}", path.display()))?;

    // File size from metadata (avoids an extra stat syscall after hashing).
    let file_size = tokio::fs::metadata(path).await?.len();

    println!(
        "Sending [{}/{}]: {} ({} bytes)",
        index, total, file_name, file_size
    );

    // Send file metadata (encrypted).
    let info = AppMsg::FileInfo(FileInfo {
        name: file_name.clone(),
        size: file_size,
        hash: file_hash,
        index,
        total,
    });
    let env = Envelope::seal(key, *seq, &info)?;
    *seq += 1;
    write_json(stream, &env).await?;

    // Pass 2: open file again and stream chunks with a progress bar.
    // Each chunk is base64-encoded and encrypted independently.
    let mut file = File::open(path)
        .await
        .with_context(|| format!("cannot open {}", path.display()))?;

    let pb = ProgressBar::new(file_size);
    pb.set_style(
        ProgressStyle::with_template(
            "[{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta})",
        )
        .unwrap()
        .progress_chars("#>-"),
    );

    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let b64 = B64.encode(&buf[..n]);
        let chunk_msg = AppMsg::Chunk { data: b64 };
        let env = Envelope::seal(key, *seq, &chunk_msg)?;
        *seq += 1;
        write_json(stream, &env).await?;
        pb.inc(n as u64);
    }

    pb.finish_with_message("sent");

    // Signal end of this file.
    let done = AppMsg::Done;
    let env = Envelope::seal(key, *seq, &done)?;
    *seq += 1;
    write_json(stream, &env).await?;

    println!("Sent: {}", file_name);
    Ok(())
}
