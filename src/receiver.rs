//! File receiver implementation.
//!
//! Connects to the relay using the code phrase typed by the user, performs a
//! SPAKE2 key exchange, then receives and decrypts each file, verifying the
//! SHA-256 hash after every file is fully written.
//!
//! # Usage
//! ```text
//! croc receive [--relay <host:port>] <code>
//! ```

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use indicatif::{ProgressBar, ProgressStyle};
use tokio::{
    fs,
    io::AsyncWriteExt,
    net::TcpStream,
};

use crate::{
    crypto::{sha256_file, spake_receiver_start, Envelope},
    protocol::{read_json, write_json, AppMsg, JoinMsg, ReadyMsg},
    protocol::{read_msg, write_msg},
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Returns `true` if the error represents a clean connection close from the peer.
fn is_connection_closed(e: &anyhow::Error) -> bool {
    if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
        matches!(
            io_err.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
        )
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Receive files from a sender through the relay.
///
/// Files are saved into `output_dir`.  Pass `"."` to save into the current
/// working directory (the default for the CLI).
pub async fn receive(relay: &str, code: &str, output_dir: &std::path::Path) -> Result<()> {
    let code = code.trim().to_ascii_lowercase();

    // Connect to relay and join the room.
    let mut stream = TcpStream::connect(relay)
        .await
        .with_context(|| format!("failed to connect to relay at {}", relay))?;

    write_json(
        &mut stream,
        &JoinMsg {
            code: code.clone(),
            role: "receiver".to_string(),
        },
    )
    .await?;

    // Wait for the relay to signal that both peers are connected.
    let _ready: ReadyMsg = read_json(&mut stream).await?;
    println!("Connected to sender — starting key exchange...");

    // SPAKE2 key exchange: receiver generates its own message.
    let (spake_state, msg_b) = spake_receiver_start(&code);

    // Receive sender's SPAKE2 message first, then send ours.
    let msg_a = read_msg(&mut stream).await?;
    write_msg(&mut stream, &msg_b).await?;

    let session_key = spake_state
        .finish(&msg_a)
        .context("SPAKE2 key exchange failed — wrong code?")?;
    println!("Secure channel established.");

    loop {
        // Read next envelope.  Each envelope carries its own seq for AEAD.
        let env: Envelope = match read_json(&mut stream).await {
            Ok(e) => e,
            Err(e) => {
                // Connection closed by sender — normal end.
                if is_connection_closed(&e) {
                    break;
                }
                return Err(e);
            }
        };

        let msg: AppMsg = env.open(&session_key)?;

        match msg {
            AppMsg::FileInfo(info) => {
                println!(
                    "Receiving [{}/{}]: {} ({} bytes)",
                    info.index, info.total, info.name, info.size
                );
                receive_file(&mut stream, &session_key, info, output_dir).await?;
            }
            AppMsg::Done => {
                // Top-level Done: all files transferred.
                // Send final acknowledgement (seq=0 — receiver sends only once).
                let ack = Envelope::seal(&session_key, 0, &AppMsg::Done)?;
                write_json(&mut stream, &ack).await?;
                println!("All files received.");
                break;
            }
            AppMsg::Error { message } => {
                bail!("sender reported error: {}", message);
            }
            other => {
                bail!("unexpected message: {:?}", other);
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Per-file helper
// ---------------------------------------------------------------------------

async fn receive_file(
    stream: &mut TcpStream,
    key: &[u8; 32],
    info: crate::protocol::FileInfo,
    output_dir: &std::path::Path,
) -> Result<()> {
    let pb = ProgressBar::new(info.size);
    pb.set_style(
        ProgressStyle::with_template(
            "[{elapsed_precise}] [{wide_bar:.green/blue}] {bytes}/{total_bytes} ({eta})",
        )
        .unwrap()
        .progress_chars("#>-"),
    );

    // Write received chunks directly to a temporary file inside output_dir so
    // that the rename at the end is guaranteed to be an atomic same-filesystem
    // operation and the whole file is never held in memory.
    let temp_name = format!(".croc-{:016x}.tmp", rand::random::<u64>());
    let temp_path = output_dir.join(&temp_name);
    let mut temp_file = fs::File::create(&temp_path)
        .await
        .with_context(|| format!("cannot create temp file {}", temp_path.display()))?;

    let result = receive_chunks(stream, key, &info, &mut temp_file, &pb).await;

    // Flush and close the temp file before any further processing.
    let _ = temp_file.flush().await;
    drop(temp_file);

    if let Err(e) = result {
        pb.abandon();
        let _ = fs::remove_file(&temp_path).await;
        return Err(e);
    }

    pb.finish();

    // Verify integrity by streaming the temp file through SHA-256.
    // This avoids loading the file back into memory for hashing.
    let actual_hash = sha256_file(&temp_path).await?;
    if actual_hash != info.hash {
        let _ = fs::remove_file(&temp_path).await;
        bail!(
            "hash mismatch for '{}': expected {}, got {}",
            info.name,
            info.hash,
            actual_hash
        );
    }

    // Sanitise the file name: strip any path components.
    let safe_name = std::path::Path::new(&info.name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("received_file")
        .to_string();

    // Pick a final path that doesn't collide with an existing file.
    let out_path = unique_path(output_dir, &safe_name).await;

    // Rename temp → final (atomic on same filesystem).
    fs::rename(&temp_path, &out_path)
        .await
        .with_context(|| format!("failed to move temp file to {}", out_path.display()))?;

    println!("Saved: {}", out_path.display());
    Ok(())
}

/// Read chunks from `stream` and write plaintext to `dest` until a per-file Done arrives.
async fn receive_chunks(
    stream: &mut TcpStream,
    key: &[u8; 32],
    info: &crate::protocol::FileInfo,
    dest: &mut fs::File,
    pb: &ProgressBar,
) -> Result<()> {
    loop {
        let env: Envelope = read_json(stream).await?;
        let msg: AppMsg = env.open(key)?;

        match msg {
            AppMsg::Chunk { data } => {
                let chunk = B64.decode(&data).context("invalid base64 in chunk")?;
                dest.write_all(&chunk).await?;
                pb.inc(chunk.len() as u64);
            }
            AppMsg::Done => {
                return Ok(());
            }
            AppMsg::Error { message } => {
                bail!("sender error during transfer of '{}': {}", info.name, message);
            }
            other => {
                bail!("unexpected message during file transfer: {:?}", other);
            }
        }
    }
}

/// Return a path inside `dir` that does not exist by appending `.1`, `.2`, … if needed.
async fn unique_path(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let base = dir.join(name);
    if !base.exists() {
        return base;
    }
    let stem = base.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
    let ext = base.extension().and_then(|e| e.to_str()).unwrap_or("");

    let mut counter = 1u32;
    loop {
        let candidate = if ext.is_empty() {
            format!("{}.{}", stem, counter)
        } else {
            format!("{}.{}.{}", stem, counter, ext)
        };
        let path = dir.join(&candidate);
        if !path.exists() {
            return path;
        }
        counter += 1;
    }
}
