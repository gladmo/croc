//! TCP relay server.
//!
//! The relay pairs a *sender* and a *receiver* that share the same code
//! phrase.  After pairing it transparently proxies all bytes between the two
//! TCP connections; it never sees the plaintext of the transferred files.
//!
//! # Protocol (relay handshake)
//! 1. Client connects and sends a length-prefixed [`JoinMsg`] JSON message.
//! 2. The relay either:
//!    - stores the connection and waits (first peer), or
//!    - notifies both peers with a [`ReadyMsg`] and enters proxy mode (second peer).

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use anyhow::Result;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{oneshot, Mutex},
};
use tokio::io::copy_bidirectional;

use crate::protocol::{read_json, write_json, JoinMsg, ReadyMsg};

// ---------------------------------------------------------------------------
// Room bookkeeping
// ---------------------------------------------------------------------------

type RoomMap = Arc<Mutex<HashMap<String, oneshot::Sender<TcpStream>>>>;

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Run the relay server, listening on `0.0.0.0:{port}`.
///
/// This function never returns under normal operation.
pub async fn run(port: u16) -> Result<()> {
    let addr = format!("0.0.0.0:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    println!("Relay listening on {}", addr);

    let rooms: RoomMap = Arc::new(Mutex::new(HashMap::new()));

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let rooms = rooms.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, peer, rooms).await {
                        eprintln!("[relay] client {} error: {}", peer, e);
                    }
                });
            }
            Err(e) => {
                eprintln!("[relay] accept error: {}", e);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Per-client handler
// ---------------------------------------------------------------------------

async fn handle_client(mut stream: TcpStream, peer: SocketAddr, rooms: RoomMap) -> Result<()> {
    // Read the client's join message.
    let join: JoinMsg = read_json(&mut stream).await?;
    let code = join.code.trim().to_ascii_lowercase();
    eprintln!("[relay] {} joined room '{}' as {}", peer, code, join.role);

    // Try to take the waiting peer from the room map.
    let maybe_tx = {
        let mut map = rooms.lock().await;
        map.remove(&code)
    };

    if let Some(tx) = maybe_tx {
        // We are the second peer — the room already has someone waiting.
        // Send that waiting peer's stream to its handler, then get out of the
        // way so the first handler can proxy both connections.
        eprintln!("[relay] room '{}' paired — starting proxy", code);
        tx.send(stream)
            .map_err(|_| anyhow::anyhow!("waiting peer disconnected before pairing"))?;
    } else {
        // We are the first peer — create a oneshot channel and wait.
        let (tx, rx) = oneshot::channel::<TcpStream>();
        {
            let mut map = rooms.lock().await;
            map.insert(code.clone(), tx);
        }

        // Block until the second peer arrives (or the client disconnects).
        let mut partner = match rx.await {
            Ok(s) => s,
            Err(_) => {
                // The room entry was dropped without a partner connecting.
                let mut map = rooms.lock().await;
                map.remove(&code);
                return Ok(());
            }
        };

        // Notify both peers that they are paired.
        let ready = ReadyMsg { ready: true };
        write_json(&mut stream, &ready).await?;
        write_json(&mut partner, &ready).await?;

        // Proxy bytes bidirectionally until one side closes the connection.
        eprintln!("[relay] room '{}' proxying", code);
        let _ = copy_bidirectional(&mut stream, &mut partner).await;
        eprintln!("[relay] room '{}' closed", code);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// Spin up a relay on a random port, connect two clients, verify pairing.
    #[tokio::test]
    async fn relay_pairs_two_clients() {
        // Start relay on a random OS-assigned port.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let rooms: RoomMap = Arc::new(Mutex::new(HashMap::new()));

        // Spawn relay accept loop for a single pair.
        let rooms_a = rooms.clone();
        tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                let rooms = rooms_a.clone();
                tokio::spawn(async move {
                    let _ = handle_client(stream, peer, rooms).await;
                });
            }
        });

        let addr = format!("127.0.0.1:{}", port);
        let code = "test-room-xyz";

        // Sender connects first.
        let mut sender = TcpStream::connect(&addr).await.unwrap();
        write_json(
            &mut sender,
            &JoinMsg {
                code: code.to_string(),
                role: "sender".to_string(),
            },
        )
        .await
        .unwrap();

        // Receiver connects.
        let mut receiver = TcpStream::connect(&addr).await.unwrap();
        write_json(
            &mut receiver,
            &JoinMsg {
                code: code.to_string(),
                role: "receiver".to_string(),
            },
        )
        .await
        .unwrap();

        // Both should receive ReadyMsg.
        let ready_s: ReadyMsg = read_json(&mut sender).await.unwrap();
        let ready_r: ReadyMsg = read_json(&mut receiver).await.unwrap();
        assert!(ready_s.ready);
        assert!(ready_r.ready);

        // Verify bidirectional proxy: sender → receiver.
        sender.write_all(b"ping").await.unwrap();
        sender.shutdown().await.unwrap();
        let mut buf = Vec::new();
        receiver.read_to_end(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }
}
