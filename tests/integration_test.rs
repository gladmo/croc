//! Integration test: full end-to-end file transfer using a local relay.
//!
//! This test spins up an in-process relay, sends a small file through it, and
//! verifies that the received file has identical contents.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{oneshot, Mutex},
    time::timeout,
};
use tokio::io::copy_bidirectional;

use croc::protocol::{read_json, write_json, JoinMsg, ReadyMsg};


// ---------------------------------------------------------------------------
// Inline relay for tests (avoids depending on private relay internals)
// ---------------------------------------------------------------------------

type RoomMap = Arc<Mutex<HashMap<String, oneshot::Sender<TcpStream>>>>;

async fn relay_handle(mut stream: TcpStream, _peer: SocketAddr, rooms: RoomMap) -> anyhow::Result<()> {
    let join: JoinMsg = read_json(&mut stream).await?;
    let code = join.code.trim().to_ascii_lowercase();

    let maybe_tx = {
        let mut map = rooms.lock().await;
        map.remove(&code)
    };

    if let Some(tx) = maybe_tx {
        let _ = tx.send(stream);
    } else {
        let (tx, rx) = oneshot::channel::<TcpStream>();
        {
            let mut map = rooms.lock().await;
            map.insert(code.clone(), tx);
        }
        let mut partner = match rx.await {
            Ok(s) => s,
            Err(_) => return Ok(()),
        };
        let ready = ReadyMsg { ready: true };
        write_json(&mut stream, &ready).await?;
        write_json(&mut partner, &ready).await?;
        let _ = copy_bidirectional(&mut stream, &mut partner).await;
    }
    Ok(())
}

/// Start a relay on a random port and return its address.
async fn start_relay() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let rooms: RoomMap = Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let rooms = rooms.clone();
                    tokio::spawn(async move {
                        let _ = relay_handle(stream, peer, rooms).await;
                    });
                }
                Err(_) => break,
            }
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn send_and_receive_single_file() {
    let relay_addr = start_relay().await;
    let code = "1-alpha-bravo-charlie".to_string();

    // Source file.
    let src_dir = TempDir::new().unwrap();
    let src_file = src_dir.path().join("hello.txt");
    let content = b"hello from croc integration test!";
    tokio::fs::write(&src_file, content).await.unwrap();

    // Destination directory.
    let dst_dir = TempDir::new().unwrap();
    let dst_path = dst_dir.path().to_path_buf();

    let relay_s = relay_addr.clone();
    let code_s = code.clone();
    let sender_task = tokio::spawn(async move {
        croc::sender::send(&relay_s, vec![src_file], Some(code_s))
            .await
            .unwrap();
    });

    // Short delay so the sender connects to the relay first.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let relay_r = relay_addr.clone();
    let code_r = code.clone();
    let receiver_task = tokio::spawn(async move {
        croc::receiver::receive(&relay_r, &code_r, &dst_path)
            .await
            .unwrap();
    });

    timeout(Duration::from_secs(10), sender_task)
        .await
        .expect("sender timed out")
        .expect("sender panicked");
    timeout(Duration::from_secs(10), receiver_task)
        .await
        .expect("receiver timed out")
        .expect("receiver panicked");

    let received = tokio::fs::read(dst_dir.path().join("hello.txt"))
        .await
        .unwrap();
    assert_eq!(&received, content);
}

#[tokio::test]
async fn send_and_receive_multiple_files() {
    let relay_addr = start_relay().await;
    let code = "2-delta-echo-foxtrot".to_string();

    let src_dir = TempDir::new().unwrap();
    let file_a = src_dir.path().join("a.bin");
    let file_b = src_dir.path().join("b.bin");
    // 1 MiB of deterministic data to exercise the chunking logic.
    let data_a: Vec<u8> = (0u32..262_144).flat_map(|i| i.to_le_bytes()).collect();
    let data_b: Vec<u8> = (1u32..262_145).flat_map(|i| i.to_le_bytes()).collect();
    tokio::fs::write(&file_a, &data_a).await.unwrap();
    tokio::fs::write(&file_b, &data_b).await.unwrap();

    let dst_dir = TempDir::new().unwrap();
    let dst_path = dst_dir.path().to_path_buf();

    let relay_s = relay_addr.clone();
    let code_s = code.clone();
    let fa = file_a.clone();
    let fb = file_b.clone();
    let sender_task = tokio::spawn(async move {
        croc::sender::send(&relay_s, vec![fa, fb], Some(code_s))
            .await
            .unwrap();
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let relay_r = relay_addr.clone();
    let code_r = code.clone();
    let receiver_task = tokio::spawn(async move {
        croc::receiver::receive(&relay_r, &code_r, &dst_path)
            .await
            .unwrap();
    });

    timeout(Duration::from_secs(30), sender_task)
        .await
        .expect("sender timed out")
        .expect("sender panicked");
    timeout(Duration::from_secs(30), receiver_task)
        .await
        .expect("receiver timed out")
        .expect("receiver panicked");

    let received_a = tokio::fs::read(dst_dir.path().join("a.bin")).await.unwrap();
    let received_b = tokio::fs::read(dst_dir.path().join("b.bin")).await.unwrap();
    assert_eq!(received_a, data_a);
    assert_eq!(received_b, data_b);
}

#[tokio::test]
async fn wrong_password_spake2_produces_different_keys() {
    // Verify at the crypto level that SPAKE2 with mismatched passwords
    // produces distinct keys, which means any AEAD decryption will fail.
    // Passwords are generated at runtime to avoid hard-coded cryptographic literals.
    let pw_correct = format!("pw-correct-{}", rand::random::<u64>());
    let pw_wrong = format!("pw-wrong-{}", rand::random::<u64>());

    let (sender_state, msg_a) = croc::crypto::spake_sender_start(&pw_correct);
    let (receiver_state, msg_b) = croc::crypto::spake_receiver_start(&pw_wrong);

    let key_s = sender_state.finish(&msg_b).unwrap();
    let key_r = receiver_state.finish(&msg_a).unwrap();

    // Keys must differ.
    assert_ne!(key_s, key_r, "different passwords should produce different keys");

    // Encryption with key_s cannot be decrypted with key_r.
    let ct = croc::crypto::encrypt(&key_s, 0, b"secret").unwrap();
    assert!(
        croc::crypto::decrypt(&key_r, 0, &ct).is_err(),
        "decryption with wrong key should fail"
    );
}
