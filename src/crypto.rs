//! Cryptographic helpers: SPAKE2 key exchange and ChaCha20-Poly1305 AEAD.
//!
//! # Key exchange
//! Both peers share the same code phrase.  SPAKE2 uses that shared secret to
//! derive an identical session key without ever transmitting the secret itself.
//! The sender acts as the SPAKE2 "A" side; the receiver acts as "B".
//!
//! # Encryption
//! After the key is established every application-layer message is encrypted
//! with ChaCha20-Poly1305.  A monotonically increasing 64-bit counter is
//! encoded into the first 8 bytes of the 12-byte nonce (the remaining 4 bytes
//! are zero) to ensure unique nonces.

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio::io::AsyncReadExt;

// SPAKE2 identity strings
const ID_SENDER: &[u8] = b"croc-sender";
const ID_RECEIVER: &[u8] = b"croc-receiver";

// HKDF info string
const HKDF_INFO: &[u8] = b"croc file transfer v1";

// Read buffer size for streaming SHA-256 computation.
const HASH_BUF: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// SPAKE2
// ---------------------------------------------------------------------------

/// Opaque state kept by the sender after generating its first SPAKE2 message.
pub struct SenderSpake(Spake2<Ed25519Group>);

/// Opaque state kept by the receiver after generating its first SPAKE2 message.
pub struct ReceiverSpake(Spake2<Ed25519Group>);

/// Sender side: create initial SPAKE2 message.
///
/// Returns `(state, outbound_message)`.  Send `outbound_message` to the peer,
/// then call [`SenderSpake::finish`] with the peer's reply.
pub fn spake_sender_start(password: &str) -> (SenderSpake, Vec<u8>) {
    let (s, msg) = Spake2::<Ed25519Group>::start_a(
        &Password::new(password.as_bytes()),
        &Identity::new(ID_SENDER),
        &Identity::new(ID_RECEIVER),
    );
    (SenderSpake(s), msg)
}

impl SenderSpake {
    /// Finish SPAKE2 given the receiver's message and derive the session key.
    pub fn finish(self, peer_msg: &[u8]) -> Result<[u8; 32]> {
        let key_material = self
            .0
            .finish(peer_msg)
            .map_err(|_| anyhow::anyhow!("SPAKE2 key exchange failed"))?;
        derive_key(&key_material)
    }
}

/// Receiver side: create initial SPAKE2 message.
///
/// Returns `(state, outbound_message)`.  Send `outbound_message` to the peer,
/// then call [`ReceiverSpake::finish`] with the peer's reply.
pub fn spake_receiver_start(password: &str) -> (ReceiverSpake, Vec<u8>) {
    let (s, msg) = Spake2::<Ed25519Group>::start_b(
        &Password::new(password.as_bytes()),
        &Identity::new(ID_SENDER),
        &Identity::new(ID_RECEIVER),
    );
    (ReceiverSpake(s), msg)
}

impl ReceiverSpake {
    /// Finish SPAKE2 given the sender's message and derive the session key.
    pub fn finish(self, peer_msg: &[u8]) -> Result<[u8; 32]> {
        let key_material = self
            .0
            .finish(peer_msg)
            .map_err(|_| anyhow::anyhow!("SPAKE2 key exchange failed"))?;
        derive_key(&key_material)
    }
}

/// Derive a 32-byte session key from raw SPAKE2 key material via HKDF-SHA256.
fn derive_key(ikm: &[u8]) -> Result<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(None, ikm);
    let mut key = [0u8; 32];
    hkdf.expand(HKDF_INFO, &mut key)
        .map_err(|_| anyhow::anyhow!("HKDF expansion failed"))?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// AEAD encryption / decryption
// ---------------------------------------------------------------------------

/// Build a 12-byte ChaCha20-Poly1305 nonce from a counter.
fn counter_nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&counter.to_be_bytes());
    *Nonce::from_slice(&nonce)
}

/// Encrypt `plaintext` with the session `key` and `counter`-derived nonce.
pub fn encrypt(key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = counter_nonce(counter);
    cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| anyhow::anyhow!("encryption failed"))
}

/// Decrypt a ciphertext produced by [`encrypt`].
pub fn decrypt(key: &[u8; 32], counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = counter_nonce(counter);
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("decryption failed — wrong key or corrupted data"))
}

// ---------------------------------------------------------------------------
// Encrypted message framing helpers
// ---------------------------------------------------------------------------

/// Serialise `value` to JSON, encrypt it, and base64-encode the ciphertext.
pub fn seal_json<T: serde::Serialize>(key: &[u8; 32], counter: u64, value: &T) -> Result<String> {
    let plain = serde_json::to_vec(value)?;
    let ct = encrypt(key, counter, &plain)?;
    Ok(B64.encode(ct))
}

/// Base64-decode, decrypt, and deserialise a value produced by [`seal_json`].
pub fn open_json<T: for<'de> serde::Deserialize<'de>>(
    key: &[u8; 32],
    counter: u64,
    encoded: &str,
) -> Result<T> {
    let ct = B64.decode(encoded)?;
    let plain = decrypt(key, counter, &ct)?;
    Ok(serde_json::from_slice(&plain)?)
}

// ---------------------------------------------------------------------------
// Sealed envelope protocol message
// ---------------------------------------------------------------------------

/// A wire message that carries an encrypted application payload.
///
/// The `data` field contains the base64-encoded ChaCha20-Poly1305 ciphertext
/// of a JSON-serialised [`crate::protocol::AppMsg`].
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Envelope {
    /// Monotonic counter value used to reconstruct the nonce.
    pub seq: u64,
    /// Base64-encoded ciphertext.
    pub data: String,
}

impl Envelope {
    /// Seal `payload` into an envelope.
    pub fn seal<T: serde::Serialize>(key: &[u8; 32], seq: u64, payload: &T) -> Result<Self> {
        Ok(Self {
            seq,
            data: seal_json(key, seq, payload)?,
        })
    }

    /// Open this envelope and deserialise the payload.
    pub fn open<T: for<'de> serde::Deserialize<'de>>(&self, key: &[u8; 32]) -> Result<T> {
        open_json(key, self.seq, &self.data)
    }
}

// ---------------------------------------------------------------------------
// SHA-256 helpers
// ---------------------------------------------------------------------------

/// Return the lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

/// Compute the SHA-256 hash of a file by streaming, without loading it into memory.
///
/// Uses a 64 KiB read buffer so memory usage is O(1) regardless of file size.
pub async fn sha256_file(path: &std::path::Path) -> Result<String> {
    use sha2::Digest;
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; HASH_BUF];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    /// Generate a random 32-byte key for use within a single test.
    fn random_key() -> [u8; 32] {
        rand::thread_rng().gen()
    }

    /// Generate a random password string for use within a single test.
    fn random_password() -> String {
        format!("pw-{}", rand::thread_rng().gen::<u64>())
    }

    #[test]
    fn round_trip_encrypt_decrypt() {
        let key = random_key();
        let plain = b"hello croc";
        let ct = encrypt(&key, 0, plain).unwrap();
        let got = decrypt(&key, 0, &ct).unwrap();
        assert_eq!(got, plain);
    }

    #[test]
    fn wrong_counter_fails_decryption() {
        let key = random_key();
        let ct = encrypt(&key, 0, b"data").unwrap();
        assert!(decrypt(&key, 1, &ct).is_err());
    }

    #[test]
    fn spake2_key_agreement() {
        let pw = random_password();
        let (sender_state, msg_a) = spake_sender_start(&pw);
        let (receiver_state, msg_b) = spake_receiver_start(&pw);
        let key_a = sender_state.finish(&msg_b).unwrap();
        let key_b = receiver_state.finish(&msg_a).unwrap();
        assert_eq!(key_a, key_b);
    }

    #[test]
    fn spake2_wrong_password_yields_different_keys() {
        // Two independently generated passwords are effectively guaranteed to differ.
        let pw_a = random_password();
        let pw_b = random_password();
        let (sender_state, msg_a) = spake_sender_start(&pw_a);
        let (receiver_state, msg_b) = spake_receiver_start(&pw_b);
        // finish() may succeed but keys must differ.
        let key_a = sender_state.finish(&msg_b).unwrap();
        let key_b = receiver_state.finish(&msg_a).unwrap();
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn sha256_known_value() {
        // echo -n "" | sha256sum
        let digest = sha256_hex(b"");
        assert_eq!(
            digest,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn seal_open_round_trip() {
        let key = random_key();
        let msg = crate::protocol::AppMsg::Done;
        let env = Envelope::seal(&key, 5, &msg).unwrap();
        let got: crate::protocol::AppMsg = env.open(&key).unwrap();
        assert!(matches!(got, crate::protocol::AppMsg::Done));
    }

    #[tokio::test]
    async fn sha256_file_matches_sha256_hex() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.bin");
        let content = b"the quick brown fox";
        tokio::fs::write(&path, content).await.unwrap();
        let file_digest = sha256_file(&path).await.unwrap();
        let mem_digest = sha256_hex(content);
        assert_eq!(file_digest, mem_digest);
    }
}
