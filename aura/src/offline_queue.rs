use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

/// Magic identifier for Aura Vault-Backed Offline Queue files ("AVQ2").
pub const QUEUE_VAULT_MAGIC: [u8; 4] = *b"AVQ2";
pub const QUEUE_VAULT_VERSION: u8 = 2;

/// A single outbound message queued for offline delivery.
/// Persisted strictly encrypted inside the local vault, never in plaintext SQLite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultQueueRecord {
    pub id: String,
    pub recipient_onion: String,
    pub payload: Vec<u8>,
    pub created_at_secs: u64,
    pub attempts: u32,
    pub next_retry_secs: u64,
}

/// Calculate progressive exponential backoff delay in seconds.
pub fn calculate_exponential_backoff(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 15,
        2 => 30,
        3 => 60,
        4 => 120,
        5 => 300,
        6 => 600,
        _ => 1800, // 30 minutes maximum retry interval
    }
}

/// An in-memory and vault-persisted encrypted queue of outbound messages.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineMessageQueue {
    pub records: Vec<VaultQueueRecord>,
}

impl OfflineMessageQueue {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    /// Enqueues a new outbound message with immediate initial availability.
    pub fn enqueue(&mut self, recipient_onion: &str, payload: &[u8], now_secs: u64) -> String {
        let mut id_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id_bytes);
        let id = hex::encode(id_bytes);

        let record = VaultQueueRecord {
            id: id.clone(),
            recipient_onion: recipient_onion.to_string(),
            payload: payload.to_vec(),
            created_at_secs: now_secs,
            attempts: 0,
            next_retry_secs: now_secs,
        };

        self.records.push(record);
        id
    }

    /// Returns references to all records currently eligible for delivery attempt.
    pub fn peek_ready(&self, now_secs: u64) -> Vec<VaultQueueRecord> {
        self.records
            .iter()
            .filter(|r| now_secs >= r.next_retry_secs)
            .cloned()
            .collect()
    }

    /// Updates the record following a delivery attempt.
    /// If successful, removes the record.
    /// If failed, increments attempts and sets next_retry_secs via exponential backoff.
    pub fn mark_attempt(&mut self, id: &str, success: bool, now_secs: u64) -> bool {
        if success {
            self.remove(id)
        } else if let Some(r) = self.records.iter_mut().find(|r| r.id == id) {
            r.attempts = r.attempts.saturating_add(1);
            let backoff = calculate_exponential_backoff(r.attempts);
            r.next_retry_secs = now_secs.saturating_add(backoff);
            true
        } else {
            false
        }
    }

    /// Removes a record by ID.
    pub fn remove(&mut self, id: &str) -> bool {
        if let Some(pos) = self.records.iter().position(|r| r.id == id) {
            self.records.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Derives an XChaCha20-Poly1305 key from passphrase and salt using calibrated Argon2id.
    pub fn derive_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
        let params = Params::new(65536, 3, 1, Some(32))
            .map_err(|e| anyhow!("Argon2 params derivation error: {e}"))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
            .map_err(|e| anyhow!("Key derivation failed: {e}"))?;
        Ok(key)
    }

    /// Serializes and saves the queue encrypted inside an atomic vault file.
    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> Result<()> {
        let json_bytes = serde_json::to_vec(&self)?;

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let key = Self::derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|e| anyhow!("Cipher initialization error: {e}"))?;

        // Header: Magic(4B) + Version(1B) + Salt(16B) + Nonce(24B) = 45 bytes
        let mut header = [0u8; 45];
        header[0..4].copy_from_slice(&QUEUE_VAULT_MAGIC);
        header[4] = QUEUE_VAULT_VERSION;
        header[5..21].copy_from_slice(&salt);
        header[21..45].copy_from_slice(&nonce_bytes);

        // Encrypt with header bound as Authenticated Associated Data (AAD)
        let nonce = chacha20poly1305::XNonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, Payload { msg: &json_bytes, aad: &header })
            .map_err(|e| anyhow!("Vault queue encryption error: {e}"))?;

        let mut file_data = Vec::with_capacity(header.len() + ciphertext.len());
        file_data.extend_from_slice(&header);
        file_data.extend_from_slice(&ciphertext);

        // Atomic commit via temporary file
        let tmp_path = path.with_extension("queue-tmp");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&tmp_path, &file_data)?;
        std::fs::rename(&tmp_path, path)
            .context("Failed to atomically commit encrypted offline queue")?;

        Ok(())
    }

    /// Loads and decrypts an offline queue from an encrypted vault file.
    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::new());
        }

        let file_data = std::fs::read(path)?;
        if file_data.len() < 45 + 16 {
            bail!("Encrypted queue file is truncated or corrupted");
        }

        let header = &file_data[0..45];
        if header[0..4] != QUEUE_VAULT_MAGIC {
            bail!("Invalid queue vault magic bytes");
        }
        if header[4] != QUEUE_VAULT_VERSION {
            bail!("Unsupported queue vault version: {}", header[4]);
        }

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 24];
        salt.copy_from_slice(&header[5..21]);
        nonce_bytes.copy_from_slice(&header[21..45]);

        let key = Self::derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|e| anyhow!("Cipher initialization error: {e}"))?;

        let nonce = chacha20poly1305::XNonce::from(nonce_bytes);
        let ciphertext = &file_data[45..];

        let plaintext = cipher
            .decrypt(&nonce, Payload { msg: ciphertext, aad: header })
            .map_err(|_| anyhow!("Failed to decrypt offline queue: invalid passphrase or corrupted vault"))?;

        let queue: Self = serde_json::from_slice(&plaintext)
            .context("Failed to deserialize decrypted offline queue records")?;

        Ok(queue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_queue_lifecycle_and_exponential_backoff() {
        let mut queue = OfflineMessageQueue::new();
        assert!(queue.is_empty());

        let id = queue.enqueue("abcdefghijklmnop234567.onion", b"Offline message payload", 1000);
        assert_eq!(queue.len(), 1);

        // Immediate availability at t = 1000
        let ready = queue.peek_ready(1000);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, id);
        assert_eq!(ready[0].attempts, 0);

        // Failed attempt 1 -> next retry at 1000 + 15 = 1015
        assert!(queue.mark_attempt(&id, false, 1000));
        assert_eq!(queue.records[0].attempts, 1);
        assert_eq!(queue.records[0].next_retry_secs, 1015);

        // At t = 1010, not yet ready
        assert!(queue.peek_ready(1010).is_empty());

        // At t = 1015, ready again
        assert_eq!(queue.peek_ready(1015).len(), 1);

        // Failed attempt 2 -> next retry at 1015 + 30 = 1045
        assert!(queue.mark_attempt(&id, false, 1015));
        assert_eq!(queue.records[0].attempts, 2);
        assert_eq!(queue.records[0].next_retry_secs, 1045);

        // Successful delivery at t = 1045 -> removed from queue
        assert!(queue.mark_attempt(&id, true, 1045));
        assert!(queue.is_empty());
    }

    #[test]
    fn test_encrypted_vault_roundtrip_and_tamper_detection() {
        let temp_dir = std::env::temp_dir().join(format!("hermes-queue-test-{}", std::process::id()));
        let queue_file = temp_dir.join("test_outbound.queue.vault");

        let mut queue = OfflineMessageQueue::new();
        queue.enqueue("target1.onion", b"Secret payload 1", 5000);
        queue.enqueue("target2.onion", b"Secret payload 2", 5010);

        let passphrase = "correct-horse-battery-staple";

        // Save encrypted
        assert!(queue.save_encrypted(&queue_file, passphrase).is_ok());
        assert!(queue_file.is_file());

        // Load with correct passphrase
        let loaded = OfflineMessageQueue::load_encrypted(&queue_file, passphrase).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.records[0].payload, b"Secret payload 1");
        assert_eq!(loaded.records[1].payload, b"Secret payload 2");

        // Load with incorrect passphrase must fail
        assert!(OfflineMessageQueue::load_encrypted(&queue_file, "wrong-passphrase").is_err());

        // Tamper detection: flip bit in ciphertext
        let mut raw = std::fs::read(&queue_file).unwrap();
        let last_idx = raw.len() - 1;
        raw[last_idx] ^= 0x01;
        std::fs::write(&queue_file, &raw).unwrap();

        let tampered_result = OfflineMessageQueue::load_encrypted(&queue_file, passphrase);
        assert!(tampered_result.is_err(), "Tampered ciphertext must fail Poly1305 MAC");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
