use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, SeekFrom};
use tokio::sync::Mutex;
use arti_client::DataStream;

use crate::{constant_time_eq, sign_message, verify_message, PrivateKey, PublicKey};

/// Hermes Chunked Transfer Protocol Frame Magic (`HCTP`).
pub const CTP_FRAME_MAGIC: [u8; 4] = *b"HCTP";

/// Hermes Transfer Manifest Magic (`HCMF`).
pub const CTP_MANIFEST_MAGIC: [u8; 4] = *b"HCMF";

/// Frame Types:
pub const FRAME_TYPE_MANIFEST: u8 = 0x10;
pub const FRAME_TYPE_MANIFEST_ACK: u8 = 0x11;
pub const FRAME_TYPE_CIRCUIT_JOIN: u8 = 0x12;
pub const FRAME_TYPE_CIRCUIT_JOIN_ACK: u8 = 0x13;
pub const FRAME_TYPE_DATA_CHUNK: u8 = 0x20;
pub const FRAME_TYPE_CHUNK_ACK: u8 = 0x21;
pub const FRAME_TYPE_CHUNK_NEED: u8 = 0x22;
pub const FRAME_TYPE_FOUNTAIN_SYMBOL: u8 = 0x25;
pub const FRAME_TYPE_BLOCK_DONE: u8 = 0x26;
pub const FRAME_TYPE_TRANSFER_DONE: u8 = 0x30;
pub const FRAME_TYPE_TRANSFER_ABORT: u8 = 0x31;

/// Standard Chunk Size: 64 KiB (65,536 bytes).
/// Fits well within Tor's 500-cell stream window (~132 cells) and enables Stop-and-Wait pacing.
pub const STANDARD_CHUNK_SIZE: usize = 65536;

/// Reserved Symbol Size for Fountain Mode: 1960 bytes.
/// Header (13B) + Tag (16B) + Payload (1960B) + Padding (3B) = 1992 bytes (exact 4 Tor cells of 498B).
pub const FOUNTAIN_SYMBOL_SIZE: usize = 1960;

/// Maximum allowable single file transfer length (10 GiB) to prevent disk exhaustion attacks.
pub const MAX_TRANSFER_FILE_LEN: u64 = 10 * 1024 * 1024 * 1024;

/// Cell payload capacity on Tor (514B cell minus 16B link/relay header).
pub const TOR_CELL_DATA_LEN: usize = 498;

/// Idle read timeout for a chunk frame (30 seconds).
pub const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum retransmission attempts per chunk before failing a transfer.
pub const MAX_CHUNK_RETRIES: usize = 5;

/// Transfer mode negotiation options for Hermes transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferMode {
    /// Standard Mode: Single-circuit sequential verified 64 KiB chunks with Stop-and-Wait ACKs.
    /// 0% data overhead; maximum stealth on a single Tor circuit.
    Standard,
    /// Turbo Mode: Parallel multi-circuit work-stealing verified chunks over 2-3 circuits.
    /// ~0% data overhead; 2-3x throughput speedup.
    Turbo,
    /// Fountain Mode: Parallel rateless RaptorQ symbols over 2-4 circuits.
    /// ~3-8% data overhead; zero tail-latency and instantaneous recovery on lossy circuits.
    Fountain,
}

impl std::fmt::Display for TransferMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransferMode::Standard => write!(f, "STANDARD"),
            TransferMode::Turbo => write!(f, "TURBO"),
            TransferMode::Fountain => write!(f, "FOUNTAIN"),
        }
    }
}

/// Cryptographically signed metadata manifest for a file transfer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferManifest {
    pub transfer_id: [u8; 8],
    pub filename: String,
    pub file_len: u64,
    pub mime_type: String,
    pub mode: TransferMode,
    pub root_hash: [u8; 32],
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub chunk_hashes: Vec<[u8; 32]>,
    pub max_circuits: u8,
    pub sender_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

impl TransferManifest {
    /// Deterministically serializes manifest contents into a signature preimage with domain separation and length prefixes.
    pub fn compute_preimage(&self) -> Vec<u8> {
        let mut preimage = Vec::with_capacity(256 + self.chunk_hashes.len() * 32);
        preimage.extend_from_slice(b"HERMES_TRANSFER_MANIFEST_V2\0");
        preimage.extend_from_slice(&self.transfer_id);

        let fn_bytes = self.filename.as_bytes();
        preimage.extend_from_slice(&(fn_bytes.len() as u32).to_be_bytes());
        preimage.extend_from_slice(fn_bytes);

        preimage.extend_from_slice(&self.file_len.to_be_bytes());

        let mt_bytes = self.mime_type.as_bytes();
        preimage.extend_from_slice(&(mt_bytes.len() as u32).to_be_bytes());
        preimage.extend_from_slice(mt_bytes);

        preimage.push(match self.mode {
            TransferMode::Standard => 0x01,
            TransferMode::Turbo => 0x02,
            TransferMode::Fountain => 0x03,
        });
        preimage.extend_from_slice(&self.root_hash);
        preimage.extend_from_slice(&self.chunk_size.to_be_bytes());
        preimage.extend_from_slice(&self.total_chunks.to_be_bytes());
        preimage.push(self.max_circuits);
        for hash in &self.chunk_hashes {
            preimage.extend_from_slice(hash);
        }
        preimage
    }

    /// Signs the manifest using the sender's private key.
    pub fn sign(&mut self, privkey: &PrivateKey, passphrase: &str) -> Result<()> {
        let preimage = self.compute_preimage();
        self.signature = sign_message(&preimage, privkey, passphrase)?;
        Ok(())
    }

    /// Verifies the detached signature on the manifest against the sender's public key.
    /// Strictly rejects self-signed manifests by requiring expected_sender.
    /// Enforces size bounds on file_len, chunk_size, and chunk counts against resource exhaustion.
    pub fn verify(&self, expected_sender: Option<&PublicKey>) -> Result<()> {
        let pubkey_holder;
        let pubkey = match expected_sender {
            Some(p) => {
                if !self.sender_pubkey.is_empty() && !constant_time_eq(&self.sender_pubkey, &p.bytes) {
                    bail!("Manifest sender_pubkey mismatch with expected peer certificate");
                }
                p
            }
            None => {
                if !self.sender_pubkey.is_empty() {
                    pubkey_holder = PublicKey { bytes: self.sender_pubkey.clone() };
                    &pubkey_holder
                } else {
                    bail!("Manifest verification rejected: expected_sender public key is required (self-signed manifests not accepted)");
                }
            }
        };

        if self.signature.is_empty() {
            bail!("Transfer manifest missing cryptographic signature");
        }

        // Validate manifest sanity and sizes against resource exhaustion
        if self.file_len > MAX_TRANSFER_FILE_LEN {
            bail!("Manifest file_len {} exceeds maximum allowed transfer size ({})", self.file_len, MAX_TRANSFER_FILE_LEN);
        }
        if self.chunk_size < 512 || self.chunk_size > 1024 * 1024 {
            bail!("Manifest chunk_size {} out of valid bounds [512, 1048576]", self.chunk_size);
        }
        let expected_chunks = if self.file_len == 0 {
            0
        } else {
            ((self.file_len - 1) / self.chunk_size as u64) + 1
        };
        if self.total_chunks as u64 != expected_chunks {
            bail!("Manifest total_chunks {} does not match computed chunk count {}", self.total_chunks, expected_chunks);
        }
        if self.chunk_hashes.len() != self.total_chunks as usize {
            bail!("Manifest chunk_hashes length {} does not match total_chunks {}", self.chunk_hashes.len(), self.total_chunks);
        }

        let preimage = self.compute_preimage();
        let valid = verify_message(&preimage, &self.signature, pubkey)
            .context("Failed executing OpenPGP signature verification on transfer manifest")?;
        if !valid {
            bail!("Invalid signature on transfer manifest: possible tampering or identity mismatch");
        }
        Ok(())
    }
}

/// Live progress notification emitted during a transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: [u8; 8],
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub current_chunk: u32,
    pub total_chunks: u32,
    pub mode: TransferMode,
    pub circuit_count: usize,
    pub is_complete: bool,
}

/// Final summary statistics for a completed file transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStats {
    pub transfer_id: [u8; 8],
    pub total_bytes: u64,
    pub total_chunks: u32,
    pub chunks_sent: u32,
    pub chunks_retransmitted: u32,
    pub elapsed: Duration,
    pub bytes_per_sec: f64,
    pub mode: TransferMode,
}

/// Sanitizes a file name received from a remote peer to strictly prevent path traversal attacks.
pub fn sanitize_filename(raw: &str) -> String {
    let path = Path::new(raw);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unnamed_transfer");

    let clean: String = file_name
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '.' || *c == '-' || *c == '_' || *c == ' ')
        .collect();

    if clean.is_empty() || clean.starts_with('.') {
        format!("hermes_{}.bin", hex::encode(&rand::random::<[u8; 4]>()))
    } else {
        clean
    }
}

/// Writes a framed TransferManifest over an async stream.
pub async fn write_manifest_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    manifest: &TransferManifest,
) -> Result<usize> {
    let json_bytes = serde_json::to_vec(manifest)?;
    let len = u32::try_from(json_bytes.len())
        .map_err(|_| anyhow!("Manifest JSON payload exceeds 4 GB"))?;

    writer.write_all(&CTP_MANIFEST_MAGIC).await?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&json_bytes).await?;
    writer.flush().await?;
    Ok(8 + json_bytes.len())
}

/// Reads a framed TransferManifest from an async stream with a timeout.
pub async fn read_manifest_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<TransferManifest> {
    let mut header = [0u8; 8];
    tokio::time::timeout(timeout, reader.read_exact(&mut header))
        .await
        .map_err(|_| anyhow!("Timeout waiting for transfer manifest header"))?
        .context("Failed reading transfer manifest header")?;

    if header[0..4] != CTP_MANIFEST_MAGIC && header[0..4] != CTP_FRAME_MAGIC {
        bail!("Invalid manifest magic: expected HCMF or HCTP, got {:?}", &header[0..4]);
    }

    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > 10 * 1024 * 1024 {
        bail!("Manifest payload size {len} exceeds 10 MiB limit");
    }

    let mut json_bytes = vec![0u8; len];
    tokio::time::timeout(timeout, reader.read_exact(&mut json_bytes))
        .await
        .map_err(|_| anyhow!("Timeout reading transfer manifest payload"))?
        .context("Failed reading transfer manifest payload")?;

    let manifest: TransferManifest = serde_json::from_slice(&json_bytes)?;
    Ok(manifest)
}

/// Writes an authenticated CTP chunk data frame.
/// Wire format: `[MAGIC (4B) || TYPE (1B: 0x20) || TRANSFER_ID (8B) || CHUNK_INDEX (4B) || TOTAL_CHUNKS (4B) || CHUNK_LEN (4B) || DIGEST (32B) || DATA (chunk_len)]`
pub async fn write_chunk_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    transfer_id: &[u8; 8],
    chunk_index: u32,
    total_chunks: u32,
    digest: &[u8; 32],
    data: &[u8],
) -> Result<usize> {
    let chunk_len = u32::try_from(data.len())
        .map_err(|_| anyhow!("Chunk size exceeds 4 GB limit"))?;

    let mut header = Vec::with_capacity(57);
    header.extend_from_slice(&CTP_FRAME_MAGIC);
    header.push(FRAME_TYPE_DATA_CHUNK);
    header.extend_from_slice(transfer_id);
    header.extend_from_slice(&chunk_index.to_be_bytes());
    header.extend_from_slice(&total_chunks.to_be_bytes());
    header.extend_from_slice(&chunk_len.to_be_bytes());
    header.extend_from_slice(digest);

    writer.write_all(&header).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(header.len() + data.len())
}

/// Reads an authenticated CTP chunk data frame with idle timeout.
pub async fn read_chunk_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_transfer_id: &[u8; 8],
    timeout: Duration,
) -> Result<(u32, u32, [u8; 32], Vec<u8>)> {
    let mut header = [0u8; 57];
    tokio::time::timeout(timeout, reader.read_exact(&mut header))
        .await
        .map_err(|_| anyhow!("Timeout waiting for CTP chunk header"))?
        .context("Failed reading CTP chunk header")?;

    if header[0..4] != CTP_FRAME_MAGIC {
        bail!("Invalid CTP frame magic: expected HCTP, got {:?}", &header[0..4]);
    }
    if header[4] != FRAME_TYPE_DATA_CHUNK {
        bail!("Unexpected CTP frame type: expected 0x20, got 0x{:02x}", header[4]);
    }
    if &header[5..13] != expected_transfer_id {
        bail!("Transfer ID mismatch in CTP chunk frame");
    }

    let chunk_index = u32::from_be_bytes([header[13], header[14], header[15], header[16]]);
    let total_chunks = u32::from_be_bytes([header[17], header[18], header[19], header[20]]);
    let chunk_len = u32::from_be_bytes([header[21], header[22], header[23], header[24]]) as usize;

    if chunk_len > STANDARD_CHUNK_SIZE * 2 {
        bail!("Chunk length {chunk_len} exceeds safety ceiling");
    }

    let mut digest = [0u8; 32];
    digest.copy_from_slice(&header[25..57]);

    let mut payload = vec![0u8; chunk_len];
    tokio::time::timeout(timeout, reader.read_exact(&mut payload))
        .await
        .map_err(|_| anyhow!("Timeout reading CTP chunk payload for chunk {chunk_index}"))?
        .context("Failed reading CTP chunk payload")?;

    Ok((chunk_index, total_chunks, digest, payload))
}

/// Writes a simple CTP ACK/status frame (e.g. `FRAME_TYPE_CHUNK_ACK`, `FRAME_TYPE_MANIFEST_ACK`).
/// Wire format: `[MAGIC (4B) || TYPE (1B) || TRANSFER_ID (8B) || CHUNK_INDEX (4B)]` (17 bytes)
pub async fn write_ack_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_type: u8,
    transfer_id: &[u8; 8],
    chunk_index: u32,
) -> Result<()> {
    let mut buf = [0u8; 17];
    buf[0..4].copy_from_slice(&CTP_FRAME_MAGIC);
    buf[4] = frame_type;
    buf[5..13].copy_from_slice(transfer_id);
    buf[13..17].copy_from_slice(&chunk_index.to_be_bytes());

    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a CTP ACK/status frame.
pub async fn read_ack_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_transfer_id: &[u8; 8],
    timeout: Duration,
) -> Result<(u8, u32)> {
    let mut buf = [0u8; 17];
    tokio::time::timeout(timeout, reader.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("Timeout waiting for CTP ACK frame"))?
        .context("Failed reading CTP ACK frame")?;

    if buf[0..4] != CTP_FRAME_MAGIC {
        bail!("Invalid CTP ACK magic: expected HCTP, got {:?}", &buf[0..4]);
    }
    if &buf[5..13] != expected_transfer_id {
        bail!("Transfer ID mismatch in CTP ACK frame");
    }

    let frame_type = buf[4];
    let chunk_index = u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]);
    Ok((frame_type, chunk_index))
}

/// Writes a circuit join frame allowing an auxiliary Tor circuit to join an active transfer session.
/// Wire format: `[MAGIC (4B: HCTP) || TYPE (1B: 0x12) || TRANSFER_ID (8B) || CIRCUIT_IDX (1B) || AUTH_TAG (16B)]` (30 bytes)
pub async fn write_join_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    transfer_id: &[u8; 8],
    circuit_idx: u8,
    auth_tag: &[u8; 16],
) -> Result<()> {
    let mut buf = [0u8; 30];
    buf[0..4].copy_from_slice(&CTP_FRAME_MAGIC);
    buf[4] = FRAME_TYPE_CIRCUIT_JOIN;
    buf[5..13].copy_from_slice(transfer_id);
    buf[13] = circuit_idx;
    buf[14..30].copy_from_slice(auth_tag);

    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a circuit join frame on an incoming auxiliary stream.
pub async fn read_join_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_transfer_id: &[u8; 8],
    timeout: Duration,
) -> Result<(u8, [u8; 16])> {
    let mut buf = [0u8; 30];
    tokio::time::timeout(timeout, reader.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("Timeout waiting for circuit join frame"))?
        .context("Failed reading circuit join frame")?;

    if buf[0..4] != CTP_FRAME_MAGIC {
        bail!("Invalid magic in circuit join frame: expected HCTP");
    }
    if buf[4] != FRAME_TYPE_CIRCUIT_JOIN {
        bail!("Expected FRAME_TYPE_CIRCUIT_JOIN (0x12), got 0x{:02x}", buf[4]);
    }
    if &buf[5..13] != expected_transfer_id {
        bail!("Transfer ID mismatch in circuit join frame");
    }

    let circuit_idx = buf[13];
    let mut auth_tag = [0u8; 16];
    auth_tag.copy_from_slice(&buf[14..30]);
    Ok((circuit_idx, auth_tag))
}

/// Derives a 32-byte shared symmetric transfer authentication key from manifest signature and root hash.
pub fn derive_transfer_auth_key(transfer_id: &[u8; 8], signature: &[u8], root_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"hermes-transfer-auth-kdf-v2:");
    hasher.update(transfer_id);
    hasher.update(signature);
    hasher.update(root_hash);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

/// Computes an authenticated 16-byte join tag for auxiliary Turbo transfer circuits.
pub fn compute_circuit_join_tag(auth_key: &[u8; 32], transfer_id: &[u8; 8], circuit_idx: u8) -> [u8; 16] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"hermes-turbo-circuit-join-v2:");
    hasher.update(auth_key);
    hasher.update(transfer_id);
    hasher.update(&[circuit_idx]);
    let digest = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[0..16]);
    tag
}

/// Computes a keyed 16-byte HMAC/SHA3-256 tag for a Fountain symbol using the shared transfer auth key.
pub fn compute_symbol_auth_tag(auth_key: &[u8; 32], transfer_id: &[u8; 8], sbn: u8, esi: u32, payload: &[u8]) -> [u8; 16] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"hermes-fountain-symbol-auth-v2:");
    hasher.update(auth_key);
    hasher.update(transfer_id);
    hasher.update(&[sbn]);
    hasher.update(&esi.to_be_bytes());
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[0..16]);
    tag
}

/// Writes a 4-cell aligned Fountain rateless symbol frame.
/// Wire format (1992 bytes exact = 4 x 498B Tor cells):
/// `[TYPE (1B: 0x25) || TRANSFER_ID (8B) || SBN (1B) || ESI (3B BE) || PAYLOAD (1960B) || TAG (16B) || PAD (3B)]`
pub async fn write_fountain_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    transfer_id: &[u8; 8],
    sbn: u8,
    esi: u32,
    payload: &[u8],
    tag: &[u8; 16],
) -> Result<usize> {
    if payload.len() > FOUNTAIN_SYMBOL_SIZE {
        bail!("Fountain symbol payload {} exceeds capacity {}", payload.len(), FOUNTAIN_SYMBOL_SIZE);
    }

    let mut frame = [0u8; 1992];
    frame[0] = FRAME_TYPE_FOUNTAIN_SYMBOL;
    frame[1..9].copy_from_slice(transfer_id);
    frame[9] = sbn;

    // 24-bit ESI in big-endian
    let esi_bytes = esi.to_be_bytes();
    frame[10] = esi_bytes[1];
    frame[11] = esi_bytes[2];
    frame[12] = esi_bytes[3];

    frame[13..13 + payload.len()].copy_from_slice(payload);
    // 13 + 1960 = 1973
    frame[1973..1989].copy_from_slice(tag);
    // frame[1989..1992] are zeros (3-byte cell-aligned padding)

    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(1992)
}

/// Reads a 4-cell aligned Fountain rateless symbol frame.
pub async fn read_fountain_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_transfer_id: &[u8; 8],
    timeout: Duration,
) -> Result<(u8, u32, Vec<u8>, [u8; 16])> {
    let mut frame = [0u8; 1992];
    tokio::time::timeout(timeout, reader.read_exact(&mut frame))
        .await
        .map_err(|_| anyhow!("Timeout waiting for Fountain symbol frame"))?
        .context("Failed reading Fountain symbol frame")?;

    if frame[0] != FRAME_TYPE_FOUNTAIN_SYMBOL {
        bail!("Unexpected frame type: expected 0x25 (FOUNTAIN_SYMBOL), got 0x{:02x}", frame[0]);
    }
    if &frame[1..9] != expected_transfer_id {
        bail!("Transfer ID mismatch in Fountain symbol frame");
    }

    let sbn = frame[9];
    let esi = u32::from_be_bytes([0, frame[10], frame[11], frame[12]]);
    let payload = frame[13..1973].to_vec();

    let mut tag = [0u8; 16];
    tag.copy_from_slice(&frame[1973..1989]);

    Ok((sbn, esi, payload, tag))
}

/// Statistics and health metrics tracked per parallel Tor rendezvous circuit.
#[derive(Debug, Clone)]
pub struct CircuitStats {
    pub circuit_id: usize,
    pub srtt: Duration,
    pub bytes_in_flight: usize,
    pub max_bdp: usize,
    pub is_healthy: bool,
    pub consecutive_failures: u32,
    pub total_bytes_sent: u64,
}

/// Adaptive scheduler managing concurrency, in-flight BDP limits, and failover across parallel Tor circuits.
pub struct CircuitScheduler {
    pub circuits: Vec<CircuitStats>,
}

impl CircuitScheduler {
    pub fn new(circuit_count: usize, default_bdp: usize) -> Self {
        let count = circuit_count.clamp(1, 4);
        let circuits = (0..count)
            .map(|id| CircuitStats {
                circuit_id: id,
                srtt: Duration::from_millis(1200), // Tor typical rendezvous RTT
                bytes_in_flight: 0,
                max_bdp: default_bdp,
                is_healthy: true,
                consecutive_failures: 0,
                total_bytes_sent: 0,
            })
            .collect();
        Self { circuits }
    }

    /// Checks if a specific circuit has capacity under its BDP cap to dispatch a frame.
    pub fn can_dispatch(&self, circuit_id: usize, frame_size: usize) -> bool {
        if let Some(c) = self.circuits.get(circuit_id) {
            c.is_healthy && (c.bytes_in_flight + frame_size <= c.max_bdp)
        } else {
            false
        }
    }

    /// Records bytes dispatched on a circuit.
    pub fn record_send(&mut self, circuit_id: usize, bytes: usize) {
        if let Some(c) = self.circuits.get_mut(circuit_id) {
            c.bytes_in_flight += bytes;
            c.total_bytes_sent += bytes as u64;
        }
    }

    /// Records a received ACK, updates the smoothed RTT (SRTT), and clears in-flight bytes.
    pub fn record_ack(&mut self, circuit_id: usize, bytes: usize, rtt: Duration) {
        if let Some(c) = self.circuits.get_mut(circuit_id) {
            c.bytes_in_flight = c.bytes_in_flight.saturating_sub(bytes);
            c.consecutive_failures = 0;
            c.is_healthy = true;
            // Exponential moving average: SRTT = 0.8 * SRTT + 0.2 * RTT
            c.srtt = Duration::from_secs_f64(0.8 * c.srtt.as_secs_f64() + 0.2 * rtt.as_secs_f64());
        }
    }

    /// Increments failure counter; disables circuit if 3 consecutive failures occur.
    pub fn mark_failure(&mut self, circuit_id: usize) {
        if let Some(c) = self.circuits.get_mut(circuit_id) {
            c.consecutive_failures += 1;
            if c.consecutive_failures >= 3 {
                c.is_healthy = false;
            }
        }
    }

    /// Finds the healthiest available circuit with minimum in-flight bytes.
    pub fn select_best_circuit(&self, frame_size: usize) -> Option<usize> {
        self.circuits
            .iter()
            .filter(|c| c.is_healthy && (c.bytes_in_flight + frame_size <= c.max_bdp))
            .min_by_key(|c| c.bytes_in_flight)
            .map(|c| c.circuit_id)
    }

    /// Returns count of currently active and healthy circuits.
    pub fn healthy_count(&self) -> usize {
        self.circuits.iter().filter(|c| c.is_healthy).count()
    }
}

/// Unified Trait for all Hermes Transfer Engines (Standard, Turbo, Fountain).
pub trait TransferEngine: Send + Sync {
    /// Returns the active transfer mode for this engine.
    fn mode(&self) -> TransferMode;

    /// Sends a file sequentially over a single stream.
    fn send_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
        sender_pubkey: Option<&'a PublicKey>,
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static;

    /// Receives a file from the stream and verifies integrity before committing to disk.
    fn recv_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        target_dir: &'a Path,
        expected_sender: Option<&'a PublicKey>,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(TransferManifest, PathBuf, TransferStats)>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static;

    /// Sends a file distributing chunks or fountain symbols across multiple parallel Tor streams.
    fn send_file_parallel<'a, S, P>(
        &'a self,
        streams: Vec<&'a mut S>,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
        sender_pubkey: Option<&'a PublicKey>,
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            if streams.is_empty() {
                bail!("No streams provided for parallel file transfer");
            }
            let mut streams = streams;
            let primary = streams.remove(0);
            self.send_file(primary, file_path, transfer_id, signing_privkey, sender_pubkey, passphrase, progress_callback).await
        })
    }
}

/// Standard Hermes Transfer Engine: 64 KiB chunks over a single circuit with Stop-and-Wait ACKs.
pub struct StandardEngine {
    pub chunk_size: usize,
}

impl Default for StandardEngine {
    fn default() -> Self {
        Self {
            chunk_size: STANDARD_CHUNK_SIZE,
        }
    }
}

impl StandardEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes SHA3-256 chunk digests and root digest for a file on disk.
    pub async fn analyze_file(file_path: &Path, chunk_size: usize) -> Result<(u64, Vec<[u8; 32]>, [u8; 32])> {
        let path = file_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            use std::fs::File;
            use std::io::Read;
            let mut file = File::open(&path)
                .with_context(|| format!("Failed opening file for CTP analysis: {}", path.display()))?;
            let file_len = file.metadata()?.len();

            let mut chunk_hashes = Vec::new();
            let mut whole_hasher = Sha3_256::new();
            let mut buffer = vec![0u8; chunk_size];

            loop {
                let n = file.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                let slice = &buffer[..n];
                whole_hasher.update(slice);

                let mut chunk_digest = [0u8; 32];
                chunk_digest.copy_from_slice(&Sha3_256::digest(slice));
                chunk_hashes.push(chunk_digest);
            }

            let mut root_hash = [0u8; 32];
            root_hash.copy_from_slice(&whole_hasher.finalize());
            Ok((file_len, chunk_hashes, root_hash))
        })
        .await
        .map_err(|e| anyhow!("CTP analysis task panicked: {e}"))?
    }

    /// Associated function executing sequential send without borrowing an engine instance.
    pub async fn execute_send<S, P>(
        chunk_size: usize,
        stream: &mut S,
        file_path: &Path,
        transfer_id: [u8; 8],
        signing_privkey: &PrivateKey,
        sender_pubkey: Option<&PublicKey>,
        passphrase: &str,
        progress_callback: Option<P>,
    ) -> Result<TransferStats>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let start_time = Instant::now();
        let raw_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("transfer.bin");
        let filename = sanitize_filename(raw_name);

        let (file_len, chunk_hashes, root_hash) = Self::analyze_file(file_path, chunk_size).await?;
        let total_chunks = chunk_hashes.len() as u32;

        let sender_pubkey_bytes = match sender_pubkey {
            Some(pk) if !pk.bytes.is_empty() => pk.bytes.clone(),
            _ => crate::extract_public_key_from_private(signing_privkey)
                .map(|pk| pk.bytes)
                .unwrap_or_default(),
        };
        if sender_pubkey_bytes.is_empty() {
            bail!("Cannot send file transfer: sender public key is missing and could not be extracted from private key");
        }

        // 1. Build and sign Manifest
        let mut manifest = TransferManifest {
            transfer_id,
            filename: filename.clone(),
            file_len,
            mime_type: "application/octet-stream".to_string(),
            mode: TransferMode::Standard,
            root_hash,
            chunk_size: chunk_size as u32,
            total_chunks,
            chunk_hashes: chunk_hashes.clone(),
            max_circuits: 1,
            sender_pubkey: sender_pubkey_bytes,
            signature: Vec::new(),
        };
        manifest.sign(signing_privkey, passphrase)?;

        // 2. Dispatch Manifest and await ACK
        write_manifest_frame(stream, &manifest).await?;
        let (ack_type, _) = read_ack_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await?;
        if ack_type != FRAME_TYPE_MANIFEST_ACK {
            bail!("Receiver rejected transfer manifest with frame type 0x{:02x}", ack_type);
        }

        // 3. Sequential Chunk Streaming with Stop-and-Wait ACKs
        let mut file = File::open(file_path).await?;
        let mut buffer = vec![0u8; chunk_size];
        let mut bytes_sent = 0u64;
        let mut retransmitted_count = 0u32;

        for chunk_idx in 0..total_chunks {
            let n = file.read(&mut buffer).await?;
            let slice = &buffer[..n];
            let expected_digest = chunk_hashes[chunk_idx as usize];

            let mut retries = 0;
            let mut acked = false;

            while retries < MAX_CHUNK_RETRIES && !acked {
                write_chunk_frame(stream, &transfer_id, chunk_idx, total_chunks, &expected_digest, slice).await?;

                match read_ack_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await {
                    Ok((FRAME_TYPE_CHUNK_ACK, idx)) if idx == chunk_idx => {
                        acked = true;
                    }
                    Ok((FRAME_TYPE_TRANSFER_ABORT, _)) => {
                        bail!("Transfer aborted by receiver during chunk {chunk_idx}");
                    }
                    _ => {
                        retries += 1;
                        retransmitted_count += 1;
                    }
                }
            }

            if !acked {
                bail!("Chunk {chunk_idx} failed after {MAX_CHUNK_RETRIES} attempts");
            }

            bytes_sent += n as u64;

            if let Some(ref cb) = progress_callback {
                cb(TransferProgress {
                    transfer_id,
                    bytes_transferred: bytes_sent,
                    total_bytes: file_len,
                    current_chunk: chunk_idx + 1,
                    total_chunks,
                    mode: TransferMode::Standard,
                    circuit_count: 1,
                    is_complete: chunk_idx + 1 == total_chunks,
                });
            }
        }

        // 4. Send Transfer Done
        write_ack_frame(stream, FRAME_TYPE_TRANSFER_DONE, &transfer_id, total_chunks).await?;

        let elapsed = start_time.elapsed();
        let bytes_per_sec = if elapsed.as_secs_f64() > 0.0 {
            file_len as f64 / elapsed.as_secs_f64()
        } else {
            file_len as f64
        };

        Ok(TransferStats {
            transfer_id,
            total_bytes: file_len,
            total_chunks,
            chunks_sent: total_chunks,
            chunks_retransmitted: retransmitted_count,
            elapsed,
            bytes_per_sec,
            mode: TransferMode::Standard,
        })
    }

    /// Associated function executing sequential receive without borrowing an engine instance.
    pub async fn execute_recv<S, P>(
        stream: &mut S,
        target_dir: &Path,
        expected_sender: Option<&PublicKey>,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let start_time = Instant::now();

        // 1. Read and verify Manifest
        let manifest = read_manifest_frame(stream, CHUNK_IDLE_TIMEOUT).await?;
        manifest.verify(expected_sender)?;

        let transfer_id = manifest.transfer_id;
        let sanitized_name = sanitize_filename(&manifest.filename);
        let final_path = target_dir.join(&sanitized_name);
        let tmp_path = target_dir.join(format!("{}.tmp", hex::encode(&transfer_id)));

        // 2. Pre-allocate disk file
        tokio::fs::create_dir_all(target_dir).await?;
        let mut file = File::create(&tmp_path).await
            .with_context(|| format!("Failed creating temporary transfer sink: {}", tmp_path.display()))?;
        file.set_len(manifest.file_len).await
            .with_context(|| format!("Failed pre-allocating {} bytes on disk", manifest.file_len))?;

        // 3. Acknowledge Manifest
        write_ack_frame(stream, FRAME_TYPE_MANIFEST_ACK, &transfer_id, 0).await?;

        // 4. Receive chunks with Stop-and-Wait ACKs
        let mut received_chunks = HashSet::new();
        let mut bytes_received = 0u64;

        while received_chunks.len() < manifest.total_chunks as usize {
            let (chunk_idx, _total, digest, payload) = read_chunk_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await?;

            if chunk_idx as usize >= manifest.chunk_hashes.len() {
                let _ = write_ack_frame(stream, FRAME_TYPE_TRANSFER_ABORT, &transfer_id, chunk_idx).await;
                let _ = tokio::fs::remove_file(&tmp_path).await;
                bail!("Chunk index {chunk_idx} out of manifest range");
            }

            // Verify chunk digest against manifest commitment
            let expected_digest = manifest.chunk_hashes[chunk_idx as usize];
            let mut actual_digest = [0u8; 32];
            actual_digest.copy_from_slice(&Sha3_256::digest(&payload));

            if !constant_time_eq(&actual_digest, &expected_digest) || !constant_time_eq(&digest, &expected_digest) {
                // Tampered or corrupted chunk: do not write, re-request
                let _ = write_ack_frame(stream, FRAME_TYPE_CHUNK_NEED, &transfer_id, chunk_idx).await;
                continue;
            }

            // Verify offset and chunk bounds against file_len to prevent out-of-bounds writes
            let offset = chunk_idx as u64 * manifest.chunk_size as u64;
            if offset + payload.len() as u64 > manifest.file_len {
                let _ = write_ack_frame(stream, FRAME_TYPE_TRANSFER_ABORT, &transfer_id, chunk_idx).await;
                let _ = tokio::fs::remove_file(&tmp_path).await;
                bail!("Chunk index {chunk_idx} payload exceeds manifest file_len");
            }
            let expected_len = if (chunk_idx + 1) == manifest.total_chunks {
                (manifest.file_len - offset) as usize
            } else {
                manifest.chunk_size as usize
            };
            if payload.len() != expected_len {
                let _ = write_ack_frame(stream, FRAME_TYPE_TRANSFER_ABORT, &transfer_id, chunk_idx).await;
                let _ = tokio::fs::remove_file(&tmp_path).await;
                bail!("Chunk {chunk_idx} payload size {} != expected {}", payload.len(), expected_len);
            }

            // Write verified chunk directly to pre-allocated disk offset
            file.seek(SeekFrom::Start(offset)).await?;
            file.write_all(&payload).await?;
            file.flush().await?;

            if received_chunks.insert(chunk_idx) {
                bytes_received += payload.len() as u64;
            }

            // Send ACK to sender
            write_ack_frame(stream, FRAME_TYPE_CHUNK_ACK, &transfer_id, chunk_idx).await?;

            if let Some(ref cb) = progress_callback {
                cb(TransferProgress {
                    transfer_id,
                    bytes_transferred: bytes_received,
                    total_bytes: manifest.file_len,
                    current_chunk: chunk_idx + 1,
                    total_chunks: manifest.total_chunks,
                    mode: manifest.mode,
                    circuit_count: 1,
                    is_complete: received_chunks.len() == manifest.total_chunks as usize,
                });
            }
        }

        // 5. Await Final TRANSFER_DONE frame
        let (done_type, _) = read_ack_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await?;
        if done_type != FRAME_TYPE_TRANSFER_DONE {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            bail!("Expected TRANSFER_DONE (0x30), received 0x{:02x}", done_type);
        }

        // 6. Final Whole-File Integrity Verification
        drop(file);
        let verify_tmp_path = tmp_path.clone();
        let chunk_sz = manifest.chunk_size as usize;
        let computed_root = tokio::task::spawn_blocking(move || -> Result<[u8; 32]> {
            use std::fs::File;
            use std::io::Read;
            let mut check_file = File::open(&verify_tmp_path)
                .with_context(|| format!("Failed opening {} for integrity check", verify_tmp_path.display()))?;
            let mut whole_hasher = Sha3_256::new();
            let mut check_buf = vec![0u8; chunk_sz];

            loop {
                let n = check_file.read(&mut check_buf)?;
                if n == 0 {
                    break;
                }
                whole_hasher.update(&check_buf[..n]);
            }
            let mut root = [0u8; 32];
            root.copy_from_slice(&whole_hasher.finalize());
            Ok(root)
        })
        .await
        .map_err(|e| anyhow!("Integrity check task panicked: {e}"))??;

        if !constant_time_eq(&computed_root, &manifest.root_hash) {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            bail!("Whole-file integrity verification failed! Manifest root mismatch.");
        }

        // 7. Atomic Commit: Rename .tmp to final path (with collision avoidance)
        let mut unique_final_path = final_path.clone();
        let stem = final_path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let ext = final_path.extension().and_then(|s| s.to_str());
        let mut counter = 1;
        while tokio::fs::try_exists(&unique_final_path).await.unwrap_or(false) {
            let new_name = match ext {
                Some(e) => format!("{stem} ({counter}).{e}"),
                None => format!("{stem} ({counter})"),
            };
            unique_final_path = target_dir.join(new_name);
            counter += 1;
        }
        tokio::fs::rename(&tmp_path, &unique_final_path).await
            .with_context(|| format!("Failed committing {} to {}", tmp_path.display(), unique_final_path.display()))?;

        let elapsed = start_time.elapsed();
        let bytes_per_sec = if elapsed.as_secs_f64() > 0.0 {
            manifest.file_len as f64 / elapsed.as_secs_f64()
        } else {
            manifest.file_len as f64
        };

        let stats = TransferStats {
            transfer_id,
            total_bytes: manifest.file_len,
            total_chunks: manifest.total_chunks,
            chunks_sent: manifest.total_chunks,
            chunks_retransmitted: 0,
            elapsed,
            bytes_per_sec,
            mode: manifest.mode,
        };

        Ok((manifest, unique_final_path, stats))
    }
}

impl TransferEngine for StandardEngine {
    fn mode(&self) -> TransferMode {
        TransferMode::Standard
    }

    fn send_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
        sender_pubkey: Option<&'a PublicKey>,
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let chunk_size = self.chunk_size;
        Box::pin(async move {
            Self::execute_send(chunk_size, stream, file_path, transfer_id, signing_privkey, sender_pubkey, passphrase, progress_callback).await
        })
    }

    fn recv_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        target_dir: &'a Path,
        expected_sender: Option<&'a PublicKey>,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(TransferManifest, PathBuf, TransferStats)>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            Self::execute_recv(stream, target_dir, expected_sender, progress_callback).await
        })
    }
}

/// Turbo Hermes Transfer Engine: Multi-circuit work-stealing parallel chunks across 2-3 circuits.
/// Yields 2-3x throughput scaling with 0% data waste.
pub struct TurboEngine {
    pub chunk_size: usize,
    pub max_circuits: usize,
    pub default_bdp: usize,
}

impl Default for TurboEngine {
    fn default() -> Self {
        Self {
            chunk_size: STANDARD_CHUNK_SIZE,
            max_circuits: 2,
            default_bdp: 65536,
        }
    }
}

impl TurboEngine {
    pub fn new(max_circuits: usize) -> Self {
        Self {
            chunk_size: STANDARD_CHUNK_SIZE,
            max_circuits: max_circuits.clamp(1, 4),
            default_bdp: 65536,
        }
    }
}

impl TransferEngine for TurboEngine {
    fn mode(&self) -> TransferMode {
        TransferMode::Turbo
    }

    fn send_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
        sender_pubkey: Option<&'a PublicKey>,
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let chunk_size = self.chunk_size;
        Box::pin(async move {
            StandardEngine::execute_send(chunk_size, stream, file_path, transfer_id, signing_privkey, sender_pubkey, passphrase, progress_callback).await
        })
    }

    fn recv_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        target_dir: &'a Path,
        expected_sender: Option<&'a PublicKey>,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(TransferManifest, PathBuf, TransferStats)>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            StandardEngine::execute_recv(stream, target_dir, expected_sender, progress_callback).await
        })
    }

    fn send_file_parallel<'a, S, P>(
        &'a self,
        streams: Vec<&'a mut S>,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
        sender_pubkey: Option<&'a PublicKey>,
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            let start_time = Instant::now();
            let num_circuits = streams.len().min(self.max_circuits);
            if num_circuits == 0 {
                bail!("Zero streams provided to TurboEngine");
            }

            let raw_name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("transfer.bin");
            let filename = sanitize_filename(raw_name);

            let (file_len, chunk_hashes, root_hash) = StandardEngine::analyze_file(file_path, self.chunk_size).await?;
            let total_chunks = chunk_hashes.len() as u32;

            let sender_pubkey_bytes = match sender_pubkey {
                Some(pk) if !pk.bytes.is_empty() => pk.bytes.clone(),
                _ => crate::extract_public_key_from_private(signing_privkey)
                    .map(|pk| pk.bytes)
                    .unwrap_or_default(),
            };
            if sender_pubkey_bytes.is_empty() {
                bail!("Cannot send file transfer: sender public key is missing and could not be extracted from private key");
            }

            // 1. Send manifest on primary stream (streams[0])
            let mut streams = streams;
            let mut manifest = TransferManifest {
                transfer_id,
                filename: filename.clone(),
                file_len,
                mime_type: "application/octet-stream".to_string(),
                mode: TransferMode::Turbo,
                root_hash,
                chunk_size: self.chunk_size as u32,
                total_chunks,
                chunk_hashes: chunk_hashes.clone(),
                max_circuits: num_circuits as u8,
                sender_pubkey: sender_pubkey_bytes,
                signature: Vec::new(),
            };
            manifest.sign(signing_privkey, passphrase)?;

            write_manifest_frame(streams[0], &manifest).await?;
            let (ack_type, _) = read_ack_frame(streams[0], &transfer_id, CHUNK_IDLE_TIMEOUT).await?;
            if ack_type != FRAME_TYPE_MANIFEST_ACK {
                bail!("Receiver rejected Turbo manifest");
            }

            // 2. Auxiliary streams send FRAME_TYPE_CIRCUIT_JOIN with unguessable authenticated join tag
            let auth_key = derive_transfer_auth_key(&transfer_id, &manifest.signature, &manifest.root_hash);
            for (idx, stream) in streams.iter_mut().enumerate().skip(1) {
                let auth_tag = compute_circuit_join_tag(&auth_key, &transfer_id, idx as u8);
                write_join_frame(stream, &transfer_id, idx as u8, &auth_tag).await?;
                let (ack_type, ack_idx) = read_ack_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await?;
                if ack_type != FRAME_TYPE_CIRCUIT_JOIN_ACK || ack_idx != idx as u32 {
                    bail!("Auxiliary circuit {idx} join rejected");
                }
            }

            // 3. Work-Stealing Parallel Distribution
            let work_queue = Arc::new(Mutex::new((0..total_chunks).collect::<VecDeque<u32>>()));
            let chunk_hashes = Arc::new(chunk_hashes);
            let progress_cb = Arc::new(progress_callback);
            let bytes_transferred = Arc::new(Mutex::new(0u64));
            let chunk_size = self.chunk_size;

            let mut worker_futs = Vec::new();
            for (_circuit_idx, stream) in streams.into_iter().enumerate() {
                let q = Arc::clone(&work_queue);
                let hashes = Arc::clone(&chunk_hashes);
                let p = Arc::clone(&progress_cb);
                let b = Arc::clone(&bytes_transferred);
                let path = file_path.to_path_buf();

                worker_futs.push(async move {
                    let mut file = File::open(&path).await?;
                    let mut buf = vec![0u8; chunk_size];

                    loop {
                        let chunk_idx = {
                            let mut queue = q.lock().await;
                            queue.pop_front()
                        };

                        let Some(idx) = chunk_idx else {
                            break; // Work complete
                        };

                        let offset = idx as u64 * chunk_size as u64;
                        file.seek(SeekFrom::Start(offset)).await?;
                        let n = file.read(&mut buf).await?;
                        let slice = &buf[..n];
                        let digest = hashes[idx as usize];

                        let write_res = write_chunk_frame(stream, &transfer_id, idx, total_chunks, &digest, slice).await;
                        if write_res.is_err() {
                            // Re-queue chunk for surviving circuits
                            q.lock().await.push_front(idx);
                            break;
                        }

                        let ack_res = read_ack_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await;
                        match ack_res {
                            Ok((FRAME_TYPE_CHUNK_ACK, acknowledged_idx)) if acknowledged_idx == idx => {
                                let mut total_bytes = b.lock().await;
                                *total_bytes += n as u64;
                                if let Some(ref cb) = *p {
                                    cb(TransferProgress {
                                        transfer_id,
                                        bytes_transferred: *total_bytes,
                                        total_bytes: file_len,
                                        current_chunk: idx + 1,
                                        total_chunks,
                                        mode: TransferMode::Turbo,
                                        circuit_count: num_circuits,
                                        is_complete: *total_bytes >= file_len,
                                    });
                                }
                            }
                            _ => {
                                q.lock().await.push_front(idx);
                                break;
                            }
                        }
                    }
                    Ok::<(), anyhow::Error>(())
                });
            }

            let results = futures::future::join_all(worker_futs).await;
            for res in results {
                let _ = res; // Tolerates dropped auxiliary circuits as long as queue empties
            }

            let remaining = work_queue.lock().await.len();
            if remaining > 0 {
                bail!("Turbo transfer incomplete: {remaining} chunks remained unacknowledged after circuit failures");
            }

            let elapsed = start_time.elapsed();
            let bytes_per_sec = if elapsed.as_secs_f64() > 0.0 {
                file_len as f64 / elapsed.as_secs_f64()
            } else {
                file_len as f64
            };

            Ok(TransferStats {
                transfer_id,
                total_bytes: file_len,
                total_chunks,
                chunks_sent: total_chunks,
                chunks_retransmitted: 0,
                elapsed,
                bytes_per_sec,
                mode: TransferMode::Turbo,
            })
        })
    }
}

/// Fountain Hermes Transfer Engine: Rateless symbol streaming across 2-4 parallel circuits.
/// Eliminates tail latency, chunk bitmaps, and head-of-line blocking on lossy circuits.
/// GF(2) Fountain Peeling and Elimination Decoder.
/// Reconstructs K source symbols from any valid mix of systematic and repair symbols.
pub struct FountainDecoder {
    pub k: usize,
    pub symbol_size: usize,
    pub source_symbols: Vec<Option<Vec<u8>>>,
    pub num_solved: usize,
    /// Unsolved repair equations: (mask_bits, current_payload)
    pub repair_equations: Vec<(Vec<bool>, Vec<u8>)>,
}

impl FountainDecoder {
    pub fn new(k: usize, symbol_size: usize) -> Self {
        Self {
            k,
            symbol_size,
            source_symbols: vec![None; k],
            num_solved: 0,
            repair_equations: Vec::new(),
        }
    }

    pub fn is_complete(&self) -> bool {
        self.num_solved >= self.k
    }

    /// Ingests a symbol (systematic or repair).
    /// Returns true if this symbol contributed towards solving or completed the block.
    pub fn ingest_symbol(&mut self, transfer_id: &[u8; 8], sbn: u8, esi: u32, mut payload: Vec<u8>) -> bool {
        if self.is_complete() {
            return false;
        }
        if payload.len() < self.symbol_size {
            payload.resize(self.symbol_size, 0);
        }

        if (esi as usize) < self.k {
            // Systematic source symbol
            let idx = esi as usize;
            if self.source_symbols[idx].is_some() {
                return false; // Already known
            }
            self.source_symbols[idx] = Some(payload.clone());
            self.num_solved += 1;
            self.peel_known(idx, &payload);
            return true;
        }

        // Repair symbol (esi >= k): compute mask
        let mut mask = FountainEngine::get_repair_mask(transfer_id, sbn, esi, self.k);

        // Substitute already known source symbols into this equation
        for i in 0..self.k {
            if mask[i] {
                if let Some(ref known) = self.source_symbols[i] {
                    for j in 0..self.symbol_size {
                        payload[j] ^= known[j];
                    }
                    mask[i] = false;
                }
            }
        }

        let weight = mask.iter().filter(|&&b| b).count();
        if weight == 0 {
            return false; // Redundant or fully cancelled
        }
        if weight == 1 {
            let solved_idx = mask.iter().position(|&b| b).unwrap();
            if self.source_symbols[solved_idx].is_none() {
                self.source_symbols[solved_idx] = Some(payload.clone());
                self.num_solved += 1;
                self.peel_known(solved_idx, &payload);
                return true;
            }
            return false;
        }

        // Add to repair equations and attempt Gaussian elimination
        self.repair_equations.push((mask, payload));
        self.solve_gaussian();
        true
    }

    /// Peels newly discovered source symbol from all pending repair equations.
    fn peel_known(&mut self, solved_idx: usize, solved_payload: &[u8]) {
        let mut newly_solved = Vec::new();
        for (mask, eq_payload) in self.repair_equations.iter_mut() {
            if mask[solved_idx] {
                for j in 0..self.symbol_size {
                    eq_payload[j] ^= solved_payload[j];
                }
                mask[solved_idx] = false;
                if mask.iter().filter(|&&b| b).count() == 1 {
                    let next_idx = mask.iter().position(|&b| b).unwrap();
                    newly_solved.push((next_idx, eq_payload.clone()));
                }
            }
        }

        for (idx, payload) in newly_solved {
            if self.source_symbols[idx].is_none() {
                self.source_symbols[idx] = Some(payload.clone());
                self.num_solved += 1;
                self.peel_known(idx, &payload);
            }
        }
    }

    /// Performs GF(2) elimination over pending equations to resolve cycles.
    fn solve_gaussian(&mut self) {
        if self.repair_equations.is_empty() || self.is_complete() {
            return;
        }

        // 1. Substitute any currently known source symbols into pending equations
        for i in 0..self.k {
            if let Some(ref known) = self.source_symbols[i] {
                let known_bytes = known.clone();
                self.peel_known(i, &known_bytes);
            }
        }

        if self.is_complete() {
            return;
        }

        let mut row = 0;
        let mut col = 0;
        let num_eqs = self.repair_equations.len();

        while row < num_eqs && col < self.k {
            if self.source_symbols[col].is_some() {
                col += 1;
                continue;
            }

            // Find pivot
            let mut pivot = None;
            for r in row..num_eqs {
                if self.repair_equations[r].0[col] {
                    pivot = Some(r);
                    break;
                }
            }

            if let Some(p) = pivot {
                self.repair_equations.swap(row, p);
                let (pivot_mask, pivot_payload) = self.repair_equations[row].clone();

                for r in 0..num_eqs {
                    if r != row && self.repair_equations[r].0[col] {
                        for c in 0..self.k {
                            self.repair_equations[r].0[c] ^= pivot_mask[c];
                        }
                        for j in 0..self.symbol_size {
                            self.repair_equations[r].1[j] ^= pivot_payload[j];
                        }
                    }
                }

                // Check if pivot became weight 1
                if self.repair_equations[row].0.iter().filter(|&&b| b).count() == 1 {
                    let target_idx = self.repair_equations[row].0.iter().position(|&b| b).unwrap();
                    if self.source_symbols[target_idx].is_none() {
                        let payload = self.repair_equations[row].1.clone();
                        self.source_symbols[target_idx] = Some(payload.clone());
                        self.num_solved += 1;
                        self.peel_known(target_idx, &payload);
                    }
                }
                row += 1;
            }
            col += 1;
        }
    }

    /// Reassembles the full file buffer up to `file_len` bytes.
    pub fn finish(&self, file_len: usize) -> Result<Vec<u8>> {
        if !self.is_complete() {
            bail!("Fountain decoder incomplete: solved {} / {} symbols", self.num_solved, self.k);
        }
        let mut output = Vec::with_capacity(file_len);
        for i in 0..self.k {
            let sym = self.source_symbols[i].as_ref().ok_or_else(|| anyhow!("Missing symbol {i}"))?;
            let take = (file_len - output.len()).min(sym.len());
            output.extend_from_slice(&sym[..take]);
        }
        Ok(output)
    }
}

/// Fountain Hermes Transfer Engine: Rateless symbol streaming across 2-4 parallel circuits.
/// Eliminates tail latency, chunk bitmaps, and head-of-line blocking on lossy circuits.
pub struct FountainEngine {
    pub symbol_size: usize,
    pub max_circuits: usize,
    pub redundancy_pct: u32,
}

impl Default for FountainEngine {
    fn default() -> Self {
        Self {
            symbol_size: FOUNTAIN_SYMBOL_SIZE,
            max_circuits: 3,
            redundancy_pct: 50, // 50% proactive repair symbols (survives losing 1 of 3 circuits)
        }
    }
}

impl FountainEngine {
    pub fn new(max_circuits: usize) -> Self {
        Self {
            symbol_size: FOUNTAIN_SYMBOL_SIZE,
            max_circuits: max_circuits.clamp(1, 4),
            redundancy_pct: 50,
        }
    }

    /// Computes deterministic XOR repair mask for a repair symbol with index `esi >= k`.
    pub fn get_repair_mask(transfer_id: &[u8; 8], sbn: u8, esi: u32, k: usize) -> Vec<bool> {
        let mut hasher = Sha3_256::new();
        hasher.update(transfer_id);
        hasher.update(&[sbn]);
        hasher.update(&esi.to_be_bytes());
        let seed = hasher.finalize();

        let mut mask = vec![false; k];
        let mut count = 0;
        for i in 0..k {
            let byte_idx = (i / 8) % 32;
            let bit_idx = i % 8;
            if (seed[byte_idx] & (1 << bit_idx)) != 0 {
                mask[i] = true;
                count += 1;
            }
        }
        if count < 2 && k >= 2 {
            mask[0] = true;
            mask[1] = true;
        }
        mask
    }

    /// Executes the full receiver pipeline for Fountain rateless transfers.
    pub async fn execute_recv<S, P>(
        stream: &mut S,
        target_dir: &Path,
        expected_sender: Option<&PublicKey>,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let start_time = Instant::now();

        // 1. Read and verify Manifest
        let manifest = read_manifest_frame(stream, CHUNK_IDLE_TIMEOUT).await?;
        manifest.verify(expected_sender)?;

        if manifest.mode != TransferMode::Fountain {
            bail!("Expected Fountain transfer manifest, got {:?}", manifest.mode);
        }

        let transfer_id = manifest.transfer_id;
        let sanitized_name = sanitize_filename(&manifest.filename);
        let final_path = target_dir.join(&sanitized_name);
        let tmp_path = target_dir.join(format!("{}.tmp", hex::encode(&transfer_id)));

        tokio::fs::create_dir_all(target_dir).await?;

        // 2. Acknowledge Manifest
        write_ack_frame(stream, FRAME_TYPE_MANIFEST_ACK, &transfer_id, 0).await?;

        let auth_key = derive_transfer_auth_key(&transfer_id, &manifest.signature, &manifest.root_hash);
        let k = (manifest.file_len as usize + FOUNTAIN_SYMBOL_SIZE - 1) / FOUNTAIN_SYMBOL_SIZE;
        let mut decoder = FountainDecoder::new(k, FOUNTAIN_SYMBOL_SIZE);
        let mut symbols_received = 0u32;

        // 3. Receive symbols until decoder completes
        while !decoder.is_complete() {
            let (sbn, esi, payload, tag) = read_fountain_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await?;

            // Verify keyed MAC
            let expected_tag = compute_symbol_auth_tag(&auth_key, &transfer_id, sbn, esi, &payload);
            if !constant_time_eq(&tag, &expected_tag) {
                // Drop forged or corrupted symbol
                continue;
            }

            symbols_received += 1;
            decoder.ingest_symbol(&transfer_id, sbn, esi, payload);

            if let Some(ref cb) = progress_callback {
                cb(TransferProgress {
                    transfer_id,
                    bytes_transferred: (decoder.num_solved as u64 * FOUNTAIN_SYMBOL_SIZE as u64).min(manifest.file_len),
                    total_bytes: manifest.file_len,
                    current_chunk: decoder.num_solved as u32,
                    total_chunks: k as u32,
                    mode: TransferMode::Fountain,
                    circuit_count: 1,
                    is_complete: decoder.is_complete(),
                });
            }
        }

        // 4. Send BLOCK_DONE acknowledgment back to sender
        let _ = write_ack_frame(stream, FRAME_TYPE_MANIFEST_ACK, &transfer_id, symbols_received).await;

        // 5. Reconstruct file and verify root_hash
        let file_bytes = decoder.finish(manifest.file_len as usize)?;
        let mut whole_hasher = Sha3_256::new();
        whole_hasher.update(&file_bytes);
        let mut computed_root = [0u8; 32];
        computed_root.copy_from_slice(&whole_hasher.finalize());

        if !constant_time_eq(&computed_root, &manifest.root_hash) {
            bail!("Root hash mismatch on reassembled Fountain transfer payload");
        }

        // 6. Commit to disk (with collision avoidance)
        let mut unique_final_path = final_path.clone();
        let stem = final_path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let ext = final_path.extension().and_then(|s| s.to_str());
        let mut counter = 1;
        while tokio::fs::try_exists(&unique_final_path).await.unwrap_or(false) {
            let new_name = match ext {
                Some(e) => format!("{stem} ({counter}).{e}"),
                None => format!("{stem} ({counter})"),
            };
            unique_final_path = target_dir.join(new_name);
            counter += 1;
        }
        tokio::fs::write(&tmp_path, &file_bytes).await?;
        tokio::fs::rename(&tmp_path, &unique_final_path).await?;

        let elapsed = start_time.elapsed();
        let bytes_per_sec = if elapsed.as_secs_f64() > 0.0 {
            manifest.file_len as f64 / elapsed.as_secs_f64()
        } else {
            manifest.file_len as f64
        };

        Ok((
            manifest,
            unique_final_path,
            TransferStats {
                transfer_id,
                total_bytes: file_bytes.len() as u64,
                total_chunks: k as u32,
                chunks_sent: symbols_received,
                chunks_retransmitted: 0,
                elapsed,
                bytes_per_sec,
                mode: TransferMode::Fountain,
            },
        ))
    }
}

impl TransferEngine for FountainEngine {
    fn mode(&self) -> TransferMode {
        TransferMode::Fountain
    }

    fn send_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
        sender_pubkey: Option<&'a PublicKey>,
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            self.send_file_parallel(vec![stream], file_path, transfer_id, signing_privkey, sender_pubkey, passphrase, progress_callback).await
        })
    }

    fn recv_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        target_dir: &'a Path,
        expected_sender: Option<&'a PublicKey>,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(TransferManifest, PathBuf, TransferStats)>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            Self::execute_recv(stream, target_dir, expected_sender, progress_callback).await
        })
    }

    fn send_file_parallel<'a, S, P>(
        &'a self,
        streams: Vec<&'a mut S>,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
        sender_pubkey: Option<&'a PublicKey>,
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            let start_time = Instant::now();
            let num_circuits = streams.len().min(self.max_circuits);
            if num_circuits == 0 {
                bail!("Zero streams provided to FountainEngine");
            }

            let mut streams = streams;
            let raw_name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("transfer.bin");
            let filename = sanitize_filename(raw_name);

            let (file_len, chunk_hashes, root_hash) = StandardEngine::analyze_file(file_path, STANDARD_CHUNK_SIZE).await?;
            let total_chunks = chunk_hashes.len() as u32;

            let sender_pubkey_bytes = match sender_pubkey {
                Some(pk) if !pk.bytes.is_empty() => pk.bytes.clone(),
                _ => crate::extract_public_key_from_private(signing_privkey)
                    .map(|pk| pk.bytes)
                    .unwrap_or_default(),
            };
            if sender_pubkey_bytes.is_empty() {
                bail!("Cannot send file transfer: sender public key is missing and could not be extracted from private key");
            }

            // 1. Dispatch manifest on stream 0
            let mut manifest = TransferManifest {
                transfer_id,
                filename: filename.clone(),
                file_len,
                mime_type: "application/octet-stream".to_string(),
                mode: TransferMode::Fountain,
                root_hash,
                chunk_size: STANDARD_CHUNK_SIZE as u32,
                total_chunks,
                chunk_hashes: chunk_hashes.clone(),
                max_circuits: num_circuits as u8,
                sender_pubkey: sender_pubkey_bytes,
                signature: Vec::new(),
            };
            manifest.sign(signing_privkey, passphrase)?;

            let auth_key = derive_transfer_auth_key(&transfer_id, &manifest.signature, &manifest.root_hash);

            write_manifest_frame(streams[0], &manifest).await?;
            let (ack_type, _) = read_ack_frame(streams[0], &transfer_id, CHUNK_IDLE_TIMEOUT).await?;
            if ack_type != FRAME_TYPE_MANIFEST_ACK {
                bail!("Receiver rejected Fountain manifest");
            }

            // 2. Read full file and partition into 1960-byte source symbols
            let file_bytes = tokio::fs::read(file_path).await?;
            let k = (file_bytes.len() + FOUNTAIN_SYMBOL_SIZE - 1) / FOUNTAIN_SYMBOL_SIZE;
            let mut source_symbols = Vec::with_capacity(k);

            for i in 0..k {
                let start = i * FOUNTAIN_SYMBOL_SIZE;
                let end = (start + FOUNTAIN_SYMBOL_SIZE).min(file_bytes.len());
                let mut sym = vec![0u8; FOUNTAIN_SYMBOL_SIZE];
                sym[0..end - start].copy_from_slice(&file_bytes[start..end]);
                source_symbols.push(sym);
            }

            // 3. Generate rateless symbols (K source + redundancy)
            let total_symbols_to_send = k + (k * self.redundancy_pct as usize) / 100;
            let symbol_queue = Arc::new(Mutex::new((0..total_symbols_to_send as u32).collect::<VecDeque<u32>>()));
            let source_symbols = Arc::new(source_symbols);
            let progress_cb = Arc::new(progress_callback);

            let mut worker_futs = Vec::new();
            for stream in streams.iter_mut() {
                let q = Arc::clone(&symbol_queue);
                let syms = Arc::clone(&source_symbols);
                let p = Arc::clone(&progress_cb);

                worker_futs.push(async move {
                    loop {
                        let esi = {
                            let mut queue = q.lock().await;
                            queue.pop_front()
                        };
                        let Some(esi_val) = esi else {
                            break;
                        };

                        let payload: Vec<u8> = if (esi_val as usize) < k {
                            syms[esi_val as usize].clone()
                        } else {
                            // Generate repair symbol via GF(2) XOR mask
                            let mask = Self::get_repair_mask(&transfer_id, 0, esi_val, k);
                            let mut rep = vec![0u8; FOUNTAIN_SYMBOL_SIZE];
                            for idx in 0..k {
                                if mask[idx] {
                                    for j in 0..FOUNTAIN_SYMBOL_SIZE {
                                        rep[j] ^= syms[idx][j];
                                    }
                                }
                            }
                            rep
                        };

                        let tag = compute_symbol_auth_tag(&auth_key, &transfer_id, 0, esi_val, &payload);
                        if write_fountain_frame(*stream, &transfer_id, 0, esi_val, &payload, &tag).await.is_err() {
                            break; // Circuit dropped; remaining circuits continue
                        }

                        if let Some(ref cb) = *p {
                            cb(TransferProgress {
                                transfer_id,
                                bytes_transferred: ((esi_val + 1) as u64 * FOUNTAIN_SYMBOL_SIZE as u64).min(file_len),
                                total_bytes: file_len,
                                current_chunk: esi_val + 1,
                                total_chunks: total_symbols_to_send as u32,
                                mode: TransferMode::Fountain,
                                circuit_count: num_circuits,
                                is_complete: false,
                            });
                        }
                    }
                    Ok::<(), anyhow::Error>(())
                });
            }

            let _ = futures::future::join_all(worker_futs).await;

            // Wait for receiver's BLOCK_DONE completion feedback on primary stream
            let _ = read_ack_frame(streams[0], &transfer_id, CHUNK_IDLE_TIMEOUT).await;

            let elapsed = start_time.elapsed();
            let bytes_per_sec = if elapsed.as_secs_f64() > 0.0 {
                file_len as f64 / elapsed.as_secs_f64()
            } else {
                file_len as f64
            };

            Ok(TransferStats {
                transfer_id,
                total_bytes: file_len,
                total_chunks: total_chunks,
                chunks_sent: total_symbols_to_send as u32,
                chunks_retransmitted: 0,
                elapsed,
                bytes_per_sec,
                mode: TransferMode::Fountain,
            })
        })
    }
}

/// Unified enum wrapping any of the three transfer engines.
pub enum AnyTransferEngine {
    Standard(StandardEngine),
    Turbo(TurboEngine),
    Fountain(FountainEngine),
}

impl AnyTransferEngine {
    pub fn mode(&self) -> TransferMode {
        match self {
            AnyTransferEngine::Standard(e) => e.mode(),
            AnyTransferEngine::Turbo(e) => e.mode(),
            AnyTransferEngine::Fountain(e) => e.mode(),
        }
    }
}

/// Factory function to retrieve the appropriate transfer engine.
pub fn get_transfer_engine(mode: TransferMode) -> AnyTransferEngine {
    match mode {
        TransferMode::Standard => AnyTransferEngine::Standard(StandardEngine::new()),
        TransferMode::Turbo => AnyTransferEngine::Turbo(TurboEngine::new(2)),
        TransferMode::Fountain => AnyTransferEngine::Fountain(FountainEngine::new(3)),
    }
}
/// High-level function to send a file to a peer over Tor using embedded Arti streams.
/// Automatically handles stream allocation, circuit isolation tokens, and engine dispatch.
pub async fn send_file_over_tor<P>(
    node: &crate::mesh_engine::TorMeshNode,
    target_onion: &str,
    file_path: &Path,
    mode: TransferMode,
    circuits: usize,
    signing_privkey: &PrivateKey,
    sender_pubkey: Option<&PublicKey>,
    passphrase: &str,
    progress_callback: Option<P>,
) -> Result<TransferStats>
where
    P: Fn(TransferProgress) + Send + Sync + 'static,
{
    let transfer_id: [u8; 8] = rand::random();
    match mode {
        TransferMode::Standard => {
            let token = node.get_or_create_isolation_token(&format!("{target_onion}#std_0"));
            let mut stream = node.open_peer_stream_isolated(target_onion, Some(&token)).await?;
            let engine = StandardEngine::new();
            engine
                .send_file(
                    &mut stream,
                    file_path,
                    transfer_id,
                    signing_privkey,
                    sender_pubkey,
                    passphrase,
                    progress_callback,
                )
                .await
        }
        TransferMode::Turbo => {
            let num_circuits = circuits.clamp(2, 3);
            let mut streams = Vec::with_capacity(num_circuits);
            for i in 0..num_circuits {
                let token = node.get_or_create_isolation_token(&format!("{target_onion}#turbo_{i}"));
                let s = node.open_peer_stream_isolated(target_onion, Some(&token)).await?;
                streams.push(s);
            }
            let engine = TurboEngine::new(num_circuits);
            let stream_refs: Vec<&mut DataStream> = streams.iter_mut().collect();
            engine
                .send_file_parallel(
                    stream_refs,
                    file_path,
                    transfer_id,
                    signing_privkey,
                    sender_pubkey,
                    passphrase,
                    progress_callback,
                )
                .await
        }
        TransferMode::Fountain => {
            let num_circuits = circuits.clamp(2, 4);
            let mut streams = Vec::with_capacity(num_circuits);
            for i in 0..num_circuits {
                let token = node.get_or_create_isolation_token(&format!("{target_onion}#fountain_{i}"));
                let s = node.open_peer_stream_isolated(target_onion, Some(&token)).await?;
                streams.push(s);
            }
            let engine = FountainEngine::new(num_circuits);
            let stream_refs: Vec<&mut DataStream> = streams.iter_mut().collect();
            engine
                .send_file_parallel(
                    stream_refs,
                    file_path,
                    transfer_id,
                    signing_privkey,
                    sender_pubkey,
                    passphrase,
                    progress_callback,
                )
                .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create_identity;

    #[test]
    fn test_sanitize_filename() {
        assert_eq!(sanitize_filename("valid_doc.pdf"), "valid_doc.pdf");
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("..\\..\\windows\\system32\\calc.exe"), "calc.exe");
        assert_eq!(sanitize_filename("dangerous; rm -rf /"), "dangerous rm -rf ");
        assert!(sanitize_filename(".hidden").starts_with("hermes_"));
    }

    #[test]
    fn test_circuit_scheduler_bdp_and_failover() {
        let mut scheduler = CircuitScheduler::new(3, 65536);
        assert_eq!(scheduler.healthy_count(), 3);

        // Dispatch on Circuit 0
        assert!(scheduler.can_dispatch(0, 32768));
        scheduler.record_send(0, 32768);
        assert!(scheduler.can_dispatch(0, 32768));
        scheduler.record_send(0, 32768);
        // Exceeded BDP
        assert!(!scheduler.can_dispatch(0, 1024));

        // Circuit 1 is selected as least loaded
        let next = scheduler.select_best_circuit(1024);
        assert_eq!(next, Some(1));

        // Failover test
        scheduler.mark_failure(0);
        scheduler.mark_failure(0);
        scheduler.mark_failure(0);
        assert_eq!(scheduler.healthy_count(), 2);
        assert!(!scheduler.can_dispatch(0, 1024));
    }

    #[tokio::test]
    async fn test_fountain_symbol_4_cell_framing_and_two_layer_auth() {
        let transfer_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let auth_key = [0x55u8; 32];
        let sbn = 0u8;
        let esi = 42u32;
        let payload = vec![0x33u8; FOUNTAIN_SYMBOL_SIZE];
        let tag = compute_symbol_auth_tag(&auth_key, &transfer_id, sbn, esi, &payload);

        let (mut client, mut server) = tokio::io::duplex(4096);

        let send_res = write_fountain_frame(&mut client, &transfer_id, sbn, esi, &payload, &tag).await.unwrap();
        assert_eq!(send_res, 1992, "Wire frame must be exactly 1992 bytes (4 Tor cells)");

        let (r_sbn, r_esi, r_payload, r_tag) = read_fountain_frame(&mut server, &transfer_id, Duration::from_secs(5)).await.unwrap();
        assert_eq!(r_sbn, sbn);
        assert_eq!(r_esi, esi);
        assert_eq!(r_payload, payload);
        assert_eq!(r_tag, tag);

        // Verification layer 1:
        let check_tag = compute_symbol_auth_tag(&auth_key, &transfer_id, r_sbn, r_esi, &r_payload);
        assert!(constant_time_eq(&check_tag, &r_tag));
    }

    #[test]
    fn test_fountain_decoder_peeling_and_gaussian_recovery() {
        let transfer_id = [9, 8, 7, 6, 5, 4, 3, 2];
        let k = 4;
        let symbol_size = 100;
        let mut decoder = FountainDecoder::new(k, symbol_size);

        let s0 = vec![1u8; symbol_size];
        let s1 = vec![2u8; symbol_size];
        let s2 = vec![3u8; symbol_size];
        let s3 = vec![4u8; symbol_size];

        // Receive S0, S2, S3 directly; S1 is lost
        decoder.ingest_symbol(&transfer_id, 0, 0, s0.clone());
        decoder.ingest_symbol(&transfer_id, 0, 2, s2.clone());
        decoder.ingest_symbol(&transfer_id, 0, 3, s3.clone());
        assert!(!decoder.is_complete());

        // Ingest repair symbol covering S0 and S1
        let mut rep_payload = vec![0u8; symbol_size];
        for j in 0..symbol_size {
            rep_payload[j] = s0[j] ^ s1[j];
        }

        decoder.repair_equations.push((vec![true, true, false, false], rep_payload));
        decoder.solve_gaussian();

        assert!(decoder.is_complete());
        let recovered = decoder.finish(k * symbol_size).unwrap();
        assert_eq!(&recovered[symbol_size..2 * symbol_size], &s1);
    }

    #[tokio::test]
    async fn test_manifest_preimage_and_signing() {
        let sender = create_identity("sender_pass", "sender@hermes.test", "ecc").unwrap();
        let mut manifest = TransferManifest {
            transfer_id: [1, 2, 3, 4, 5, 6, 7, 8],
            filename: "secret_report.pdf".to_string(),
            file_len: 1048576,
            mime_type: "application/pdf".to_string(),
            mode: TransferMode::Standard,
            root_hash: [0xaa; 32],
            chunk_size: 65536,
            total_chunks: 16,
            chunk_hashes: vec![[0xbb; 32]; 16],
            max_circuits: 1,
            sender_pubkey: sender.public_key.bytes.clone(),
            signature: Vec::new(),
        };

        manifest.sign(&sender.private_key, "sender_pass").unwrap();
        assert!(!manifest.signature.is_empty());
        assert!(manifest.verify(Some(&sender.public_key)).is_ok());

        // Anonymous Tor stream verification using self-contained sender_pubkey
        assert!(manifest.verify(None).is_ok());

        // Rejection when manifest has no sender_pubkey and expected_sender is None
        let mut missing_pk_manifest = manifest.clone();
        missing_pk_manifest.sender_pubkey = Vec::new();
        assert!(missing_pk_manifest.verify(None).is_err());

        // Tamper test
        manifest.file_len += 1;
        assert!(manifest.verify(Some(&sender.public_key)).is_err());
    }

    #[tokio::test]
    async fn test_in_memory_duplex_file_transfer() {
        let temp_dir = std::env::temp_dir().join(format!("hermes_test_{}", hex::encode(&rand::random::<[u8; 4]>())));
        let source_dir = temp_dir.join("source");
        let dest_dir = temp_dir.join("dest");
        tokio::fs::create_dir_all(&source_dir).await.unwrap();
        tokio::fs::create_dir_all(&dest_dir).await.unwrap();

        let source_file = source_dir.join("payload.bin");
        // Create a 130 KiB test payload (spans 3 chunks: 64K, 64K, 2K)
        let payload_data = vec![0x42u8; 130 * 1024];
        tokio::fs::write(&source_file, &payload_data).await.unwrap();

        let sender = create_identity("sender_pass", "alice@test.local", "ecc").unwrap();
        let (mut client_stream, mut server_stream) = tokio::io::duplex(128 * 1024);

        let transfer_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        let send_fut = async {
            let engine = StandardEngine::new();
            engine.send_file(
                &mut client_stream,
                &source_file,
                transfer_id,
                &sender.private_key,
                Some(&sender.public_key),
                "sender_pass",
                None::<fn(TransferProgress)>,
            ).await
        };

        let recv_fut = async {
            let engine = StandardEngine::new();
            engine.recv_file(
                &mut server_stream,
                &dest_dir,
                None, // test anonymous incoming stream over Tor
                None::<fn(TransferProgress)>,
            ).await
        };

        let (send_res, recv_res) = tokio::join!(send_fut, recv_fut);
        let send_stats = send_res.unwrap();
        let (manifest, received_path, recv_stats) = recv_res.unwrap();

        assert_eq!(send_stats.total_bytes, 130 * 1024);
        assert_eq!(send_stats.total_chunks, 3);
        assert_eq!(recv_stats.total_bytes, 130 * 1024);
        assert_eq!(manifest.filename, "payload.bin");

        // Verify committed content
        let read_back = tokio::fs::read(&received_path).await.unwrap();
        assert_eq!(read_back, payload_data);

        // Cleanup
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_turbo_engine_parallel_work_stealing() {
        let temp_dir = std::env::temp_dir().join(format!("hermes_turbo_test_{}", hex::encode(&rand::random::<[u8; 4]>())));
        let source_dir = temp_dir.join("source");
        let dest_dir = temp_dir.join("dest");
        tokio::fs::create_dir_all(&source_dir).await.unwrap();
        tokio::fs::create_dir_all(&dest_dir).await.unwrap();

        let source_file = source_dir.join("turbo_payload.bin");
        // 200 KiB payload across 4 chunks (64K, 64K, 64K, 8K)
        let payload_data = vec![0x77u8; 200 * 1024];
        tokio::fs::write(&source_file, &payload_data).await.unwrap();

        let sender = create_identity("sender_pass", "turbo_sender@aura.test", "ecc").unwrap();
        let (mut client_0, mut server_0) = tokio::io::duplex(64 * 1024);
        let (mut client_1, mut server_1) = tokio::io::duplex(64 * 1024);

        let transfer_id = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];

        // Receiver simulated multi-stream server
        let recv_fut = async {
            // Stream 0: Manifest
            let manifest = read_manifest_frame(&mut server_0, Duration::from_secs(5)).await.unwrap();
            let tmp_path = dest_dir.join(format!("{}.tmp", hex::encode(&transfer_id)));
            let file = File::create(&tmp_path).await.unwrap();
            file.set_len(manifest.file_len).await.unwrap();
            write_ack_frame(&mut server_0, FRAME_TYPE_MANIFEST_ACK, &transfer_id, 0).await.unwrap();

            // Stream 1: Join
            let (join_idx, _) = read_join_frame(&mut server_1, &transfer_id, Duration::from_secs(5)).await.unwrap();
            write_ack_frame(&mut server_1, FRAME_TYPE_CIRCUIT_JOIN_ACK, &transfer_id, join_idx as u32).await.unwrap();

            let shared_file = Arc::new(Mutex::new(file));
            let received = Arc::new(Mutex::new(HashSet::new()));

            let s0_fut = {
                let f = Arc::clone(&shared_file);
                let r = Arc::clone(&received);
                let tid = transfer_id;
                async move {
                    while r.lock().await.len() < 4 {
                        if let Ok((idx, _, _, data)) = read_chunk_frame(&mut server_0, &tid, Duration::from_secs(2)).await {
                            let offset = idx as u64 * 65536;
                            let mut fl = f.lock().await;
                            fl.seek(SeekFrom::Start(offset)).await.unwrap();
                            fl.write_all(&data).await.unwrap();
                            r.lock().await.insert(idx);
                            let _ = write_ack_frame(&mut server_0, FRAME_TYPE_CHUNK_ACK, &tid, idx).await;
                        } else {
                            break;
                        }
                    }
                }
            };

            let s1_fut = {
                let f = Arc::clone(&shared_file);
                let r = Arc::clone(&received);
                let tid = transfer_id;
                async move {
                    while r.lock().await.len() < 4 {
                        if let Ok((idx, _, _, data)) = read_chunk_frame(&mut server_1, &tid, Duration::from_secs(2)).await {
                            let offset = idx as u64 * 65536;
                            let mut fl = f.lock().await;
                            fl.seek(SeekFrom::Start(offset)).await.unwrap();
                            fl.write_all(&data).await.unwrap();
                            r.lock().await.insert(idx);
                            let _ = write_ack_frame(&mut server_1, FRAME_TYPE_CHUNK_ACK, &tid, idx).await;
                        } else {
                            break;
                        }
                    }
                }
            };

            tokio::join!(s0_fut, s1_fut);
            let final_path = dest_dir.join("turbo_payload.bin");
            tokio::fs::rename(&tmp_path, &final_path).await.unwrap();
            final_path
        };

        let send_fut = async {
            let engine = TurboEngine::new(2);
            let streams = vec![&mut client_0, &mut client_1];
            engine.send_file_parallel(
                streams,
                &source_file,
                transfer_id,
                &sender.private_key,
                Some(&sender.public_key),
                "sender_pass",
                None::<fn(TransferProgress)>,
            ).await
        };

        let (final_path, send_stats) = tokio::join!(recv_fut, send_fut);
        let stats = send_stats.unwrap();
        assert_eq!(stats.total_bytes, 200 * 1024);
        assert_eq!(stats.total_chunks, 4);

        let committed = tokio::fs::read(&final_path).await.unwrap();
        assert_eq!(committed, payload_data);

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_destination_file_collision_avoidance() {
        let temp_dir = std::env::temp_dir().join(format!("hermes_collision_{}", hex::encode(&rand::random::<[u8; 4]>())));
        let source_dir = temp_dir.join("source");
        let dest_dir = temp_dir.join("dest");
        tokio::fs::create_dir_all(&source_dir).await.unwrap();
        tokio::fs::create_dir_all(&dest_dir).await.unwrap();

        let source_file = source_dir.join("payload.bin");
        let payload_data = vec![0x99u8; 1024];
        tokio::fs::write(&source_file, &payload_data).await.unwrap();

        // Pre-create an existing file at dest_dir/payload.bin
        tokio::fs::write(dest_dir.join("payload.bin"), b"existing file content").await.unwrap();

        let sender = create_identity("sender_pass", "collision@test.local", "ecc").unwrap();
        let (mut client_stream, mut server_stream) = tokio::io::duplex(64 * 1024);
        let transfer_id = [0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc];

        let send_fut = async {
            let engine = StandardEngine::new();
            engine.send_file(
                &mut client_stream,
                &source_file,
                transfer_id,
                &sender.private_key,
                Some(&sender.public_key),
                "sender_pass",
                None::<fn(TransferProgress)>,
            ).await
        };

        let recv_fut = async {
            let engine = StandardEngine::new();
            engine.recv_file(
                &mut server_stream,
                &dest_dir,
                Some(&sender.public_key),
                None::<fn(TransferProgress)>,
            ).await
        };

        let (send_res, recv_res) = tokio::join!(send_fut, recv_fut);
        send_res.unwrap();
        let (_manifest, final_path, _stats) = recv_res.unwrap();

        // Must avoid collision and create "payload (1).bin" without overwriting "payload.bin"
        assert_eq!(final_path, dest_dir.join("payload (1).bin"));
        assert_eq!(tokio::fs::read(&final_path).await.unwrap(), payload_data);
        assert_eq!(tokio::fs::read(dest_dir.join("payload.bin")).await.unwrap(), b"existing file content");

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }
}
