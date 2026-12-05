use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use anyhow::{anyhow, bail, Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, SeekFrom};
use tokio::sync::{mpsc, Mutex, Notify};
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

/// Approval timeout waiting for recipient user Accept/Decline confirmation (120 seconds).
pub const MANIFEST_APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum retransmission attempts per chunk before failing a transfer.
pub const MAX_CHUNK_RETRIES: usize = 5;

/// User approval decision returned before any disk allocation occurs on incoming transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingTransferDecision {
    Accept,
    Decline,
}

/// Async future resolved once the local user accepts or declines an incoming transfer manifest.
pub type TransferApprovalFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = IncomingTransferDecision> + Send>>;

/// Asynchronous gate invoked after manifest cryptographic verification and before creating files/directories.
pub type TransferApprovalCallback =
    Box<dyn FnOnce(&TransferManifest) -> TransferApprovalFuture + Send>;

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
        let pubkey = expected_sender.ok_or_else(|| {
            anyhow!(
                "Manifest verification rejected for '{}': expected_sender public key is required (self-signed anonymous manifests are disallowed)",
                self.filename
            )
        })?;
        if !self.sender_pubkey.is_empty() && !constant_time_eq(&self.sender_pubkey, &pubkey.bytes) {
            bail!("Manifest sender_pubkey mismatch with expected peer certificate");
        }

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

    /// Verifies an incoming manifest strictly against an allowlist of pinned peer public keys.
    pub fn verify_against_contacts(&self, trusted_contacts: &[PublicKey]) -> Result<PublicKey> {
        if self.sender_pubkey.is_empty() {
            bail!(
                "Rejected incoming transfer '{}': missing sender_pubkey",
                self.filename
            );
        }
        let matched = trusted_contacts
            .iter()
            .find(|pk| pk.bytes.len() == self.sender_pubkey.len() && constant_time_eq(&pk.bytes, &self.sender_pubkey))
            .ok_or_else(|| {
                anyhow!(
                    "Rejected incoming transfer '{}': sender key is not registered in trusted contacts",
                    self.filename
                )
            })?;
        self.verify(Some(matched))?;
        Ok(matched.clone())
    }
}

/// Cryptographically authenticates an incoming manifest and obtains explicit local user approval
/// BEFORE any directory creation, file handle creation, or disk pre-allocation occurs.
/// Fail-closed: sends `FRAME_TYPE_TRANSFER_ABORT` if verification fails or no `Accept` decision is returned.
async fn authorize_and_approve_manifest<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    manifest: &TransferManifest,
    expected_sender: Option<&PublicKey>,
    trusted_contacts: Option<&[PublicKey]>,
    approval_gate: Option<TransferApprovalCallback>,
) -> Result<PublicKey> {
    let auth_res = match (expected_sender, trusted_contacts) {
        (Some(expected), _) => manifest.verify(Some(expected)).map(|_| expected.clone()),
        (None, Some(contacts)) => manifest.verify_against_contacts(contacts),
        (None, None) => manifest.verify(None).map(|_| unreachable!()),
    };

    let verified_sender = match auth_res {
        Ok(pk) => pk,
        Err(e) => {
            let _ = write_ack_frame(stream, FRAME_TYPE_TRANSFER_ABORT, &manifest.transfer_id, 0).await;
            return Err(e);
        }
    };

    let decision = match approval_gate {
        Some(gate) => gate(manifest).await,
        None => IncomingTransferDecision::Decline,
    };
    if decision != IncomingTransferDecision::Accept {
        let _ = write_ack_frame(stream, FRAME_TYPE_TRANSFER_ABORT, &manifest.transfer_id, 0).await;
        bail!(
            "Incoming transfer '{}' was declined by user or lacked approval handler",
            manifest.filename
        );
    }

    Ok(verified_sender)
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

/// Marker trait allowing boxed bidirectional Tor or duplex streams to join an active parallel transfer coordinator.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncReadWrite for T {}

/// Shared hub routing incoming `FRAME_TYPE_CIRCUIT_JOIN` auxiliary streams to active Turbo/Fountain receivers.
#[derive(Default)]
pub struct IncomingParallelTransferHub {
    active: std::sync::Mutex<HashMap<[u8; 8], ([u8; 32], mpsc::UnboundedSender<(u8, Box<dyn AsyncReadWrite>)>)>>,
}

impl IncomingParallelTransferHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        transfer_id: [u8; 8],
        auth_key: [u8; 32],
    ) -> mpsc::UnboundedReceiver<(u8, Box<dyn AsyncReadWrite>)> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.active.lock().unwrap().insert(transfer_id, (auth_key, tx));
        rx
    }

    pub fn unregister(&self, transfer_id: &[u8; 8]) {
        self.active.lock().unwrap().remove(transfer_id);
    }

    /// Validates an auxiliary stream join MAC against active transfers and returns the transfer's join sink.
    pub fn authorize_join(
        &self,
        transfer_id: &[u8; 8],
        circuit_idx: u8,
        provided_tag: &[u8; 16],
    ) -> Option<mpsc::UnboundedSender<(u8, Box<dyn AsyncReadWrite>)>> {
        let map = self.active.lock().unwrap();
        let (auth_key, tx) = map.get(transfer_id)?;
        let expected = compute_circuit_join_tag(auth_key, transfer_id, circuit_idx);
        if constant_time_eq(&expected, provided_tag) {
            Some(tx.clone())
        } else {
            None
        }
    }
}

struct TransferHubGuard<'a> {
    hub: Option<&'a IncomingParallelTransferHub>,
    transfer_id: [u8; 8],
}

impl Drop for TransferHubGuard<'_> {
    fn drop(&mut self) {
        if let Some(hub) = self.hub {
            hub.unregister(&self.transfer_id);
        }
    }
}

/// Validates and routes an incoming auxiliary parallel transfer stream (`HCTP FRAME_TYPE_CIRCUIT_JOIN`)
/// to its active receiver coordinator.
pub async fn receive_circuit_join_stream<S: AsyncReadWrite + 'static>(
    mut stream: S,
    hub: &IncomingParallelTransferHub,
) -> Result<()> {
    let mut buf = [0u8; 30];
    tokio::time::timeout(CHUNK_IDLE_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("Timeout waiting for circuit join frame"))?
        .context("Failed reading circuit join frame")?;

    if buf[0..4] != CTP_FRAME_MAGIC || buf[4] != FRAME_TYPE_CIRCUIT_JOIN {
        bail!("Expected HCTP FRAME_TYPE_CIRCUIT_JOIN (0x12)");
    }
    let mut transfer_id = [0u8; 8];
    transfer_id.copy_from_slice(&buf[5..13]);
    let circuit_idx = buf[13];
    let mut auth_tag = [0u8; 16];
    auth_tag.copy_from_slice(&buf[14..30]);

    let Some(join_tx) = hub.authorize_join(&transfer_id, circuit_idx, &auth_tag) else {
        let _ = write_ack_frame(&mut stream, FRAME_TYPE_TRANSFER_ABORT, &transfer_id, circuit_idx as u32).await;
        bail!("Rejected unauthorized or expired parallel circuit join for {}", hex::encode(&transfer_id));
    };

    write_ack_frame(&mut stream, FRAME_TYPE_CIRCUIT_JOIN_ACK, &transfer_id, circuit_idx as u32).await?;
    join_tx
        .send((circuit_idx, Box::new(stream)))
        .map_err(|_| anyhow!("Transfer coordinator closed before auxiliary circuit {circuit_idx} attached"))?;
    Ok(())
}

/// Streaming Sha3-256 verification over a completed temp file before committing to disk.
async fn verify_file_root_hash(path: &Path, expected_root: &[u8; 32]) -> Result<()> {
    let mut check_file = File::open(path).await?;
    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = check_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut computed_root = [0u8; 32];
    computed_root.copy_from_slice(&hasher.finalize());
    if !constant_time_eq(&computed_root, expected_root) {
        let _ = tokio::fs::remove_file(path).await;
        bail!("Whole-file integrity verification failed! Manifest root mismatch.");
    }
    Ok(())
}

/// Atomically renames `tmp_path` to `final_path` in `target_dir` with `name (1).ext` collision avoidance.
async fn commit_unique_destination(tmp_path: &Path, target_dir: &Path, final_path: &Path) -> Result<PathBuf> {
    let mut unique_final_path = final_path.to_path_buf();
    let stem = final_path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = final_path.extension().and_then(|s| s.to_str());
    let mut counter = 1usize;
    while tokio::fs::try_exists(&unique_final_path).await.unwrap_or(false) {
        let new_name = match ext {
            Some(e) => format!("{stem} ({counter}).{e}"),
            None => format!("{stem} ({counter})"),
        };
        unique_final_path = target_dir.join(new_name);
        counter += 1;
    }
    tokio::fs::rename(tmp_path, &unique_final_path)
        .await
        .with_context(|| format!("Failed committing {} to {}", tmp_path.display(), unique_final_path.display()))?;
    Ok(unique_final_path)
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

    /// Receives a file from the stream and verifies integrity + explicit user approval before committing to disk.
    fn recv_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        target_dir: &'a Path,
        expected_sender: Option<&'a PublicKey>,
        approval_gate: Option<TransferApprovalCallback>,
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

        // 2. Dispatch Manifest and await ACK (allowing up to MANIFEST_APPROVAL_TIMEOUT for recipient decision)
        write_manifest_frame(stream, &manifest).await?;
        let (ack_type, _) = read_ack_frame(stream, &transfer_id, MANIFEST_APPROVAL_TIMEOUT).await?;
        if ack_type == FRAME_TYPE_TRANSFER_ABORT {
            bail!("Recipient declined incoming transfer '{}'", manifest.filename);
        }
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
    /// Verifies manifest signature and awaits user approval BEFORE creating directories or pre-allocating disk.
    pub async fn execute_recv<S, P>(
        stream: &mut S,
        target_dir: &Path,
        expected_sender: Option<&PublicKey>,
        trusted_contacts: Option<&[PublicKey]>,
        approval_gate: Option<TransferApprovalCallback>,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let start_time = Instant::now();

        // 1. Read, cryptographically verify, and request user approval BEFORE touching disk
        let manifest = read_manifest_frame(stream, CHUNK_IDLE_TIMEOUT).await?;
        authorize_and_approve_manifest(
            stream,
            &manifest,
            expected_sender,
            trusted_contacts,
            approval_gate,
        )
        .await?;

        Self::execute_recv_after_manifest(stream, target_dir, manifest, start_time, progress_callback).await
    }

    async fn execute_recv_after_manifest<S, P>(
        stream: &mut S,
        target_dir: &Path,
        manifest: TransferManifest,
        start_time: Instant,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let transfer_id = manifest.transfer_id;
        let sanitized_name = sanitize_filename(&manifest.filename);
        let final_path = target_dir.join(&sanitized_name);
        let tmp_path = target_dir.join(format!("{}.tmp", hex::encode(&transfer_id)));

        // 2. Pre-allocate disk file (only after verification & Accept approval)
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

        // 6. Final Whole-File Integrity Verification & Atomic Commit
        drop(file);
        verify_file_root_hash(&tmp_path, &manifest.root_hash).await?;
        let unique_final_path = commit_unique_destination(&tmp_path, target_dir, &final_path).await?;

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
        approval_gate: Option<TransferApprovalCallback>,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(TransferManifest, PathBuf, TransferStats)>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            Self::execute_recv(
                stream,
                target_dir,
                expected_sender,
                None,
                approval_gate,
                progress_callback,
            )
            .await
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

    /// Executes the receive pipeline for Turbo transfers (with manifest signature verification and user approval gate BEFORE disk I/O).
    pub async fn execute_recv<S, P>(
        stream: &mut S,
        target_dir: &Path,
        expected_sender: Option<&PublicKey>,
        trusted_contacts: Option<&[PublicKey]>,
        approval_gate: Option<TransferApprovalCallback>,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let start_time = Instant::now();
        let manifest = read_manifest_frame(stream, CHUNK_IDLE_TIMEOUT).await?;
        authorize_and_approve_manifest(
            stream,
            &manifest,
            expected_sender,
            trusted_contacts,
            approval_gate,
        )
        .await?;

        Self::execute_recv_after_manifest(stream, target_dir, manifest, start_time, progress_callback).await
    }

    async fn execute_recv_after_manifest<S, P>(
        stream: &mut S,
        target_dir: &Path,
        manifest: TransferManifest,
        start_time: Instant,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        if manifest.mode != TransferMode::Turbo && manifest.mode != TransferMode::Standard {
            bail!("Expected Turbo or Standard transfer manifest, got {:?}", manifest.mode);
        }
        if manifest.mode == TransferMode::Standard || manifest.max_circuits <= 1 {
            return StandardEngine::execute_recv_after_manifest(stream, target_dir, manifest, start_time, progress_callback).await;
        }
        Self::execute_recv_parallel(stream, target_dir, manifest, start_time, None, progress_callback).await
    }

    /// Receives a Turbo transfer across primary `stream` plus any dynamically joined auxiliary circuits (`join_rx`).
    pub async fn execute_recv_parallel<S, P>(
        mut primary_stream: S,
        target_dir: &Path,
        manifest: TransferManifest,
        start_time: Instant,
        hub: Option<&IncomingParallelTransferHub>,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        if manifest.mode != TransferMode::Turbo && manifest.mode != TransferMode::Standard {
            bail!("Expected Turbo or Standard transfer manifest, got {:?}", manifest.mode);
        }

        let transfer_id = manifest.transfer_id;
        let sanitized_name = sanitize_filename(&manifest.filename);
        let final_path = target_dir.join(&sanitized_name);
        let tmp_path = target_dir.join(format!("{}.tmp", hex::encode(&transfer_id)));

        tokio::fs::create_dir_all(target_dir).await?;
        let file = File::create(&tmp_path).await
            .with_context(|| format!("Failed creating temporary transfer sink: {}", tmp_path.display()))?;
        file.set_len(manifest.file_len).await
            .with_context(|| format!("Failed pre-allocating {} bytes on disk", manifest.file_len))?;

        let auth_key = derive_transfer_auth_key(&transfer_id, &manifest.signature, &manifest.root_hash);
        let mut join_rx = hub.map(|h| h.register(transfer_id, auth_key));
        let _hub_guard = TransferHubGuard { hub, transfer_id };

        // Acknowledge manifest after hub registration so auxiliary join streams can immediately attach
        write_ack_frame(&mut primary_stream, FRAME_TYPE_MANIFEST_ACK, &transfer_id, 0).await?;

        let total_chunks = manifest.total_chunks;
        if total_chunks == 0 {
            drop(file);
            verify_file_root_hash(&tmp_path, &manifest.root_hash).await?;
            let unique_final = commit_unique_destination(&tmp_path, target_dir, &final_path).await?;
            return Ok((
                manifest,
                unique_final,
                TransferStats {
                    transfer_id,
                    total_bytes: 0,
                    total_chunks: 0,
                    chunks_sent: 0,
                    chunks_retransmitted: 0,
                    elapsed: start_time.elapsed(),
                    bytes_per_sec: 0.0,
                    mode: TransferMode::Turbo,
                },
            ));
        }

        let shared_file = Arc::new(Mutex::new(file));
        let received_chunks = Arc::new(Mutex::new(HashSet::<u32>::new()));
        let bytes_received = Arc::new(AtomicU64::new(0));
        let active_circuits = Arc::new(AtomicUsize::new(1));
        let done_flag = Arc::new(AtomicBool::new(false));
        let done_notify = Arc::new(Notify::new());
        let manifest_arc = Arc::new(manifest.clone());
        let progress_arc = Arc::new(progress_callback);

        async fn run_turbo_worker<'a, W: AsyncRead + AsyncWrite + Unpin + Send>(
            mut s: W,
            manifest: Arc<TransferManifest>,
            shared_file: Arc<Mutex<File>>,
            received_chunks: Arc<Mutex<HashSet<u32>>>,
            bytes_received: Arc<AtomicU64>,
            active_circuits: Arc<AtomicUsize>,
            done_flag: Arc<AtomicBool>,
            done_notify: Arc<Notify>,
            progress_cb: Arc<Option<impl Fn(TransferProgress) + Send + Sync + 'static>>,
        ) {
            let tid = manifest.transfer_id;
            loop {
                if done_flag.load(Ordering::Acquire) {
                    break;
                }
                let read_res = tokio::select! {
                    _ = done_notify.notified() => break,
                    r = read_chunk_frame(&mut s, &tid, CHUNK_IDLE_TIMEOUT) => r,
                };
                let Ok((chunk_idx, _total, digest, payload)) = read_res else {
                    break;
                };
                if chunk_idx as usize >= manifest.chunk_hashes.len() {
                    let _ = write_ack_frame(&mut s, FRAME_TYPE_TRANSFER_ABORT, &tid, chunk_idx).await;
                    break;
                }
                let mut hasher = Sha3_256::new();
                hasher.update(&payload);
                let mut actual_digest = [0u8; 32];
                actual_digest.copy_from_slice(&hasher.finalize());
                if !constant_time_eq(&actual_digest, &digest)
                    || !constant_time_eq(&actual_digest, &manifest.chunk_hashes[chunk_idx as usize])
                {
                    let _ = write_ack_frame(&mut s, FRAME_TYPE_CHUNK_NEED, &tid, chunk_idx).await;
                    continue;
                }

                let offset = chunk_idx as u64 * manifest.chunk_size as u64;
                {
                    let mut fl = shared_file.lock().await;
                    if fl.seek(SeekFrom::Start(offset)).await.is_err()
                        || fl.write_all(&payload).await.is_err()
                        || fl.flush().await.is_err()
                    {
                        break;
                    }
                }

                let (newly_done_count, is_complete) = {
                    let mut set = received_chunks.lock().await;
                    if set.insert(chunk_idx) {
                        bytes_received.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                    (set.len(), set.len() == manifest.total_chunks as usize)
                };

                if write_ack_frame(&mut s, FRAME_TYPE_CHUNK_ACK, &tid, chunk_idx).await.is_err() {
                    break;
                }

                if let Some(ref cb) = *progress_cb {
                    cb(TransferProgress {
                        transfer_id: tid,
                        bytes_transferred: bytes_received.load(Ordering::Relaxed),
                        total_bytes: manifest.file_len,
                        current_chunk: newly_done_count as u32,
                        total_chunks: manifest.total_chunks,
                        mode: TransferMode::Turbo,
                        circuit_count: active_circuits.load(Ordering::Relaxed),
                        is_complete,
                    });
                }

                if is_complete {
                    done_flag.store(true, Ordering::Release);
                    done_notify.notify_waiters();
                    break;
                }
            }
        }

        let mut workers: FuturesUnordered<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>> =
            FuturesUnordered::new();
        workers.push(Box::pin(run_turbo_worker(
            primary_stream,
            Arc::clone(&manifest_arc),
            Arc::clone(&shared_file),
            Arc::clone(&received_chunks),
            Arc::clone(&bytes_received),
            Arc::clone(&active_circuits),
            Arc::clone(&done_flag),
            Arc::clone(&done_notify),
            Arc::clone(&progress_arc),
        )));

        while !done_flag.load(Ordering::Acquire) {
            tokio::select! {
                _ = done_notify.notified() => break,
                joined = async {
                    match join_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match joined {
                        Some((_idx, aux_stream)) => {
                            active_circuits.fetch_add(1, Ordering::Relaxed);
                            workers.push(Box::pin(run_turbo_worker(
                                aux_stream,
                                Arc::clone(&manifest_arc),
                                Arc::clone(&shared_file),
                                Arc::clone(&received_chunks),
                                Arc::clone(&bytes_received),
                                Arc::clone(&active_circuits),
                                Arc::clone(&done_flag),
                                Arc::clone(&done_notify),
                                Arc::clone(&progress_arc),
                            )));
                        }
                        None => {
                            join_rx = None;
                        }
                    }
                }
                w_res = workers.next() => {
                    if w_res.is_none() {
                        break;
                    }
                }
            }
        }

        done_flag.store(true, Ordering::Release);
        done_notify.notify_waiters();
        while workers.next().await.is_some() {}

        let count = received_chunks.lock().await.len();
        if count != total_chunks as usize {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            bail!("Turbo transfer incomplete: received {count}/{total_chunks} chunks");
        }

        drop(shared_file);
        verify_file_root_hash(&tmp_path, &manifest.root_hash).await?;
        let unique_final_path = commit_unique_destination(&tmp_path, target_dir, &final_path).await?;
        let elapsed = start_time.elapsed();
        let file_len = manifest.file_len;
        let bytes_per_sec = if elapsed.as_secs_f64() > 0.0 {
            file_len as f64 / elapsed.as_secs_f64()
        } else {
            file_len as f64
        };

        Ok((
            manifest,
            unique_final_path,
            TransferStats {
                transfer_id,
                total_bytes: file_len,
                total_chunks,
                chunks_sent: total_chunks,
                chunks_retransmitted: 0,
                elapsed,
                bytes_per_sec,
                mode: TransferMode::Turbo,
            },
        ))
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
        approval_gate: Option<TransferApprovalCallback>,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(TransferManifest, PathBuf, TransferStats)>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            Self::execute_recv(
                stream,
                target_dir,
                expected_sender,
                None,
                approval_gate,
                progress_callback,
            )
            .await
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
            let (ack_type, _) = read_ack_frame(streams[0], &transfer_id, MANIFEST_APPROVAL_TIMEOUT).await?;
            if ack_type == FRAME_TYPE_TRANSFER_ABORT {
                bail!("Recipient declined incoming Turbo transfer '{}'", manifest.filename);
            }
            if ack_type != FRAME_TYPE_MANIFEST_ACK {
                bail!("Receiver rejected Turbo manifest (frame 0x{:02x})", ack_type);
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
#[inline]
fn xor_in_place(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    let mut i = 0;
    while i + 8 <= n {
        let a = u64::from_ne_bytes(dst[i..i + 8].try_into().unwrap());
        let b = u64::from_ne_bytes(src[i..i + 8].try_into().unwrap());
        dst[i..i + 8].copy_from_slice(&(a ^ b).to_ne_bytes());
        i += 8;
    }
    while i < n {
        dst[i] ^= src[i];
        i += 1;
    }
}

/// GF(2) Fountain Peeling and Elimination Decoder.
/// Reconstructs K source symbols from any valid mix of systematic and repair symbols
/// using an iterative variable-to-equation index (`O(1)` peeling) and compact `u64`-packed Gaussian elimination.
pub struct FountainDecoder {
    pub k: usize,
    pub symbol_size: usize,
    pub source_symbols: Vec<Option<Vec<u8>>>,
    pub num_solved: usize,
    /// Unsolved repair equations: (mask_bits, current_payload)
    pub repair_equations: Vec<(Vec<bool>, Vec<u8>)>,
    /// Tracks which equation indices in `repair_equations` reference each variable column `0..k`.
    var_to_eqs: Vec<Vec<usize>>,
    /// Number of currently active (unsolved) variables remaining in each equation row.
    eq_weights: Vec<usize>,
    /// Number of repair equations indexed so far in `var_to_eqs` / `eq_weights`.
    indexed_eqs: usize,
    /// Pending variable substitutions awaiting iterative peeling.
    peel_queue: VecDeque<usize>,
    /// Equation count threshold after last elimination attempt.
    last_solve_eqs: usize,
}

impl FountainDecoder {
    pub fn new(k: usize, symbol_size: usize) -> Self {
        Self {
            k,
            symbol_size,
            source_symbols: vec![None; k],
            num_solved: 0,
            repair_equations: Vec::new(),
            var_to_eqs: vec![Vec::new(); k],
            eq_weights: Vec::new(),
            indexed_eqs: 0,
            peel_queue: VecDeque::new(),
            last_solve_eqs: 0,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.num_solved >= self.k
    }

    /// Ensures any equations pushed directly to `repair_equations` are registered in `var_to_eqs` / `eq_weights`.
    fn sync_indexed_equations(&mut self) {
        while self.indexed_eqs < self.repair_equations.len() {
            let eq_idx = self.indexed_eqs;
            let (ref mut mask, ref mut payload) = self.repair_equations[eq_idx];
            if mask.len() != self.k {
                mask.resize(self.k, false);
            }
            if payload.len() < self.symbol_size {
                payload.resize(self.symbol_size, 0);
            }
            let mut weight = 0usize;
            for col in 0..self.k {
                if mask[col] {
                    if let Some(ref known) = self.source_symbols[col] {
                        xor_in_place(payload, known);
                        mask[col] = false;
                    } else {
                        self.var_to_eqs[col].push(eq_idx);
                        weight += 1;
                    }
                }
            }
            self.eq_weights.push(weight);
            if weight == 1 {
                if let Some(only_col) = mask.iter().position(|&b| b) {
                    if self.source_symbols[only_col].is_none() {
                        let solved_payload = payload.clone();
                        mask[only_col] = false;
                        self.eq_weights[eq_idx] = 0;
                        self.source_symbols[only_col] = Some(solved_payload);
                        self.num_solved += 1;
                        self.peel_queue.push_back(only_col);
                    }
                }
            }
            self.indexed_eqs += 1;
        }
    }

    /// Runs iterative O(1)-amortized belief-propagation peeling over `peel_queue` without recursion.
    fn drain_peel_queue(&mut self) {
        while let Some(solved_idx) = self.peel_queue.pop_front() {
            let Some(solved_payload) = self.source_symbols[solved_idx].clone() else {
                continue;
            };
            let eq_list = std::mem::take(&mut self.var_to_eqs[solved_idx]);
            for eq_idx in eq_list {
                let (ref mut mask, ref mut eq_payload) = self.repair_equations[eq_idx];
                if !mask[solved_idx] {
                    continue;
                }
                xor_in_place(eq_payload, &solved_payload);
                mask[solved_idx] = false;
                if self.eq_weights[eq_idx] > 0 {
                    self.eq_weights[eq_idx] -= 1;
                }
                if self.eq_weights[eq_idx] == 1 {
                    if let Some(next_col) = mask.iter().position(|&b| b) {
                        if self.source_symbols[next_col].is_none() {
                            let next_payload = eq_payload.clone();
                            mask[next_col] = false;
                            self.eq_weights[eq_idx] = 0;
                            self.source_symbols[next_col] = Some(next_payload);
                            self.num_solved += 1;
                            self.peel_queue.push_back(next_col);
                        }
                    }
                }
            }
        }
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
            let idx = esi as usize;
            if self.source_symbols[idx].is_some() {
                return false;
            }
            self.source_symbols[idx] = Some(payload);
            self.num_solved += 1;
            self.sync_indexed_equations();
            self.peel_known(idx, &[]);
            return true;
        }

        self.sync_indexed_equations();
        let mut mask = FountainEngine::get_repair_mask(transfer_id, sbn, esi, self.k);

        let mut weight = 0usize;
        for (i, bit) in mask.iter_mut().enumerate() {
            if *bit {
                if let Some(ref known) = self.source_symbols[i] {
                    xor_in_place(&mut payload, known);
                    *bit = false;
                } else {
                    weight += 1;
                }
            }
        }

        if weight == 0 {
            return false;
        }
        if weight == 1 {
            let solved_idx = mask.iter().position(|&b| b).unwrap();
            if self.source_symbols[solved_idx].is_none() {
                self.source_symbols[solved_idx] = Some(payload);
                self.num_solved += 1;
                self.peel_known(solved_idx, &[]);
                return true;
            }
            return false;
        }

        let eq_idx = self.repair_equations.len();
        for (col, &bit) in mask.iter().enumerate() {
            if bit {
                self.var_to_eqs[col].push(eq_idx);
            }
        }
        self.eq_weights.push(weight);
        self.repair_equations.push((mask, payload));
        self.indexed_eqs += 1;

        let active_eqs = self.eq_weights.iter().filter(|&&w| w > 0).count();
        let remaining_unknowns = self.k.saturating_sub(self.num_solved);
        if remaining_unknowns > 0
            && active_eqs >= remaining_unknowns
            && (self.repair_equations.len() - self.last_solve_eqs >= 8 || active_eqs == remaining_unknowns)
        {
            self.last_solve_eqs = self.repair_equations.len();
            self.solve_gaussian();
        }
        true
    }

    /// Peels newly discovered source symbol from all pending repair equations.
    fn peel_known(&mut self, solved_idx: usize, _solved_payload: &[u8]) {
        self.sync_indexed_equations();
        self.peel_queue.push_back(solved_idx);
        self.drain_peel_queue();
    }

    /// Performs compact bit-packed GF(2) elimination over only unresolved columns (`u64` words) to resolve cycles.
    pub fn solve_gaussian(&mut self) {
        self.sync_indexed_equations();
        self.drain_peel_queue();
        if self.repair_equations.is_empty() || self.is_complete() {
            return;
        }

        let unknown_cols: Vec<usize> = (0..self.k)
            .filter(|&c| self.source_symbols[c].is_none())
            .collect();
        let u = unknown_cols.len();
        if u == 0 {
            return;
        }

        let active_indices: Vec<usize> = (0..self.repair_equations.len())
            .filter(|&idx| self.eq_weights.get(idx).copied().unwrap_or(0) > 0)
            .collect();
        if active_indices.len() < u {
            return;
        }

        let words = (u + 63) / 64;
        let mut matrix: Vec<(Vec<u64>, Vec<u8>)> = Vec::with_capacity(active_indices.len());
        for &eq_idx in &active_indices {
            let (ref mask, ref payload) = self.repair_equations[eq_idx];
            let mut bits = vec![0u64; words];
            for (u_idx, &orig_col) in unknown_cols.iter().enumerate() {
                if mask[orig_col] {
                    bits[u_idx >> 6] |= 1u64 << (u_idx & 63);
                }
            }
            matrix.push((bits, payload.clone()));
        }

        let num_eqs = matrix.len();
        let mut pivot_rows: Vec<Option<usize>> = Vec::with_capacity(u);
        let mut row = 0usize;

        for u_col in 0..u {
            let word = u_col >> 6;
            let bit_mask = 1u64 << (u_col & 63);
            let mut pivot = None;
            for r in row..num_eqs {
                if (matrix[r].0[word] & bit_mask) != 0 {
                    pivot = Some(r);
                    break;
                }
            }
            let Some(p) = pivot else {
                pivot_rows.push(None);
                continue;
            };
            matrix.swap(row, p);
            let (pivot_bits, pivot_payload) = matrix[row].clone();
            for r in 0..num_eqs {
                if r != row && (matrix[r].0[word] & bit_mask) != 0 {
                    for w in 0..words {
                        matrix[r].0[w] ^= pivot_bits[w];
                    }
                    xor_in_place(&mut matrix[r].1, &pivot_payload);
                }
            }
            pivot_rows.push(Some(row));
            row += 1;
            if row >= num_eqs {
                break;
            }
        }

        for (u_col, p_opt) in pivot_rows.iter().enumerate() {
            let Some(r) = *p_opt else { continue };
            let total_ones: u32 = matrix[r].0.iter().map(|w| w.count_ones()).sum();
            if total_ones == 1 {
                let orig_col = unknown_cols[u_col];
                if self.source_symbols[orig_col].is_none() {
                    self.source_symbols[orig_col] = Some(matrix[r].1.clone());
                    self.num_solved += 1;
                    self.peel_queue.push_back(orig_col);
                }
            }
        }
        self.drain_peel_queue();
    }

    /// Streams decoded source symbols sequentially to `file` and updates `whole_hasher` up to `block_byte_len`.
    pub async fn write_block_to_file(
        &self,
        file: &mut File,
        whole_hasher: &mut Sha3_256,
        block_byte_len: usize,
    ) -> Result<()> {
        if !self.is_complete() {
            bail!("Fountain decoder incomplete: solved {} / {} symbols", self.num_solved, self.k);
        }
        let mut written = 0usize;
        for i in 0..self.k {
            let sym = self.source_symbols[i].as_ref().ok_or_else(|| anyhow!("Missing symbol {i}"))?;
            let take = (block_byte_len - written).min(sym.len());
            if take > 0 {
                file.write_all(&sym[..take]).await?;
                whole_hasher.update(&sym[..take]);
                written += take;
            }
        }
        Ok(())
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

/// Bounded source symbols per Fountain block (`sbn` in 0..255). Keeps RAM capped at ~2 MiB per block on typical transfers.
pub const FOUNTAIN_MAX_BLOCK_SYMBOLS: usize = 1024;

/// Partition total symbols into `(num_blocks, symbols_per_block)` fitting within `sbn: u8` (`<= 255`).
pub fn partition_fountain_blocks(file_len: u64) -> (usize, usize) {
    let total_k = if file_len == 0 {
        0
    } else {
        ((file_len + FOUNTAIN_SYMBOL_SIZE as u64 - 1) / FOUNTAIN_SYMBOL_SIZE as u64) as usize
    };
    if total_k == 0 {
        return (0, 0);
    }
    let min_sym_per_block = (total_k + 254) / 255;
    let block_k = FOUNTAIN_MAX_BLOCK_SYMBOLS.max(min_sym_per_block);
    let num_blocks = (total_k + block_k - 1) / block_k;
    (num_blocks, block_k)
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
            redundancy_pct: 50,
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

    /// Computes deterministic XOR repair mask for a repair symbol with index `esi >= k`
    /// using Counter-Mode SHA3-256 XOF `(transfer_id || sbn || esi || block_idx_u32)` over all `0..k` columns
    /// (zero modulo-256 periodicity and full GF(2) rank via mixed Soliton + parity degrees).
    pub fn get_repair_mask(transfer_id: &[u8; 8], sbn: u8, esi: u32, k: usize) -> Vec<bool> {
        if k == 0 {
            return Vec::new();
        }
        if k <= 32 {
            let mut hasher = Sha3_256::new();
            hasher.update(b"hermes-fountain-xof-v2:");
            hasher.update(transfer_id);
            hasher.update(&[sbn]);
            hasher.update(&esi.to_be_bytes());
            hasher.update(&0u32.to_be_bytes());
            let seed = hasher.finalize();

            let mut mask = vec![false; k];
            let mut count = 0usize;
            for i in 0..k {
                if (seed[i / 8] & (1 << (i % 8))) != 0 {
                    mask[i] = true;
                    count += 1;
                }
            }
            if count < 2 && k >= 2 {
                mask[0] = true;
                mask[1] = true;
            }
            return mask;
        }

        let next_xof_block = |block_idx: u32| -> [u8; 32] {
            let mut h = Sha3_256::new();
            h.update(b"hermes-fountain-xof-v2:");
            h.update(transfer_id);
            h.update(&[sbn]);
            h.update(&esi.to_be_bytes());
            h.update(&block_idx.to_be_bytes());
            h.finalize().into()
        };

        let mut block_idx = 0u32;
        let mut block = next_xof_block(block_idx);
        let mut word_off = 0usize;
        let mut next_u32 = || -> u32 {
            if word_off >= 32 {
                block_idx += 1;
                block = next_xof_block(block_idx);
                word_off = 0;
            }
            let v = u32::from_be_bytes([
                block[word_off],
                block[word_off + 1],
                block[word_off + 2],
                block[word_off + 3],
            ]);
            word_off += 4;
            v
        };

        let selector = next_u32() % 100;
        let span = next_u32();
        let target_deg = if selector < 10 {
            2
        } else if selector < 45 {
            3 + (span as usize % 6)
        } else if selector < 85 {
            let mid = ((k as f64).log2().ceil() as usize * 2).clamp(8, 32);
            8 + (span as usize % mid)
        } else {
            (k / 16).clamp(32, 96)
        }
        .min(k)
        .max(2.min(k));

        let mut mask = vec![false; k];
        let mut placed = 0usize;
        while placed < target_deg {
            let mut col = (next_u32() as usize) % k;
            while mask[col] {
                col = (col + 1) % k;
            }
            mask[col] = true;
            placed += 1;
        }
        mask
    }

    /// Executes the full receiver pipeline for Fountain rateless transfers.
    /// Verifies manifest signature and awaits user approval BEFORE creating directories or pre-allocating disk.
    pub async fn execute_recv<S, P>(
        stream: &mut S,
        target_dir: &Path,
        expected_sender: Option<&PublicKey>,
        trusted_contacts: Option<&[PublicKey]>,
        approval_gate: Option<TransferApprovalCallback>,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let start_time = Instant::now();

        // 1. Read, verify, and get user approval BEFORE creating directories or allocating decoder state
        let manifest = read_manifest_frame(stream, CHUNK_IDLE_TIMEOUT).await?;
        authorize_and_approve_manifest(
            stream,
            &manifest,
            expected_sender,
            trusted_contacts,
            approval_gate,
        )
        .await?;

        Self::execute_recv_after_manifest(stream, target_dir, manifest, start_time, progress_callback).await
    }

    async fn execute_recv_after_manifest<S, P>(
        stream: &mut S,
        target_dir: &Path,
        manifest: TransferManifest,
        start_time: Instant,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Self::execute_recv_parallel(stream, target_dir, manifest, start_time, None, progress_callback).await
    }

    /// Streaming, bounded-memory, parallel Fountain receiver across primary stream + joined auxiliary circuits.
    /// Sends `FRAME_TYPE_BLOCK_DONE` immediately upon each block's completion to halt rateless transmission.
    pub async fn execute_recv_parallel<S, P>(
        primary_stream: S,
        target_dir: &Path,
        manifest: TransferManifest,
        start_time: Instant,
        hub: Option<&IncomingParallelTransferHub>,
        progress_callback: Option<P>,
    ) -> Result<(TransferManifest, PathBuf, TransferStats)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        if manifest.mode != TransferMode::Fountain {
            bail!("Expected Fountain transfer manifest, got {:?}", manifest.mode);
        }

        let transfer_id = manifest.transfer_id;
        let sanitized_name = sanitize_filename(&manifest.filename);
        let final_path = target_dir.join(&sanitized_name);
        let tmp_path = target_dir.join(format!("{}.tmp", hex::encode(&transfer_id)));

        tokio::fs::create_dir_all(target_dir).await?;
        let mut out_file = File::create(&tmp_path).await
            .with_context(|| format!("Failed creating temporary Fountain sink: {}", tmp_path.display()))?;

        let auth_key = derive_transfer_auth_key(&transfer_id, &manifest.signature, &manifest.root_hash);
        let mut join_rx = if manifest.max_circuits > 1 {
            hub.map(|h| h.register(transfer_id, auth_key))
        } else {
            None
        };
        let _hub_guard = TransferHubGuard { hub, transfer_id };

        let (primary_rd, mut primary_wr) = tokio::io::split(primary_stream);

        // Acknowledge manifest after hub registration so auxiliary join streams attach cleanly
        write_ack_frame(&mut primary_wr, FRAME_TYPE_MANIFEST_ACK, &transfer_id, 0).await?;

        let (num_blocks, block_k) = partition_fountain_blocks(manifest.file_len);
        let total_symbols = if manifest.file_len == 0 {
            0usize
        } else {
            ((manifest.file_len + FOUNTAIN_SYMBOL_SIZE as u64 - 1) / FOUNTAIN_SYMBOL_SIZE as u64) as usize
        };

        let mut whole_hasher = Sha3_256::new();
        let mut symbols_received = 0u32;

        if num_blocks == 0 {
            out_file.flush().await?;
            drop(out_file);
            let mut computed_root = [0u8; 32];
            computed_root.copy_from_slice(&whole_hasher.finalize());
            if !constant_time_eq(&computed_root, &manifest.root_hash) {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                bail!("Root hash mismatch on empty Fountain transfer");
            }
            let _ = write_ack_frame(&mut primary_wr, FRAME_TYPE_BLOCK_DONE, &transfer_id, 0).await;
            let unique_final_path = commit_unique_destination(&tmp_path, target_dir, &final_path).await?;
            return Ok((
                manifest,
                unique_final_path,
                TransferStats {
                    transfer_id,
                    total_bytes: 0,
                    total_chunks: 0,
                    chunks_sent: 0,
                    chunks_retransmitted: 0,
                    elapsed: start_time.elapsed(),
                    bytes_per_sec: 0.0,
                    mode: TransferMode::Fountain,
                },
            ));
        }

        let (sym_tx, mut sym_rx) = mpsc::channel::<(u8, u32, Vec<u8>)>(256);
        let done_flag = Arc::new(AtomicBool::new(false));
        let done_notify = Arc::new(Notify::new());
        let active_circuits = Arc::new(AtomicUsize::new(1));

        async fn run_fountain_reader<R: AsyncRead + Unpin + Send>(
            mut reader: R,
            tid: [u8; 8],
            auth_key: [u8; 32],
            tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
            done_flag: Arc<AtomicBool>,
            done_notify: Arc<Notify>,
        ) {
            loop {
                if done_flag.load(Ordering::Acquire) {
                    break;
                }
                let res = tokio::select! {
                    _ = done_notify.notified() => break,
                    r = read_fountain_frame(&mut reader, &tid, CHUNK_IDLE_TIMEOUT) => r,
                };
                let Ok((sbn, esi, payload, tag)) = res else {
                    break;
                };
                let expected = compute_symbol_auth_tag(&auth_key, &tid, sbn, esi, &payload);
                if !constant_time_eq(&tag, &expected) {
                    continue;
                }
                if tx.send((sbn, esi, payload)).await.is_err() {
                    break;
                }
            }
        }

        let mut readers: FuturesUnordered<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>> =
            FuturesUnordered::new();
        readers.push(Box::pin(run_fountain_reader(
            primary_rd,
            transfer_id,
            auth_key,
            sym_tx.clone(),
            Arc::clone(&done_flag),
            Arc::clone(&done_notify),
        )));

        let mut buffered_future: BTreeMap<u8, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
        let mut buffered_count = 0usize;
        let mut cumulative_solved = 0u64;

        for sbn_idx in 0..num_blocks {
            let sbn = sbn_idx as u8;
            let start_sym = sbn_idx * block_k;
            let end_sym = (start_sym + block_k).min(total_symbols);
            let k_block = end_sym - start_sym;
            let start_byte = start_sym as u64 * FOUNTAIN_SYMBOL_SIZE as u64;
            let remaining_bytes = manifest.file_len.saturating_sub(start_byte);
            let block_byte_len = remaining_bytes.min((k_block * FOUNTAIN_SYMBOL_SIZE) as u64) as usize;

            let mut decoder = FountainDecoder::new(k_block, FOUNTAIN_SYMBOL_SIZE);
            if let Some(pending) = buffered_future.remove(&sbn) {
                buffered_count = buffered_count.saturating_sub(pending.len());
                for (esi, payload) in pending {
                    if decoder.ingest_symbol(&transfer_id, sbn, esi, payload) {
                        symbols_received += 1;
                    }
                    if decoder.is_complete() {
                        break;
                    }
                }
            }

            while !decoder.is_complete() {
                tokio::select! {
                    joined = async {
                        match join_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match joined {
                            Some((_idx, aux_stream)) => {
                                active_circuits.fetch_add(1, Ordering::Relaxed);
                                readers.push(Box::pin(run_fountain_reader(
                                    aux_stream,
                                    transfer_id,
                                    auth_key,
                                    sym_tx.clone(),
                                    Arc::clone(&done_flag),
                                    Arc::clone(&done_notify),
                                )));
                            }
                            None => {
                                join_rx = None;
                            }
                        }
                    }
                    _r = readers.next(), if !readers.is_empty() => {}
                    sym_opt = sym_rx.recv() => {
                        let Some((sym_sbn, esi, payload)) = sym_opt else {
                            break;
                        };
                        if sym_sbn == sbn {
                            symbols_received += 1;
                            if decoder.ingest_symbol(&transfer_id, sbn, esi, payload) {
                                if let Some(ref cb) = progress_callback {
                                    let solved_total = cumulative_solved + decoder.num_solved as u64;
                                    cb(TransferProgress {
                                        transfer_id,
                                        bytes_transferred: (solved_total * FOUNTAIN_SYMBOL_SIZE as u64).min(manifest.file_len),
                                        total_bytes: manifest.file_len,
                                        current_chunk: solved_total as u32,
                                        total_chunks: total_symbols as u32,
                                        mode: TransferMode::Fountain,
                                        circuit_count: active_circuits.load(Ordering::Relaxed),
                                        is_complete: (sbn_idx + 1 == num_blocks) && decoder.is_complete(),
                                    });
                                }
                            }
                        } else if sym_sbn > sbn && (sym_sbn as usize) < num_blocks && buffered_count < 4096 {
                            buffered_future.entry(sym_sbn).or_default().push((esi, payload));
                            buffered_count += 1;
                        }
                    }
                }
                if readers.is_empty() && sym_rx.is_empty() && !decoder.is_complete() {
                    break;
                }
            }

            if !decoder.is_complete() {
                done_flag.store(true, Ordering::Release);
                done_notify.notify_waiters();
                let _ = tokio::fs::remove_file(&tmp_path).await;
                bail!(
                    "Fountain transfer incomplete in block {sbn}/{num_blocks}: solved {}/{} symbols",
                    decoder.num_solved,
                    k_block
                );
            }

            cumulative_solved += k_block as u64;
            decoder
                .write_block_to_file(&mut out_file, &mut whole_hasher, block_byte_len)
                .await?;
            // Immediately signal sender to stop streaming excess repair symbols for this block
            let _ = write_ack_frame(&mut primary_wr, FRAME_TYPE_BLOCK_DONE, &transfer_id, sbn as u32).await;
        }

        done_flag.store(true, Ordering::Release);
        done_notify.notify_waiters();
        drop(sym_tx);
        while readers.next().await.is_some() {}

        out_file.flush().await?;
        drop(out_file);

        let mut computed_root = [0u8; 32];
        computed_root.copy_from_slice(&whole_hasher.finalize());
        if !constant_time_eq(&computed_root, &manifest.root_hash) {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            bail!("Root hash mismatch on reassembled Fountain transfer payload");
        }

        let unique_final_path = commit_unique_destination(&tmp_path, target_dir, &final_path).await?;
        let elapsed = start_time.elapsed();
        let file_len = manifest.file_len;
        let bytes_per_sec = if elapsed.as_secs_f64() > 0.0 {
            file_len as f64 / elapsed.as_secs_f64()
        } else {
            file_len as f64
        };

        Ok((
            manifest,
            unique_final_path,
            TransferStats {
                transfer_id,
                total_bytes: file_len,
                total_chunks: total_symbols as u32,
                chunks_sent: symbols_received,
                chunks_retransmitted: 0,
                elapsed,
                bytes_per_sec,
                mode: TransferMode::Fountain,
            },
        ))
    }
}

/// Unified incoming transfer entry point supporting single-stream callers (`receive_incoming_transfer`)
/// and multi-circuit parallel transfers (`receive_incoming_transfer_with_hub`).
pub async fn receive_incoming_transfer<S, P>(
    stream: &mut S,
    target_dir: &Path,
    expected_sender: Option<&PublicKey>,
    trusted_contacts: Option<&[PublicKey]>,
    approval_gate: Option<TransferApprovalCallback>,
    progress_callback: Option<P>,
) -> Result<(TransferManifest, PathBuf, TransferStats)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: Fn(TransferProgress) + Send + Sync + 'static,
{
    receive_incoming_transfer_with_hub(
        stream,
        target_dir,
        expected_sender,
        trusted_contacts,
        approval_gate,
        progress_callback,
        None,
    )
    .await
}

/// Multi-circuit capable incoming transfer entry point for `TorMeshNode` multiplexed streams.
/// Authenticates manifest & waits for user approval BEFORE disk allocation or auxiliary circuit join registration.
pub async fn receive_incoming_transfer_with_hub<S, P>(
    mut stream: S,
    target_dir: &Path,
    expected_sender: Option<&PublicKey>,
    trusted_contacts: Option<&[PublicKey]>,
    approval_gate: Option<TransferApprovalCallback>,
    progress_callback: Option<P>,
    hub: Option<&IncomingParallelTransferHub>,
) -> Result<(TransferManifest, PathBuf, TransferStats)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: Fn(TransferProgress) + Send + Sync + 'static,
{
    let start_time = Instant::now();
    let manifest = read_manifest_frame(&mut stream, CHUNK_IDLE_TIMEOUT).await?;
    authorize_and_approve_manifest(
        &mut stream,
        &manifest,
        expected_sender,
        trusted_contacts,
        approval_gate,
    )
    .await?;

    match manifest.mode {
        TransferMode::Standard => {
            StandardEngine::execute_recv_after_manifest(&mut stream, target_dir, manifest, start_time, progress_callback).await
        }
        TransferMode::Turbo => {
            if manifest.max_circuits > 1 && hub.is_some() {
                TurboEngine::execute_recv_parallel(stream, target_dir, manifest, start_time, hub, progress_callback).await
            } else {
                TurboEngine::execute_recv_after_manifest(&mut stream, target_dir, manifest, start_time, progress_callback).await
            }
        }
        TransferMode::Fountain => {
            FountainEngine::execute_recv_parallel(stream, target_dir, manifest, start_time, hub, progress_callback).await
        }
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
        approval_gate: Option<TransferApprovalCallback>,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(TransferManifest, PathBuf, TransferStats)>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            Self::execute_recv(
                stream,
                target_dir,
                expected_sender,
                None,
                approval_gate,
                progress_callback,
            )
            .await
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
            let requested_circuits = streams.len().min(self.max_circuits);
            if requested_circuits == 0 {
                bail!("Zero streams provided to FountainEngine");
            }

            let mut streams = streams;
            let raw_name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("transfer.bin");
            let filename = sanitize_filename(raw_name);

            let (file_len, chunk_hashes, root_hash) = StandardEngine::analyze_file(file_path, STANDARD_CHUNK_SIZE).await?;
            let total_chunks = chunk_hashes.len() as u32;
            let (num_blocks, block_k) = partition_fountain_blocks(file_len);
            let num_circuits = if num_blocks == 0 { 1 } else { requested_circuits };
            streams.truncate(num_circuits);

            let sender_pubkey_bytes = match sender_pubkey {
                Some(pk) if !pk.bytes.is_empty() => pk.bytes.clone(),
                _ => crate::extract_public_key_from_private(signing_privkey)
                    .map(|pk| pk.bytes)
                    .unwrap_or_default(),
            };
            if sender_pubkey_bytes.is_empty() {
                bail!("Cannot send file transfer: sender public key is missing and could not be extracted from private key");
            }

            // 1. Dispatch signed manifest on primary stream (streams[0])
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
            let (ack_type, _) = read_ack_frame(streams[0], &transfer_id, MANIFEST_APPROVAL_TIMEOUT).await?;
            if ack_type == FRAME_TYPE_TRANSFER_ABORT {
                bail!("Recipient declined incoming Fountain transfer '{}'", manifest.filename);
            }
            if ack_type != FRAME_TYPE_MANIFEST_ACK {
                bail!("Receiver rejected Fountain manifest (frame 0x{:02x})", ack_type);
            }

            if num_blocks == 0 {
                let (done_type, _) = read_ack_frame(streams[0], &transfer_id, CHUNK_IDLE_TIMEOUT).await?;
                if done_type == FRAME_TYPE_TRANSFER_ABORT {
                    bail!("Recipient aborted empty Fountain transfer");
                }
                if done_type != FRAME_TYPE_BLOCK_DONE {
                    bail!("Expected BLOCK_DONE for empty Fountain transfer, got 0x{:02x}", done_type);
                }
                if let Some(ref cb) = progress_callback {
                    cb(TransferProgress {
                        transfer_id,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        current_chunk: 0,
                        total_chunks: 0,
                        mode: TransferMode::Fountain,
                        circuit_count: 1,
                        is_complete: true,
                    });
                }
                return Ok(TransferStats {
                    transfer_id,
                    total_bytes: 0,
                    total_chunks,
                    chunks_sent: 0,
                    chunks_retransmitted: 0,
                    elapsed: start_time.elapsed(),
                    bytes_per_sec: 0.0,
                    mode: TransferMode::Fountain,
                });
            }

            // 2. Join auxiliary circuits before streaming symbols (tolerating degraded aux circuits unless explicitly aborted)
            let mut circuit_alive = vec![true; num_circuits];
            let scheduler = Arc::new(Mutex::new(CircuitScheduler::new(num_circuits, 16 * 1024 * 1024)));
            for (idx, stream) in streams.iter_mut().enumerate().skip(1) {
                let auth_tag = compute_circuit_join_tag(&auth_key, &transfer_id, idx as u8);
                let join_ok = async {
                    write_join_frame(stream, &transfer_id, idx as u8, &auth_tag).await?;
                    let (join_ack_type, join_ack_idx) = read_ack_frame(stream, &transfer_id, CHUNK_IDLE_TIMEOUT).await?;
                    if join_ack_type == FRAME_TYPE_TRANSFER_ABORT {
                        bail!("Auxiliary Fountain circuit {idx} join rejected by peer (TRANSFER_ABORT)");
                    }
                    if join_ack_type != FRAME_TYPE_CIRCUIT_JOIN_ACK || join_ack_idx != idx as u32 {
                        return Ok(false);
                    }
                    Ok(true)
                }
                .await;
                match join_ok {
                    Ok(true) => {}
                    Ok(false) => {
                        circuit_alive[idx] = false;
                        let mut sched = scheduler.lock().await;
                        for _ in 0..3 {
                            sched.mark_failure(idx);
                        }
                    }
                    Err(e) if e.to_string().contains("TRANSFER_ABORT") => return Err(e),
                    Err(_) => {
                        circuit_alive[idx] = false;
                        let mut sched = scheduler.lock().await;
                        for _ in 0..3 {
                            sched.mark_failure(idx);
                        }
                    }
                }
            }

            // 3. Split primary stream so BLOCK_DONE / ABORT feedback runs concurrently with symbol workers
            let mut stream_iter = streams.into_iter();
            let primary_stream = stream_iter
                .next()
                .ok_or_else(|| anyhow!("Missing primary Fountain stream"))?;
            let (mut primary_rd, primary_wr) = tokio::io::split(primary_stream);
            let mut writer_streams: Vec<Box<dyn AsyncWrite + Unpin + Send + 'a>> = Vec::with_capacity(num_circuits);
            writer_streams.push(Box::new(primary_wr));
            for aux in stream_iter {
                writer_streams.push(Box::new(aux));
            }

            // 4. Stream source blocks bounded (~2 MiB per block) using CircuitScheduler & immediate BLOCK_DONE cutoff
            let mut file = File::open(file_path).await?;
            let total_symbols = ((file_len + FOUNTAIN_SYMBOL_SIZE as u64 - 1) / FOUNTAIN_SYMBOL_SIZE as u64) as usize;
            let mut block_buf = vec![0u8; block_k * FOUNTAIN_SYMBOL_SIZE];
            let total_symbols_sent = Arc::new(AtomicU32::new(0));
            let progress_cb = Arc::new(progress_callback);
            let mut solved_symbols_so_far = 0usize;

            for sbn_idx in 0..num_blocks {
                let sbn = sbn_idx as u8;
                let start_sym = sbn_idx * block_k;
                let end_sym = (start_sym + block_k).min(total_symbols);
                let k_block = end_sym - start_sym;
                let start_byte = start_sym as u64 * FOUNTAIN_SYMBOL_SIZE as u64;
                let remaining_bytes = file_len.saturating_sub(start_byte);
                let block_byte_len = remaining_bytes.min((k_block * FOUNTAIN_SYMBOL_SIZE) as u64) as usize;

                file.seek(SeekFrom::Start(start_byte)).await?;
                file.read_exact(&mut block_buf[..block_byte_len]).await?;

                let mut source_symbols_vec = Vec::with_capacity(k_block);
                for i in 0..k_block {
                    let off = i * FOUNTAIN_SYMBOL_SIZE;
                    let end = (off + FOUNTAIN_SYMBOL_SIZE).min(block_byte_len);
                    let mut sym = vec![0u8; FOUNTAIN_SYMBOL_SIZE];
                    if end > off {
                        sym[..end - off].copy_from_slice(&block_buf[off..end]);
                    }
                    source_symbols_vec.push(sym);
                }

                let source_symbols = Arc::new(source_symbols_vec);
                let overhead = ((k_block * self.redundancy_pct as usize) / 100).max(16);
                let max_block_symbols = (k_block + overhead) as u32;
                let next_esi = Arc::new(AtomicU32::new(0));
                let block_done = Arc::new(AtomicBool::new(false));
                let block_start = Instant::now();
                let frame_wire_len = 33 + FOUNTAIN_SYMBOL_SIZE;

                let ack_fut = async {
                    loop {
                        match read_ack_frame(&mut primary_rd, &transfer_id, CHUNK_IDLE_TIMEOUT).await {
                            Ok((FRAME_TYPE_BLOCK_DONE, done_sbn)) if done_sbn == sbn as u32 => {
                                let rtt = block_start.elapsed();
                                let mut sched = scheduler.lock().await;
                                for cid in 0..num_circuits {
                                    let inflight = sched.circuits.get(cid).map(|c| c.bytes_in_flight).unwrap_or(0);
                                    if inflight > 0 {
                                        sched.record_ack(cid, inflight, rtt);
                                    }
                                }
                                block_done.store(true, Ordering::Release);
                                break Ok::<(), anyhow::Error>(());
                            }
                            Ok((FRAME_TYPE_TRANSFER_ABORT, _)) => {
                                block_done.store(true, Ordering::Release);
                                bail!("Recipient aborted Fountain transfer during block {sbn}");
                            }
                            Ok(_) => continue,
                            Err(e) => {
                                block_done.store(true, Ordering::Release);
                                return Err(e);
                            }
                        }
                    }
                };

                let mut worker_futs = Vec::with_capacity(num_circuits);
                for (cid, (writer, alive)) in writer_streams.iter_mut().zip(circuit_alive.iter_mut()).enumerate() {
                    let syms = Arc::clone(&source_symbols);
                    let next_esi_ref = Arc::clone(&next_esi);
                    let done_ref = Arc::clone(&block_done);
                    let sched_ref = Arc::clone(&scheduler);
                    let sent_counter = Arc::clone(&total_symbols_sent);
                    let p_cb = Arc::clone(&progress_cb);

                    worker_futs.push(async move {
                        if !*alive {
                            return;
                        }
                        loop {
                            if done_ref.load(Ordering::Acquire) {
                                break;
                            }
                            {
                                let mut sched = sched_ref.lock().await;
                                if !sched.can_dispatch(cid, frame_wire_len) {
                                    break;
                                }
                                sched.record_send(cid, frame_wire_len);
                            }

                            let esi_val = next_esi_ref.fetch_add(1, Ordering::AcqRel);
                            if esi_val >= max_block_symbols {
                                break;
                            }

                            let payload: Vec<u8> = if (esi_val as usize) < k_block {
                                syms[esi_val as usize].clone()
                            } else {
                                let mask = Self::get_repair_mask(&transfer_id, sbn, esi_val, k_block);
                                let mut rep = vec![0u8; FOUNTAIN_SYMBOL_SIZE];
                                for idx in 0..k_block {
                                    if mask[idx] {
                                        xor_in_place(&mut rep, &syms[idx]);
                                    }
                                }
                                rep
                            };

                            let tag = compute_symbol_auth_tag(&auth_key, &transfer_id, sbn, esi_val, &payload);
                            let write_res = tokio::time::timeout(
                                CHUNK_IDLE_TIMEOUT,
                                write_fountain_frame(writer, &transfer_id, sbn, esi_val, &payload, &tag),
                            )
                            .await;

                            match write_res {
                                Ok(Ok(_)) => {
                                    sent_counter.fetch_add(1, Ordering::Relaxed);
                                    if let Some(ref cb) = *p_cb {
                                        let current = (solved_symbols_so_far + ((esi_val + 1) as usize).min(k_block)) as u32;
                                        cb(TransferProgress {
                                            transfer_id,
                                            bytes_transferred: (current as u64 * FOUNTAIN_SYMBOL_SIZE as u64).min(file_len),
                                            total_bytes: file_len,
                                            current_chunk: current,
                                            total_chunks: total_symbols as u32,
                                            mode: TransferMode::Fountain,
                                            circuit_count: num_circuits,
                                            is_complete: false,
                                        });
                                    }
                                }
                                _ => {
                                    *alive = false;
                                    let mut sched = sched_ref.lock().await;
                                    for _ in 0..3 {
                                        sched.mark_failure(cid);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }

                let (ack_res, _) = tokio::join!(ack_fut, futures::future::join_all(worker_futs));
                ack_res?;
                solved_symbols_so_far += k_block;
                if let Some(ref cb) = *progress_cb {
                    cb(TransferProgress {
                        transfer_id,
                        bytes_transferred: (solved_symbols_so_far as u64 * FOUNTAIN_SYMBOL_SIZE as u64).min(file_len),
                        total_bytes: file_len,
                        current_chunk: solved_symbols_so_far as u32,
                        total_chunks: total_symbols as u32,
                        mode: TransferMode::Fountain,
                        circuit_count: circuit_alive.iter().filter(|&&a| a).count().max(1),
                        is_complete: sbn_idx + 1 == num_blocks,
                    });
                }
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
                total_chunks: total_symbols as u32,
                chunks_sent: total_symbols_sent.load(Ordering::Relaxed),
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

        manifest.sign(&sender.unmask_private_key(), "sender_pass").unwrap();
        assert!(!manifest.signature.is_empty());
        assert!(manifest.verify(Some(&sender.public_key)).is_ok());

        // Strict fail-closed policy: anonymous (None) self-signed manifests MUST be rejected
        assert!(manifest.verify(None).is_err());

        // Trusted contacts allowlist verification
        let untrusted = create_identity("untrusted_pass", "eve@hermes.test", "ecc").unwrap();
        assert!(manifest.verify_against_contacts(&[]).is_err());
        assert!(manifest.verify_against_contacts(&[untrusted.public_key.clone()]).is_err());
        assert!(manifest.verify_against_contacts(&[untrusted.public_key.clone(), sender.public_key.clone()]).is_ok());

        // Rejection when manifest has no sender_pubkey and expected_sender is None
        let mut missing_pk_manifest = manifest.clone();
        missing_pk_manifest.sender_pubkey = Vec::new();
        assert!(missing_pk_manifest.verify(None).is_err());
        assert!(missing_pk_manifest.verify_against_contacts(&[sender.public_key.clone()]).is_err());

        // Tamper test
        manifest.file_len += 1;
        assert!(manifest.verify(Some(&sender.public_key)).is_err());
    }

    fn auto_accept_gate() -> Option<TransferApprovalCallback> {
        Some(Box::new(|_| Box::pin(async { IncomingTransferDecision::Accept })))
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
                &sender.unmask_private_key(),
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
                auto_accept_gate(),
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
                &sender.unmask_private_key(),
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
                &sender.unmask_private_key(),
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
                auto_accept_gate(),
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

    #[tokio::test]
    async fn test_execute_recv_rejects_anonymous_and_untrusted_before_disk_io() {
        let temp_dir = std::env::temp_dir().join(format!("hermes_reject_anon_{}", hex::encode(&rand::random::<[u8; 4]>())));
        // Deliberately do NOT create dest_dir so we verify execute_recv creates ZERO dirs/files on rejection
        let dest_dir = temp_dir.join("never_created_dest");
        let sender = create_identity("sender_pass", "mallory@test.local", "ecc").unwrap();
        let other_contact = create_identity("alice_pass", "alice@test.local", "ecc").unwrap();

        let mut manifest = TransferManifest {
            transfer_id: [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04],
            filename: "malware.exe".to_string(),
            file_len: 1024,
            mime_type: "application/octet-stream".to_string(),
            mode: TransferMode::Standard,
            root_hash: [0x11; 32],
            chunk_size: STANDARD_CHUNK_SIZE as u32,
            total_chunks: 1,
            chunk_hashes: vec![[0x22; 32]],
            max_circuits: 1,
            sender_pubkey: sender.public_key.bytes.clone(),
            signature: Vec::new(),
        };
        manifest.sign(&sender.unmask_private_key(), "sender_pass").unwrap();

        // Case 1: expected_sender = None AND trusted_contacts = None -> MUST fail BEFORE disk allocation
        let (mut c1, mut s1) = tokio::io::duplex(8192);
        let m1 = manifest.clone();
        let send1 = tokio::spawn(async move {
            write_manifest_frame(&mut c1, &m1).await.unwrap();
            read_ack_frame(&mut c1, &m1.transfer_id, Duration::from_secs(2)).await.unwrap()
        });
        let res1 = StandardEngine::execute_recv(&mut s1, &dest_dir, None, None, auto_accept_gate(), None::<fn(TransferProgress)>).await;
        assert!(res1.is_err());
        let (ack1, _) = send1.await.unwrap();
        assert_eq!(ack1, FRAME_TYPE_TRANSFER_ABORT);
        assert!(!dest_dir.exists(), "Rejected anonymous transfer must never create target directory");

        // Case 2: trusted_contacts omits sender key -> MUST fail BEFORE disk allocation
        let (mut c2, mut s2) = tokio::io::duplex(8192);
        let m2 = manifest.clone();
        let send2 = tokio::spawn(async move {
            write_manifest_frame(&mut c2, &m2).await.unwrap();
            read_ack_frame(&mut c2, &m2.transfer_id, Duration::from_secs(2)).await.unwrap()
        });
        let res2 = StandardEngine::execute_recv(
            &mut s2,
            &dest_dir,
            None,
            Some(&[other_contact.public_key.clone()]),
            auto_accept_gate(),
            None::<fn(TransferProgress)>,
        )
        .await;
        assert!(res2.is_err());
        let (ack2, _) = send2.await.unwrap();
        assert_eq!(ack2, FRAME_TYPE_TRANSFER_ABORT);
        assert!(!dest_dir.exists(), "Untrusted peer transfer must never create target directory");

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_execute_recv_user_decline_aborts_before_disk_io() {
        let temp_dir = std::env::temp_dir().join(format!("hermes_decline_{}", hex::encode(&rand::random::<[u8; 4]>())));
        let dest_dir = temp_dir.join("declined_dest");
        let sender = create_identity("sender_pass", "alice@test.local", "ecc").unwrap();

        let mut manifest = TransferManifest {
            transfer_id: [0xaa, 0xbb, 0xcc, 0xdd, 0x05, 0x06, 0x07, 0x08],
            filename: "unwanted.iso".to_string(),
            file_len: 10 * 1024 * 1024,
            mime_type: "application/octet-stream".to_string(),
            mode: TransferMode::Standard,
            root_hash: [0x33; 32],
            chunk_size: STANDARD_CHUNK_SIZE as u32,
            total_chunks: 160,
            chunk_hashes: vec![[0x44; 32]; 160],
            max_circuits: 1,
            sender_pubkey: sender.public_key.bytes.clone(),
            signature: Vec::new(),
        };
        manifest.sign(&sender.unmask_private_key(), "sender_pass").unwrap();

        let (mut c, mut s) = tokio::io::duplex(32 * 1024);
        let m = manifest.clone();
        let send_task = tokio::spawn(async move {
            write_manifest_frame(&mut c, &m).await.unwrap();
            read_ack_frame(&mut c, &m.transfer_id, Duration::from_secs(2)).await.unwrap()
        });

        let decline_gate: Option<TransferApprovalCallback> = Some(Box::new(|_| {
            Box::pin(async { IncomingTransferDecision::Decline })
        }));
        let res = StandardEngine::execute_recv(
            &mut s,
            &dest_dir,
            Some(&sender.public_key),
            None,
            decline_gate,
            None::<fn(TransferProgress)>,
        )
        .await;
        assert!(res.is_err());
        let (ack, _) = send_task.await.unwrap();
        assert_eq!(ack, FRAME_TYPE_TRANSFER_ABORT);
        assert!(!dest_dir.exists(), "Declined transfer must not create destination dir or pre-allocate disk");

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[test]
    fn test_fountain_get_repair_mask_non_periodic_and_large_k_recovery() {
        let tid = [0x42u8; 8];
        // For k = 1024, masks MUST NOT repeat every 256 columns
        let mut diff_past_256 = false;
        for esi in 1024..1036 {
            let m1 = FountainEngine::get_repair_mask(&tid, 0, esi, 1024);
            let m2 = FountainEngine::get_repair_mask(&tid, 0, esi + 1, 1024);
            assert_eq!(m1.len(), 1024);
            assert_ne!(m1, m2, "Consecutive repair masks must differ");
            if m1[0..256] != m1[256..512] || m1[256..512] != m1[512..768] {
                diff_past_256 = true;
            }
        }
        assert!(diff_past_256, "Fountain repair mask collapsed into 256-column period");

        // Verify full-rank recovery with missing systematic symbols beyond index 256 for k = 1024 (>2 MB)
        let k = 1024usize;
        let sym_len = 64usize;
        let source: Vec<Vec<u8>> = (0..k)
            .map(|i| {
                let mut v = vec![(i & 0xFF) as u8; sym_len];
                v[0] = ((i >> 8) & 0xFF) as u8;
                v[1] = (i & 0xFF) as u8;
                v
            })
            .collect();

        let mut decoder = FountainDecoder::new(k, sym_len);
        // Drop every 3rd symbol across the entire 0..1024 range (including cols > 256)
        for esi in 0..k {
            if esi % 3 != 0 {
                assert!(decoder.ingest_symbol(&tid, 0, esi as u32, source[esi].clone()));
            }
        }
        assert!(!decoder.is_complete());

        let mut esi = k as u32;
        while !decoder.is_complete() && esi < (k as u32 + 700) {
            let mask = FountainEngine::get_repair_mask(&tid, 0, esi, k);
            let mut rep = vec![0u8; sym_len];
            for (idx, &bit) in mask.iter().enumerate() {
                if bit {
                    xor_in_place(&mut rep, &source[idx]);
                }
            }
            decoder.ingest_symbol(&tid, 0, esi, rep);
            esi += 1;
        }
        assert!(
            decoder.is_complete(),
            "Fountain decoder failed to recover k=1024 block (solved {}/{})",
            decoder.num_solved,
            k
        );
        let recovered = decoder.finish(k * sym_len).unwrap();
        let expected: Vec<u8> = source.into_iter().flatten().collect();
        assert_eq!(recovered, expected);
    }

    #[tokio::test]
    async fn test_turbo_and_fountain_parallel_hub_with_dropped_circuit() {
        let temp_dir = std::env::temp_dir().join(format!("hermes_hub_parallel_{}", hex::encode(&rand::random::<[u8; 4]>())));
        let source_dir = temp_dir.join("src");
        let dest_dir = temp_dir.join("dst");
        tokio::fs::create_dir_all(&source_dir).await.unwrap();

        // 400 KiB incompressible-pattern test file (> 200 symbols across multiple chunks)
        let mut payload = Vec::with_capacity(400 * 1024);
        for i in 0..(400 * 1024) {
            payload.push(((i * 31 + (i >> 9)) & 0xFF) as u8);
        }
        let source_file = source_dir.join("fountain_multi.bin");
        tokio::fs::write(&source_file, &payload).await.unwrap();

        let sender = create_identity("sender_pass", "alice@hub.test", "ecc").unwrap();
        let hub = Arc::new(IncomingParallelTransferHub::new());

        // 1. Test TurboEngine::execute_recv_parallel + IncomingParallelTransferHub
        {
            let turbo_tid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
            let (mut c0, s0) = tokio::io::duplex(64 * 1024);
            let (mut c1, s1) = tokio::io::duplex(64 * 1024);

            let recv_hub = Arc::clone(&hub);
            let dst = dest_dir.join("turbo");
            let trusted = vec![sender.public_key.clone()];
            let recv_primary = tokio::spawn(async move {
                receive_incoming_transfer_with_hub(
                    s0,
                    &dst,
                    None,
                    Some(&trusted),
                    auto_accept_gate(),
                    None::<fn(TransferProgress)>,
                    Some(recv_hub.as_ref()),
                )
                .await
            });
            let join_hub = Arc::clone(&hub);
            let recv_aux = tokio::spawn(async move {
                receive_circuit_join_stream(s1, join_hub.as_ref()).await
            });

            let turbo = TurboEngine::new(2);
            let stats = turbo
                .send_file_parallel(
                    vec![&mut c0, &mut c1],
                    &source_file,
                    turbo_tid,
                    &sender.unmask_private_key(),
                    Some(&sender.public_key),
                    "sender_pass",
                    None::<fn(TransferProgress)>,
                )
                .await
                .unwrap();
            assert_eq!(stats.total_bytes, payload.len() as u64);

            recv_aux.await.unwrap().unwrap();
            let (_m, path, _rstats) = recv_primary.await.unwrap().unwrap();
            assert_eq!(tokio::fs::read(&path).await.unwrap(), payload);
        }

        // 2. Test FountainEngine::send_file_parallel <-> execute_recv_parallel with 3 circuits where 1 aux circuit drops mid-flight
        {
            let fountain_tid = [0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98];
            let (mut c0, s0) = tokio::io::duplex(64 * 1024);
            let (mut c1, s1) = tokio::io::duplex(64 * 1024);

            let recv_hub = Arc::clone(&hub);
            let dst = dest_dir.join("fountain");
            let trusted = vec![sender.public_key.clone()];
            let recv_primary = tokio::spawn(async move {
                receive_incoming_transfer_with_hub(
                    s0,
                    &dst,
                    None,
                    Some(&trusted),
                    auto_accept_gate(),
                    None::<fn(TransferProgress)>,
                    Some(recv_hub.as_ref()),
                )
                .await
            });
            let h1 = Arc::clone(&hub);
            let j1 = tokio::spawn(async move { receive_circuit_join_stream(s1, h1.as_ref()).await });

            // Simulate aux circuit 2 accepting join, forwarding a few KB, then abruptly dropping mid-transfer
            let (mut c2, mut s2) = tokio::io::duplex(64 * 1024);
            let (mut bridge_client, bridge_server) = tokio::io::duplex(64 * 1024);
            let h2 = Arc::clone(&hub);
            let j2 = tokio::spawn(async move {
                let _ = receive_circuit_join_stream(bridge_server, h2.as_ref()).await;
            });
            let drop_task = tokio::spawn(async move {
                let mut buf_up = [0u8; 4096];
                let mut buf_dn = [0u8; 4096];
                let mut forwarded = 0usize;
                while forwarded < 4096 {
                    tokio::select! {
                        r = s2.read(&mut buf_up) => {
                            match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if bridge_client.write_all(&buf_up[..n]).await.is_err() {
                                        break;
                                    }
                                    forwarded += n;
                                }
                            }
                        }
                        r = bridge_client.read(&mut buf_dn) => {
                            match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if s2.write_all(&buf_dn[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                // Drops s2 -> sender's circuit 2 hits BrokenPipe mid-stream; circuits 0 & 1 complete the block
            });

            let fountain = FountainEngine::new(3);
            let stats = fountain
                .send_file_parallel(
                    vec![&mut c0, &mut c1, &mut c2],
                    &source_file,
                    fountain_tid,
                    &sender.unmask_private_key(),
                    Some(&sender.public_key),
                    "sender_pass",
                    None::<fn(TransferProgress)>,
                )
                .await
                .unwrap();
            assert_eq!(stats.total_bytes, payload.len() as u64);

            let _ = drop_task.await;
            let _ = j1.await;
            let _ = j2.await;
            let (_m, path, _rstats) = recv_primary.await.unwrap().unwrap();
            assert_eq!(tokio::fs::read(&path).await.unwrap(), payload);
        }

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }
}
