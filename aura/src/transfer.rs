use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, SeekFrom};

use crate::{constant_time_eq, sign_message, verify_message, PrivateKey, PublicKey};

/// Hermes Chunked Transfer Protocol Frame Magic (`HCTP`).
pub const CTP_FRAME_MAGIC: [u8; 4] = *b"HCTP";

/// Hermes Transfer Manifest Magic (`HCMF`).
pub const CTP_MANIFEST_MAGIC: [u8; 4] = *b"HCMF";

/// Frame Types:
pub const FRAME_TYPE_MANIFEST: u8 = 0x10;
pub const FRAME_TYPE_MANIFEST_ACK: u8 = 0x11;
pub const FRAME_TYPE_DATA_CHUNK: u8 = 0x20;
pub const FRAME_TYPE_CHUNK_ACK: u8 = 0x21;
pub const FRAME_TYPE_CHUNK_NEED: u8 = 0x22;
pub const FRAME_TYPE_TRANSFER_DONE: u8 = 0x30;
pub const FRAME_TYPE_TRANSFER_ABORT: u8 = 0x31;

/// Standard Chunk Size: 64 KiB (65,536 bytes).
/// Fits well within Tor's 500-cell stream window (~132 cells) and enables Stop-and-Wait pacing.
pub const STANDARD_CHUNK_SIZE: usize = 65536;

/// Reserved Symbol Size for Fountain Mode: 1960 bytes (aligns to 4 Tor cells = 1992 bytes).
pub const FOUNTAIN_SYMBOL_SIZE: usize = 1960;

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
    /// Deterministically serializes the manifest contents into a signature preimage.
    pub fn compute_preimage(&self) -> Vec<u8> {
        let mut preimage = Vec::with_capacity(128 + self.chunk_hashes.len() * 32);
        preimage.extend_from_slice(&self.transfer_id);
        preimage.extend_from_slice(self.filename.as_bytes());
        preimage.extend_from_slice(&self.file_len.to_be_bytes());
        preimage.extend_from_slice(self.mime_type.as_bytes());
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
    pub fn verify(&self, expected_sender: Option<&PublicKey>) -> Result<()> {
        let pubkey = if let Some(p) = expected_sender {
            p
        } else {
            &PublicKey {
                bytes: self.sender_pubkey.clone(),
            }
        };

        if self.signature.is_empty() {
            bail!("Transfer manifest missing cryptographic signature");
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
        .filter(|c| c.is_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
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

    if header[0..4] != CTP_MANIFEST_MAGIC {
        bail!("Invalid manifest magic: expected HCMF, got {:?}", &header[0..4]);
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

/// Unified Trait for all Hermes Transfer Engines (Standard, Turbo, Fountain).
pub trait TransferEngine: Send + Sync {
    /// Returns the active transfer mode for this engine.
    fn mode(&self) -> TransferMode;

    /// Sends a file sequentially or in parallel over the provided stream.
    fn send_file<'a, S, P>(
        &'a self,
        stream: &'a mut S,
        file_path: &'a Path,
        transfer_id: [u8; 8],
        signing_privkey: &'a PrivateKey,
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
        let mut file = File::open(file_path).await
            .with_context(|| format!("Failed opening file for CTP analysis: {}", file_path.display()))?;
        let file_len = file.metadata().await?.len();

        let mut chunk_hashes = Vec::new();
        let mut whole_hasher = Sha3_256::new();
        let mut buffer = vec![0u8; chunk_size];

        loop {
            let n = file.read(&mut buffer).await?;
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
        passphrase: &'a str,
        progress_callback: Option<P>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TransferStats>> + Send + 'a>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
        P: Fn(TransferProgress) + Send + Sync + 'static,
    {
        Box::pin(async move {
            let start_time = Instant::now();
            let raw_name = file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("transfer.bin");
            let filename = sanitize_filename(raw_name);

            let (file_len, chunk_hashes, root_hash) = Self::analyze_file(file_path, self.chunk_size).await?;
            let total_chunks = chunk_hashes.len() as u32;

            // 1. Build and sign Manifest
            let mut manifest = TransferManifest {
                transfer_id,
                filename: filename.clone(),
                file_len,
                mime_type: "application/octet-stream".to_string(),
                mode: TransferMode::Standard,
                root_hash,
                chunk_size: self.chunk_size as u32,
                total_chunks,
                chunk_hashes: chunk_hashes.clone(),
                max_circuits: 1,
                sender_pubkey: Vec::new(),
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
            let mut buffer = vec![0u8; self.chunk_size];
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
                    let _ = write_ack_frame(stream, FRAME_TYPE_TRANSFER_ABORT, &transfer_id, chunk_idx).await;
                    bail!("Failed receiving ACK for chunk {chunk_idx} after {MAX_CHUNK_RETRIES} attempts");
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

                // Write verified chunk directly to pre-allocated disk offset
                let offset = chunk_idx as u64 * manifest.chunk_size as u64;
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
            let mut check_file = File::open(&tmp_path).await?;
            let mut whole_hasher = Sha3_256::new();
            let mut check_buf = vec![0u8; manifest.chunk_size as usize];

            loop {
                let n = check_file.read(&mut check_buf).await?;
                if n == 0 {
                    break;
                }
                whole_hasher.update(&check_buf[..n]);
            }
            let mut computed_root = [0u8; 32];
            computed_root.copy_from_slice(&whole_hasher.finalize());

            if !constant_time_eq(&computed_root, &manifest.root_hash) {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                bail!("Whole-file integrity verification failed! Manifest root mismatch.");
            }

            // 7. Atomic Commit: Rename .tmp to final path
            tokio::fs::rename(&tmp_path, &final_path).await
                .with_context(|| format!("Failed committing {} to {}", tmp_path.display(), final_path.display()))?;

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

            Ok((manifest, final_path, stats))
        })
    }
}

/// Factory function to retrieve the appropriate transfer engine.
pub fn get_transfer_engine(mode: TransferMode) -> Box<dyn TransferEngine> {
    match mode {
        TransferMode::Standard => Box::new(StandardEngine::new()),
        TransferMode::Turbo => Box::new(StandardEngine::new()), // Fallback to Standard until Turbo parallel pool lands
        TransferMode::Fountain => Box::new(StandardEngine::new()), // Fallback to Standard until Fountain RaptorQ lands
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

        let engine = StandardEngine::new();
        let transfer_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        let send_fut = async {
            let engine = StandardEngine::new();
            engine.send_file(
                &mut client_stream,
                &source_file,
                transfer_id,
                &sender.private_key,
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
}
