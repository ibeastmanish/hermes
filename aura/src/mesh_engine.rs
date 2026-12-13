use anyhow::{Context, Result, anyhow, bail};
use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath, PtTransportName, Reconfigure};
use arti_client::{TorClient, TorClientConfig};
use futures::StreamExt;
use rand::RngCore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tor_netdir::Timeliness;
use tor_rtcompat::PreferredRuntime;

use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::ReadBuf;
use crate::session::{
    verify_noise_static_key, EstablishedSession, FragmentAssembler, MurmurConfig, MurmurEngine,
    NoiseResponderPeer, NoiseStaticKeypair, FRAME_TYPE_CLOSE, FRAME_TYPE_COVER, FRAME_TYPE_DATA,
    FRAME_TYPE_PING, NOISE_HANDSHAKE_MAGIC,
};
use crate::transfer::{
    receive_circuit_join_stream, receive_incoming_transfer_with_hub, IncomingParallelTransferHub,
    IncomingTransferDecision, TransferApprovalCallback, TransferManifest, TransferProgress,
    TransferStats, CTP_FRAME_MAGIC, CTP_MANIFEST_MAGIC,
};

/// Magic identifier for padded Hermes wire frames ("HPAD").
pub const PADDING_MAGIC: [u8; 4] = *b"HPAD";

/// A stream wrapper that prepends a fixed byte prefix before delegating to the underlying stream.
pub struct PrefixedStream<S> {
    prefix: [u8; 4],
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: [u8; 4], inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < 4 {
            let available = 4 - self.offset;
            let to_copy = available.min(buf.remaining());
            buf.put_slice(&self.prefix[self.offset..self.offset + to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Incoming transfer event emitted across the multiplexer.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum IncomingTransferEvent {
    Request {
        manifest: crate::transfer::TransferManifest,
    },
    Progress(TransferProgress),
    Received {
        manifest: TransferManifest,
        path: PathBuf,
        stats: TransferStats,
    },
    Error(String),
}

/// Authenticated local OpenPGP + Noise credentials installed when an identity is unlocked.
/// Sensitive OpenPGP key material and passphrase are held masked in RAM via `MaskedMemory`.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct NoiseNodeIdentity {
    pgp_privkey_masked: crate::MaskedMemory,
    #[zeroize(skip)]
    pub pgp_pubkey: crate::PublicKey,
    passphrase_masked: crate::MaskedMemory,
    #[zeroize(skip)]
    pub pgp_fingerprint: [u8; 32],
    pub precomputed_auth: Vec<u8>,
}

impl NoiseNodeIdentity {
    /// Constructs a masked `NoiseNodeIdentity` without leaving plaintext secret material at rest in fields.
    pub fn new(
        mut pgp_privkey: crate::PrivateKey,
        pgp_pubkey: crate::PublicKey,
        passphrase: &str,
        pgp_fingerprint: [u8; 32],
        precomputed_auth: Vec<u8>,
    ) -> Self {
        let pgp_privkey_masked = crate::MaskedMemory::new(&pgp_privkey.bytes);
        zeroize::Zeroize::zeroize(&mut pgp_privkey);
        let passphrase_masked = crate::MaskedMemory::new(passphrase.as_bytes());
        Self {
            pgp_privkey_masked,
            pgp_pubkey,
            passphrase_masked,
            pgp_fingerprint,
            precomputed_auth,
        }
    }

    pub fn unmask_pgp_privkey(&self) -> zeroize::Zeroizing<crate::PrivateKey> {
        let mut raw = self.pgp_privkey_masked.unmask();
        let moved = std::mem::take(&mut *raw);
        zeroize::Zeroizing::new(crate::PrivateKey { bytes: moved })
    }

    pub fn unmask_passphrase(&self) -> zeroize::Zeroizing<String> {
        let mut raw = self.passphrase_masked.unmask();
        let moved = std::mem::take(&mut *raw);
        let s = String::from_utf8(moved).unwrap_or_default();
        zeroize::Zeroizing::new(s)
    }
}

/// Shared runtime services passed into every accepted Tor hidden-service stream.
#[derive(Clone)]
pub struct MultiplexContext {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub transfer_tx: mpsc::Sender<IncomingTransferEvent>,
    pub download_dir: Arc<Mutex<PathBuf>>,
    pub bytes_recv: Arc<AtomicU64>,
    pub bytes_sent: Arc<AtomicU64>,
    pub authorized_contacts: Arc<tokio::sync::RwLock<Vec<crate::PublicKey>>>,
    pub pending_approvals: Arc<
        Mutex<
            HashMap<
                [u8; 8],
                tokio::sync::oneshot::Sender<IncomingTransferDecision>,
            >,
        >,
    >,
    pub transfer_hub: Arc<IncomingParallelTransferHub>,
    pub noise_static_key: NoiseStaticKeypair,
    pub noise_identity: Arc<tokio::sync::RwLock<Option<NoiseNodeIdentity>>>,
    pub murmur: Arc<MurmurEngine>,
    pub noise_sessions: Arc<tokio::sync::Mutex<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>>,
}

/// Drives an authenticated bidirectional Noise transport session (`Trusted` contact) with
/// cancellation-safe raw frame reads, asynchronous writes, and background Murmur cover frames.
async fn drive_established_noise_session<S>(
    stream: S,
    session: EstablishedSession,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    murmur: Arc<MurmurEngine>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let session_arc = Arc::new(tokio::sync::Mutex::new(session));

    let sess_rd = Arc::clone(&session_arc);
    let bytes_recv_rd = Arc::clone(&bytes_recv);
    let murmur_rd = Arc::clone(&murmur);
    let reader_fut = async move {
        let mut assembler = FragmentAssembler::default();
        loop {
            let raw = match crate::session::read_raw_noise_wire_frame(
                &mut rd,
                Duration::from_secs(180),
                None,
            )
            .await
            {
                Ok(Some(r)) => r,
                Ok(None) | Err(_) => break,
            };

            let processed = {
                let mut guard = sess_rd.lock().await;
                assembler.process_raw_frame(&mut guard, raw)
            };
            let Ok(Some(frame)) = processed else {
                continue;
            };

            if murmur_rd.handle_incoming_frame(&frame) {
                bytes_recv_rd.fetch_add(frame.wire_bytes as u64, Ordering::Relaxed);
                continue;
            }
            match frame.frame_type {
                FRAME_TYPE_DATA => {
                    bytes_recv_rd.fetch_add(frame.wire_bytes as u64, Ordering::Relaxed);
                    if inbound_tx.send(frame.payload).await.is_err() {
                        break;
                    }
                }
                FRAME_TYPE_CLOSE => break,
                FRAME_TYPE_PING => {}
                _ => {}
            }
        }
    };

    let sess_wr = Arc::clone(&session_arc);
    let bytes_sent_wr = Arc::clone(&bytes_sent);
    let murmur_wr = Arc::clone(&murmur);
    let writer_fut = async move {
        let murmur_enabled = murmur_wr.config.enabled;
        let mut next_cover = if murmur_enabled {
            Box::pin(tokio::time::sleep(murmur_wr.next_interval()))
        } else {
            Box::pin(tokio::time::sleep(Duration::from_secs(86400 * 365)))
        };
        loop {
            enum OutOp {
                Data(Vec<u8>),
                Cover,
                Closed,
            }
            let op = tokio::select! {
                maybe_msg = outbound_rx.recv() => {
                    match maybe_msg {
                        Some(msg) => OutOp::Data(msg),
                        None => OutOp::Closed,
                    }
                }
                _ = &mut next_cover, if murmur_enabled => OutOp::Cover,
            };
            match op {
                OutOp::Closed => break,
                OutOp::Data(msg) => {
                    let wire = {
                        let mut guard = sess_wr.lock().await;
                        guard.encode_frame_wire(FRAME_TYPE_DATA, &msg)
                    };
                    let Ok(bytes) = wire else { break };
                    if wr.write_all(&bytes).await.is_err() || wr.flush().await.is_err() {
                        break;
                    }
                    bytes_sent_wr.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                }
                OutOp::Cover => {
                    next_cover
                        .as_mut()
                        .reset(tokio::time::Instant::now() + murmur_wr.next_interval());
                    let dummy = murmur_wr.generate_dummy_payload();
                    let wire = {
                        let mut guard = sess_wr.lock().await;
                        guard.encode_frame_wire(FRAME_TYPE_COVER, &dummy)
                    };
                    let Ok(bytes) = wire else { break };
                    if wr.write_all(&bytes).await.is_err() || wr.flush().await.is_err() {
                        break;
                    }
                    bytes_sent_wr.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    murmur_wr.metrics.lock().unwrap().record_sent(bytes.len(), now_ms);
                }
            }
        }
    };

    tokio::select! {
        _ = reader_fut => {},
        _ = writer_fut => {},
    }
}

/// Inspects the first 4 bytes of an incoming stream and routes between padded chat (`HPAD`),
/// Noise_XX transport/onboarding (`HN01`), transfer manifests (`HCMF`), and parallel circuit joins (`HCTP`).
pub async fn handle_multiplexed_stream<S>(
    stream: S,
    tx: &mpsc::Sender<Vec<u8>>,
    transfer_tx: &mpsc::Sender<IncomingTransferEvent>,
    download_dir: &Path,
    bytes_recv: &Arc<AtomicU64>,
    authorized_contacts: &Arc<tokio::sync::RwLock<Vec<crate::PublicKey>>>,
    pending_approvals: &Arc<Mutex<HashMap<[u8; 8], tokio::sync::oneshot::Sender<IncomingTransferDecision>>>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Ok(noise_static_key) = NoiseStaticKeypair::generate() else {
        return;
    };
    let ctx = MultiplexContext {
        tx: tx.clone(),
        transfer_tx: transfer_tx.clone(),
        download_dir: Arc::new(Mutex::new(download_dir.to_path_buf())),
        bytes_recv: Arc::clone(bytes_recv),
        bytes_sent: Arc::new(AtomicU64::new(0)),
        authorized_contacts: Arc::clone(authorized_contacts),
        pending_approvals: Arc::clone(pending_approvals),
        transfer_hub: Arc::new(IncomingParallelTransferHub::new()),
        noise_static_key,
        noise_identity: Arc::new(tokio::sync::RwLock::new(None)),
        murmur: Arc::new(MurmurEngine::new(MurmurConfig::default())),
        noise_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    };
    handle_multiplexed_stream_with_ctx(stream, &ctx).await;
}

/// Full-featured incoming stream dispatcher wired to TorMeshNode's Noise responder, Murmur engine, and TransferHub.
pub async fn handle_multiplexed_stream_with_ctx<S>(
    mut stream: S,
    ctx: &MultiplexContext,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut magic = [0u8; 4];
    let Ok(Ok(_)) = tokio::time::timeout(HEADER_READ_TIMEOUT, stream.read_exact(&mut magic)).await else {
        return;
    };
    let mut prefixed = PrefixedStream::new(magic, stream);

    if magic == PADDING_MAGIC {
        if let Ok((payload, wire_bytes)) = read_framed_message(&mut prefixed).await {
            ctx.bytes_recv.fetch_add(wire_bytes as u64, Ordering::Relaxed);
            let _ = ctx.tx.send(payload).await;
        }
    } else if magic == CTP_FRAME_MAGIC {
        if let Err(e) = receive_circuit_join_stream(prefixed, &ctx.transfer_hub).await {
            let _ = ctx.transfer_tx.send(IncomingTransferEvent::Error(e.to_string())).await;
        }
    } else if magic == CTP_MANIFEST_MAGIC {
        let contacts_snapshot = ctx.authorized_contacts.read().await.clone();
        if contacts_snapshot.is_empty() {
            let _ = ctx
                .transfer_tx
                .send(IncomingTransferEvent::Error(
                    "Rejected incoming file transfer: no verified contacts registered".to_string(),
                ))
                .await;
            return;
        }

        let req_tx = ctx.transfer_tx.clone();
        let approvals = Arc::clone(&ctx.pending_approvals);
        let gate: TransferApprovalCallback = Box::new(move |manifest: &TransferManifest| {
            let manifest_clone = manifest.clone();
            let tid = manifest.transfer_id;
            let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
            {
                let mut map = approvals.lock().unwrap();
                map.insert(tid, resp_tx);
            }
            Box::pin(async move {
                if req_tx
                    .send(IncomingTransferEvent::Request { manifest: manifest_clone })
                    .await
                    .is_err()
                {
                    approvals.lock().unwrap().remove(&tid);
                    return IncomingTransferDecision::Decline;
                }
                let decision = match tokio::time::timeout(
                    crate::transfer::MANIFEST_APPROVAL_TIMEOUT,
                    resp_rx,
                )
                .await
                {
                    Ok(Ok(d)) => d,
                    _ => IncomingTransferDecision::Decline,
                };
                approvals.lock().unwrap().remove(&tid);
                decision
            })
        });

        let progress_tx = ctx.transfer_tx.clone();
        let cb = move |p: TransferProgress| {
            let _ = progress_tx.try_send(IncomingTransferEvent::Progress(p));
        };
        let target_dir = ctx.download_dir.lock().unwrap().clone();
        match receive_incoming_transfer_with_hub(
            prefixed,
            &target_dir,
            None,
            Some(&contacts_snapshot),
            Some(gate),
            Some(cb),
            Some(&ctx.transfer_hub),
        )
        .await
        {
            Ok((manifest, path, stats)) => {
                ctx.bytes_recv.fetch_add(stats.total_bytes, Ordering::Relaxed);
                let _ = ctx
                    .transfer_tx
                    .send(IncomingTransferEvent::Received { manifest, path, stats })
                    .await;
            }
            Err(e) => {
                let _ = ctx.transfer_tx.send(IncomingTransferEvent::Error(e.to_string())).await;
            }
        }
    } else if magic == NOISE_HANDSHAKE_MAGIC {
        let Some(node_id) = ctx.noise_identity.read().await.clone() else {
            return;
        };
        let contacts = ctx.authorized_contacts.read().await.clone();
        let node_priv = node_id.unmask_pgp_privkey();
        let node_pass = node_id.unmask_passphrase();
        let Ok((peer_trust, mut session)) = crate::session::handshake_as_responder_for_node(
            &mut prefixed,
            &ctx.noise_static_key,
            &node_priv,
            &node_pass,
            &node_id.pgp_fingerprint,
            Some(&node_id.precomputed_auth),
            &contacts,
        )
        .await
        else {
            return;
        };

        match peer_trust {
            NoiseResponderPeer::Trusted(verified_peer) => {
                let peer_fp = verified_peer.pgp_fingerprint;
                let (out_tx, out_rx) = mpsc::channel(64);
                {
                    ctx.noise_sessions.lock().await.insert(peer_fp, out_tx);
                }
                drive_established_noise_session(
                    prefixed,
                    session,
                    ctx.tx.clone(),
                    out_rx,
                    Arc::clone(&ctx.bytes_sent),
                    Arc::clone(&ctx.bytes_recv),
                    Arc::clone(&ctx.murmur),
                )
                .await;
                ctx.noise_sessions.lock().await.remove(&peer_fp);
            }
            NoiseResponderPeer::Onboarding {
                raw_auth,
                noise_static_pub,
            } => {
                // Unknown peer: strictly permit a single self-authenticated `connect_request` payload.
                let Ok(Ok(Some(frame))) = tokio::time::timeout(
                    Duration::from_secs(20),
                    session.read_frame(&mut prefixed, Duration::from_secs(15)),
                )
                .await
                else {
                    return;
                };
                if frame.frame_type != FRAME_TYPE_DATA {
                    return;
                }
                ctx.bytes_recv.fetch_add(frame.wire_bytes as u64, Ordering::Relaxed);

                let local_pubkey = node_id.pgp_pubkey.clone();
                let payload_bytes = frame.payload;
                let rewrapped = tokio::task::spawn_blocking(move || -> Option<Vec<u8>> {
                    let val: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
                    if val.get("type").and_then(|v| v.as_str()) != Some("connect_request") {
                        return None;
                    }
                    let pub_hex = val.get("pubHex").and_then(|v| v.as_str())?;
                    let pub_bytes = hex::decode(pub_hex.trim()).ok()?;
                    let sender_pk = crate::PublicKey { bytes: pub_bytes };
                    let actual_fp = crate::public_key_fingerprint(&sender_pk).ok()?;
                    if !crate::constant_time_eq(&actual_fp, &raw_auth.pgp_fingerprint) {
                        return None;
                    }
                    if !verify_noise_static_key(&noise_static_pub, &raw_auth.signature, &sender_pk).unwrap_or(false) {
                        return None;
                    }
                    crate::encrypt_message(&payload_bytes, &[local_pubkey]).ok()
                })
                .await
                .ok()
                .flatten();

                if let Some(encrypted_for_ui) = rewrapped {
                    let _ = ctx.tx.send(encrypted_for_ui).await;
                }
                let _ = session.write_frame(&mut prefixed, FRAME_TYPE_CLOSE, &[]).await;
            }
        }
    }
}

/// Fixed cell payload data capacity in a standard 514-byte Tor wire cell
/// (14B link header + 500B cell payload, minus 2B RELAY command remainder = 498B relay data per cell).
pub const TOR_CELL_DATA_LEN: usize = 498;

/// Calculate the discrete padded wire size for a given payload size to defeat traffic analysis.
/// Calibrated to exact multiples of 498 bytes (Tor cell payload data capacity):
/// 498 B (1 cell), 996 B (2 cells), 1992 B (4 cells), 3984 B (8 cells),
/// 7968 B (16 cells), 15936 B (32 cells), 31872 B (64 cells), 63744 B (128 cells),
/// 127488 B (256 cells), 254976 B (512 cells), etc.
pub fn calculate_padded_size(payload_len: usize) -> usize {
    const CELL: usize = TOR_CELL_DATA_LEN;
    if payload_len <= CELL {
        CELL
    } else if payload_len <= 2 * CELL {
        2 * CELL
    } else if payload_len <= 4 * CELL {
        4 * CELL
    } else if payload_len <= 8 * CELL {
        8 * CELL
    } else if payload_len <= 16 * CELL {
        16 * CELL
    } else if payload_len <= 32 * CELL {
        32 * CELL
    } else if payload_len <= 64 * CELL {
        64 * CELL
    } else if payload_len <= 128 * CELL {
        128 * CELL
    } else if payload_len <= 256 * CELL {
        256 * CELL
    } else if payload_len <= 512 * CELL {
        512 * CELL
    } else {
        // Round up to next 512-cell (254,976 byte) bucket
        let bucket = 512 * CELL;
        ((payload_len + bucket - 1) / bucket) * bucket
    }
}

/// Port peers connect to on each other's onion service.
const PEER_PORT: u16 = 80;
/// Largest chat message we accept or send (256 KiB, matching Wire Protocol spec & Slowloris DoS bounds).
pub const MAX_CHAT_MESSAGE_BYTES: usize = 256 * 1024;
/// Deprecated alias for `MAX_CHAT_MESSAGE_BYTES`, preserved for backwards compatibility.
pub const MAX_MESSAGE_BYTES: usize = MAX_CHAT_MESSAGE_BYTES;
/// Read chunk size (8 KiB) to prevent unbounded memory pre-allocation.
pub const READ_CHUNK_SIZE: usize = 8 * 1024;
/// Timeout for reading any single chunk from an incoming stream (30s).
pub const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Header read timeout (5s) to mitigate slowloris listener permit starvation.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent incoming streams processed simultaneously.
pub const MAX_CONCURRENT_STREAMS: usize = 128;
/// How long to wait for a peer's onion service (descriptor lookup + rendezvous).
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
/// Resolved through Tor to prove a full circuit works (see `check_circuits`).
const CIRCUIT_CHECK_HOST: &str = "www.torproject.org";
/// How long lyrebird may take to report its SOCKS ports.
const PT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Tor Browser's built-in bridges, copied from `tor/pluggable_transports/pt_config.json` in the
/// Tor Expert Bundle that `pgp-ui/scripts/fetch-sidecars.mjs` pins (update both together).
/// They are used when bridges.torproject.org is unreachable, which is common on the networks
/// that need bridges in the first place. Tor Browser's meek line is left out: it has no RSA
/// fingerprint, and Arti requires one.
const BUILTIN_OBFS4: &[&str] = &[
    "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
    "obfs4 209.148.46.65:443 74FAD13168806246602538555B5521A0383A1875 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0",
    "obfs4 146.57.248.225:22 10A6CD36A537FCE513A322361547444B393989F0 cert=K1gDtDAIcUfeLqbstggjIw2rtgIKqdIhUlHp82XRqNSq/mtAjp1BIC9vHKJ2FAEpGssTPw iat-mode=0",
    "obfs4 45.145.95.6:27015 C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C cert=TD7PbUO0/0k6xYHMPW3vJxICfkMZNdkRrb63Zhl5j9dW3iRGiCx0A7mPhe5T2EDzQ35+Zw iat-mode=0",
    "obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2uplIpLQ0q9+0qMFrK5pkaYRDOe460LL9WHBvatgkuRr/SL31wBOEupaMMJ6koRE6Ld0ew iat-mode=0",
    "obfs4 212.83.43.95:443 BFE712113A72899AD685764B211FACD30FF52C31 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=1",
    "obfs4 212.83.43.74:443 39562501228A4D5E27FCA4C0C81A01EE23AE3EE4 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=1",
];
const BUILTIN_SNOWFLAKE: &[&str] = &[
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
];

/// The bridges shipped with Hermes for `transport` ("obfs4" or "snowflake").
pub fn builtin_bridges(transport: &str) -> Option<Vec<String>> {
    let lines = match transport {
        "obfs4" => BUILTIN_OBFS4,
        "snowflake" => BUILTIN_SNOWFLAKE,
        _ => return None,
    };
    Some(lines.iter().map(|l| l.to_string()).collect())
}

/// Directories searched for the `lyrebird` pluggable-transport binary, in priority order.
/// Hermes ships lyrebird (obfs4, meek_lite, webtunnel, snowflake) as a Tauri sidecar, which the
/// bundler places next to the app executable. Release builds use only that copy, so nothing on the
/// user's PATH can stand in for it; debug builds also look where Tor Browser or Homebrew put one.
fn pt_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(exe_dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)) {
        dirs.push(exe_dir.clone());
        dirs.push(exe_dir.join("../../../pgp-ui/src-tauri/binaries"));
        dirs.push(exe_dir.join("../../pgp-ui/src-tauri/binaries"));
        dirs.push(exe_dir.join("../src-tauri/binaries"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.clone());
        dirs.push(cwd.join("binaries"));
        dirs.push(cwd.join("src-tauri").join("binaries"));
        dirs.push(cwd.join("pgp-ui").join("src-tauri").join("binaries"));
        dirs.push(cwd.join("..").join("pgp-software").join("pgp-ui").join("src-tauri").join("binaries"));
        dirs.push(cwd.join("target").join("debug"));
        dirs.push(cwd.join("target").join("release"));
    }
    if cfg!(debug_assertions) {
        dirs.push(PathBuf::from("src-tauri/binaries"));
        dirs.push(PathBuf::from("pgp-ui/src-tauri/binaries"));
        dirs.push(PathBuf::from("../src-tauri/binaries"));
        dirs.push(PathBuf::from("../../pgp-ui/src-tauri/binaries"));
        const TOR_BROWSER_PT: &str = "Tor Browser.app/Contents/MacOS/Tor/PluggableTransports";
        dirs.push(PathBuf::from("/Applications").join(TOR_BROWSER_PT));
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join("Applications").join(TOR_BROWSER_PT));
        }
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
        if let Some(path) = std::env::var_os("PATH") {
            dirs.extend(std::env::split_paths(&path));
        }
    }
    dirs
}

fn find_lyrebird() -> Result<PathBuf> {
    let base_name = format!("lyrebird{}", std::env::consts::EXE_SUFFIX);
    let mut names = vec![
        base_name,
        format!("lyrebird-{}{}", std::env::consts::ARCH, std::env::consts::EXE_SUFFIX),
    ];
    #[cfg(target_os = "macos")]
    {
        names.push("lyrebird-aarch64-apple-darwin".to_string());
        names.push("lyrebird-x86_64-apple-darwin".to_string());
        names.push("lyrebird-universal-apple-darwin".to_string());
    }
    #[cfg(target_os = "linux")]
    {
        names.push("lyrebird-x86_64-unknown-linux-gnu".to_string());
        names.push("lyrebird-i686-unknown-linux-gnu".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        names.push("lyrebird-x86_64-pc-windows-msvc.exe".to_string());
        names.push("lyrebird-aarch64-pc-windows-msvc.exe".to_string());
    }

    for dir in pt_search_dirs() {
        for n in &names {
            let p = dir.join(n);
            if p.metadata().map(|m| m.is_file() && m.len() > 0).unwrap_or(false) {
                return Ok(p);
            }
        }
    }

    if cfg!(debug_assertions) {
        anyhow::bail!(
            "Bridges need the lyrebird transport, which is missing. Run `npm run sidecars` \
             in pgp-ui (it needs to reach dist.torproject.org), then restart `npm run tauri dev`."
        )
    } else {
        anyhow::bail!(
            "Bridges need the lyrebird transport that ships with Hermes, \
             but it is missing from the install. Reinstall Hermes."
        )
    }
}

/// The transport named by a bridge line, or `None` for a plain (direct) bridge.
/// Lines look like `obfs4 1.2.3.4:443 FINGERPRINT cert=...` or `1.2.3.4:443 FINGERPRINT`.
pub fn bridge_transport(line: &str) -> Option<&str> {
    let first = line.split_whitespace().next()?;
    if first.contains(':') || first.contains('.') || first.starts_with('[') {
        None
    } else {
        Some(first)
    }
}

/// Drop blank lines and the torrc-style `Bridge ` prefix that bridges.torproject.org shows.
/// Prioritizes IPv4 bridge endpoints over IPv6 endpoints so systems without
/// global IPv6 routes or CGNAT don't get stuck on unreachable IPv6 dummy addresses.
pub fn clean_bridge_lines(lines: &[String]) -> Vec<String> {
    let mut cleaned: Vec<String> = lines
        .iter()
        .map(|l| l.trim().trim_start_matches("Bridge ").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    cleaned.sort_by_key(|l| {
        let is_ipv6 = l.split_whitespace().any(|part| part.starts_with('['));
        if is_ipv6 { 1 } else { 0 }
    });
    cleaned
}

/// Normalise a peer address to a bare v3 onion hostname, or explain why it isn't one.
pub fn normalize_onion(addr: &str) -> Result<String> {
    let addr = addr.trim().to_ascii_lowercase();
    let addr = addr.trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/');
    let Some(host) = addr.strip_suffix(".onion") else {
        bail!("'{addr}' is not a .onion address");
    };
    if host.len() != 56 || !host.chars().all(|c| matches!(c, 'a'..='z' | '2'..='7')) {
        bail!("'{addr}' is not a valid v3 onion address (56 characters before .onion)");
    }
    Ok(addr.to_string())
}

/// A lyrebird process we launched, and the SOCKS proxy it opened for each transport.
///
/// Hermes runs lyrebird itself instead of letting Arti do it so it can start it without a console
/// window on Windows (Arti would open one, and closing it would kill the bridge connection).
/// Dropping this kills the process.
struct PtProcess {
    _child: Child,
    methods: Vec<(String, SocketAddr)>,
}

/// Launch lyrebird as a managed transport (pt-spec.txt) for `protocols`.
async fn launch_lyrebird(protocols: &[String], state_dir: &Path) -> Result<PtProcess> {
    let binary = find_lyrebird()?;
    std::fs::create_dir_all(state_dir)
        .with_context(|| format!("Could not create {}", state_dir.display()))?;

    let mut cmd = Command::new(&binary);
    cmd.env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_CLIENT_TRANSPORTS", protocols.join(","))
        .env("TOR_PT_STATE_LOCATION", state_dir)
        // lyrebird exits when we do: our end of its stdin closes with us.
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("Could not start {}", binary.display()))?;
    let stdout = child.stdout.take().context("lyrebird has no stdout pipe")?;
    let mut lines = BufReader::new(stdout).lines();

    let mut methods = Vec::new();
    let handshake = async {
        while let Some(line) = lines.next_line().await? {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("CMETHOD") => {
                    let (Some(name), Some(_socks5), Some(addr)) = (words.next(), words.next(), words.next())
                    else {
                        bail!("lyrebird sent a malformed line: {line}");
                    };
                    let addr = addr.parse().with_context(|| format!("lyrebird sent a bad address: {line}"))?;
                    methods.push((name.to_string(), addr));
                }
                Some("CMETHOD-ERROR") | Some("VERSION-ERROR") | Some("ENV-ERROR") => {
                    bail!("lyrebird refused to start: {line}");
                }
                Some("CMETHODS") => return Ok(()),
                _ => {} // VERSION, LOG, STATUS
            }
        }
        bail!("lyrebird exited before it was ready")
    };
    tokio::time::timeout(PT_HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| anyhow!("lyrebird did not start within {}s", PT_HANDSHAKE_TIMEOUT.as_secs()))??;

    // Keep draining its stdout (LOG/STATUS lines) so lyrebird never blocks on a full pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Ok(PtProcess { _child: child, methods })
}

/// How the client currently reaches Tor: the bridges in use (none = direct) and their transport.
struct Route {
    bridges: Vec<String>,
    _pt: Option<PtProcess>,
}

impl Route {
    fn describe(&self) -> String {
        if self.bridges.is_empty() {
            return "direct".into();
        }
        let mut kinds: Vec<&str> = self.bridges.iter().map(|l| bridge_transport(l).unwrap_or("plain")).collect();
        kinds.sort();
        kinds.dedup();
        format!("{} bridge", kinds.join(" + "))
    }
}

/// Where the node keeps its files. `arti` = None uses Arti's default state and cache directories
/// (where the onion service key already lives, so the address stays the same).
#[derive(Clone, Debug)]
pub struct NodeDirs {
    pub pt_state: PathBuf,
    pub arti: Option<PathBuf>,
}

/// Build an Arti config for `bridges` (empty = connect directly), launching lyrebird if needed.
async fn prepare_route(bridges: Vec<String>, dirs: &NodeDirs) -> Result<(TorClientConfig, Route)> {
    let mut builder = TorClientConfig::builder();
    if let Some(arti) = &dirs.arti {
        builder
            .storage()
            .state_dir(CfgPath::new_literal(arti.join("state")))
            .cache_dir(CfgPath::new_literal(arti.join("cache")));
    }
    let mut pt = None;

    if !bridges.is_empty() {
        let mut parsed = Vec::new();
        let mut errors = Vec::new();
        for line in &bridges {
            match line.parse::<BridgeConfigBuilder>() {
                Ok(bridge) => parsed.push(bridge),
                Err(e) => errors.push(format!("{e}")),
            }
        }
        if parsed.is_empty() {
            bail!("None of the bridge lines are valid: {}", errors.join("; "));
        }

        let mut protocols: Vec<String> = bridges.iter().filter_map(|l| bridge_transport(l)).map(str::to_string).collect();
        protocols.sort();
        protocols.dedup();
        for p in &protocols {
            if !matches!(p.as_str(), "obfs4" | "snowflake" | "webtunnel" | "meek_lite" | "obfs3" | "scramblesuit") {
                bail!("Bridges of type '{p}' are not supported.");
            }
        }
        if !protocols.is_empty() {
            let process = launch_lyrebird(&protocols, &dirs.pt_state).await?;
            for (name, addr) in &process.methods {
                let mut transport = TransportConfigBuilder::default();
                transport.protocols(vec![name.parse::<PtTransportName>()?]).proxy_addr(*addr);
                builder.bridges().transports().push(transport);
            }
            pt = Some(process);
        }
        builder.bridges().set_bridges(parsed);
    }

    Ok((builder.build()?, Route { bridges, _pt: pt }))
}

/// Copy our onion service key from Arti's shared default directory into `arti_dir`, so moving
/// Hermes to its own directory keeps the same onion address. Returns true if a key was copied.
pub fn migrate_onion_key(arti_dir: &Path) -> Result<bool> {
    let resolver = tor_config_path::arti_client_base_resolver();
    let old = CfgPath::new("${ARTI_LOCAL_DATA}/keystore/hss/hermes".to_string()).path(&resolver)?;
    migrate_onion_key_from(&old, arti_dir)
}

fn migrate_onion_key_from(old: &Path, arti_dir: &Path) -> Result<bool> {
    let state = arti_dir.join("state");
    let new = state.join("keystore").join("hss").join("hermes");
    let copied = if new.exists() || !old.join("ks_hs_id.ed25519_expanded_private").is_file() {
        false
    } else {
        copy_dir(old, &new).with_context(|| format!("Could not copy the onion key from {}", old.display()))?;
        true
    };
    // Arti refuses a state directory that others can read. Also repairs folders that an earlier
    // version of this function created with default permissions.
    restrict_dirs(&state)?;
    Ok(copied)
}

/// Create `dir` and any missing parents readable by the owner only.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Make every directory under (and including) `dir` owner-only. A no-op on Windows, where
/// Arti does not check permissions.
fn restrict_dirs(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !dir.is_dir() {
            return Ok(());
        }
        let mode = std::fs::metadata(dir)?.permissions().mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode & 0o700))?;
        }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                restrict_dirs(&entry.path())?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    create_private_dir(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// SOCKS arguments for Tor Project's Moat bridge service over meek, the domain-fronted tunnel
/// Tor Browser uses to fetch bridges where bridges.torproject.org is blocked. A network
/// observer only sees HTTPS to the CDN front (from Tor Browser's moat settings).
pub const MOAT_MEEK_ARGS: &str = "url=https://1723079976.rsc.cdn77.org;front=www.phpmyadmin.net";

/// A running meek_lite transport. Requests sent through `socks_addr` with `MOAT_MEEK_ARGS` as the
/// SOCKS username (and a NUL password) reach bridges.torproject.org. Dropping it stops lyrebird.
pub struct MoatTunnel {
    _pt: PtProcess,
    pub socks_addr: SocketAddr,
}

impl MoatTunnel {
    pub async fn open(pt_state_dir: &Path) -> Result<Self> {
        let pt = launch_lyrebird(&["meek_lite".to_string()], pt_state_dir).await?;
        let socks_addr = pt
            .methods
            .iter()
            .find(|(name, _)| name == "meek_lite")
            .map(|(_, addr)| *addr)
            .context("lyrebird did not open a meek_lite port")?;
        Ok(Self { _pt: pt, socks_addr })
    }
}

/// Why `TorMeshNode::bootstrap` gave up.
#[derive(Debug)]
pub enum BootstrapError {
    /// Stuck for longer than the `StallPolicy` allows; carries Arti's own description of why.
    /// Arti keeps trying in the background, so a later `bootstrap` call can still succeed.
    Stalled(String),
    /// The progress callback asked to stop waiting (Arti keeps trying in the background).
    Cancelled,
    Failed(anyhow::Error),
}

/// When `TorMeshNode::bootstrap` should give up on the current way of connecting.
///
/// Progress alone is a poor signal: on a slow link Arti's percentage can sit still for minutes
/// while a download is moving. Arti saying it is stuck is better, but its verdict outlives a
/// change of bridges (its error counts only reset on progress). So a method is judged stuck when,
/// after `grace`, Arti reports being stuck and nothing has improved since this call began.
#[derive(Clone, Copy, Debug)]
pub struct StallPolicy {
    /// Never give up before this long.
    pub grace: Duration,
    /// Give up after this long without any progress, whatever Arti reports.
    pub no_progress_for: Duration,
}

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stalled(why) => write!(f, "Tor bootstrap made no progress ({why})"),
            Self::Cancelled => write!(f, "Stopped waiting for Tor: superseded by newer connection settings"),
            Self::Failed(e) => write!(f, "Tor bootstrap failed: {e:#}"),
        }
    }
}

impl std::error::Error for BootstrapError {}

/// One hop in an active Tor circuit path.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CircuitHopInfo {
    pub hop_index: usize,
    pub role: String, // "Guard", "Bridge", "Middle", "RendezvousPoint"
    pub nickname: Option<String>,
    pub fingerprint: String,
    pub ip_redacted: Option<String>,
    pub country_code: String,
    pub country_name: String,
    pub rtt_ms: Option<u32>,
    pub flags: Vec<String>,
    pub version: Option<String>,
    pub protocol: String,
}

/// A snapshot of the node for the UI.
#[derive(Clone, Debug, serde::Serialize)]
pub struct TorStatus {
    /// Bootstrap progress, 0-100.
    pub percent: u32,
    /// Tor is usable: the consensus is downloaded and the last circuit check passed.
    pub ready: bool,
    /// The consensus is downloaded (true even if circuits then fail).
    pub bootstrapped: bool,
    /// Arti's own description, e.g. "45%: connecting successfully; directory is fetching microdescriptors".
    pub summary: String,
    /// Why Arti thinks it is stuck (offline, filtered, clock skew...), if it is.
    pub blocked: Option<String>,
    /// Relays listed in the consensus we downloaded.
    pub relays: Option<usize>,
    /// "direct" or the kind of bridge in use.
    pub via: String,
    /// Our onion service's state, once launched.
    pub onion: Option<String>,
    /// Round-trip time of the last successful connection to a peer, in ms.
    pub peer_rtt_ms: Option<u32>,
    /// Live 3-hop circuit path details.
    pub circuit_hops: Vec<CircuitHopInfo>,
    /// Lifetime bytes sent over mesh circuits.
    pub bytes_sent: u64,
    /// Lifetime bytes received over mesh circuits.
    pub bytes_recv: u64,
}

pub struct TorMeshNode {
    pub client: Arc<TorClient<PreferredRuntime>>,
    dirs: NodeDirs,
    route: Mutex<Route>,
    bootstrapped: AtomicBool,
    // Result of the last circuit check: 0 = not checked yet, 1 = passed, 2 = failed.
    circuit_check: AtomicU32,
    last_rtt_ms: AtomicU32,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    onion_address: Mutex<Option<String>>,
    // Keeps the onion service alive; dropping it would take the service down.
    onion_service: Mutex<Option<Arc<tor_hsservice::RunningOnionService>>>,
    // Per-contact onion services: map of contact_id -> (onion_address, Arc<RunningOnionService>)
    contact_onion_services: Mutex<std::collections::HashMap<String, (String, Arc<tor_hsservice::RunningOnionService>)>>,
    // Per-contact circuit isolation tokens: map of contact_id -> IsolationToken
    contact_isolation_tokens: Mutex<std::collections::HashMap<String, arti_client::IsolationToken>>,
    // Channel for pushing incoming messages to Tauri
    incoming_tx: mpsc::Sender<Vec<u8>>,
    incoming_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    // Channel for incoming file transfer events
    transfer_tx: mpsc::Sender<IncomingTransferEvent>,
    transfer_rx: Mutex<Option<mpsc::Receiver<IncomingTransferEvent>>>,
    pub download_dir: Arc<Mutex<PathBuf>>,
    pub stream_semaphore: Arc<tokio::sync::Semaphore>,
    authorized_contacts: Arc<tokio::sync::RwLock<Vec<crate::PublicKey>>>,
    pending_transfer_approvals: Arc<Mutex<HashMap<[u8; 8], tokio::sync::oneshot::Sender<IncomingTransferDecision>>>>,
    transfer_hub: Arc<IncomingParallelTransferHub>,
    noise_static_key: NoiseStaticKeypair,
    noise_identity: Arc<tokio::sync::RwLock<Option<NoiseNodeIdentity>>>,
    murmur: Arc<MurmurEngine>,
    noise_sessions: Arc<tokio::sync::Mutex<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>>,
    client_auth_pubkey: [u8; 32],
    client_auth_secret: crate::MaskedMemory,
    last_circuit_hops: Mutex<Vec<CircuitHopInfo>>,
    proxy_onion_services: Mutex<HashMap<String, (String, Arc<tor_hsservice::RunningOnionService>)>>,
}

impl TorMeshNode {
    /// Create the Tor client without connecting yet; `bootstrap` connects.
    /// `bridge_lines` empty means connect directly.
    pub async fn new(bridge_lines: &[String], dirs: NodeDirs) -> Result<Self> {
        let (config, route) = prepare_route(clean_bridge_lines(bridge_lines), &dirs).await?;
        let client = TorClient::builder()
            .config(config)
            .create_unbootstrapped_async()
            .await
            .context("Could not create the Tor client")?;
        let (tx, rx) = mpsc::channel(100);
        let (t_tx, t_rx) = mpsc::channel(100);
        let default_dl = dirs
            .pt_state
            .parent()
            .map(|p| p.join("downloads"))
            .unwrap_or_else(|| std::env::temp_dir().join("hermes_downloads"));
        let download_dir = Arc::new(Mutex::new(default_dl));
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let stream_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_STREAMS));
        let authorized_contacts = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let pending_transfer_approvals = Arc::new(Mutex::new(HashMap::new()));
        let transfer_hub = Arc::new(IncomingParallelTransferHub::new());
        let noise_static_key = NoiseStaticKeypair::generate()?;
        let noise_identity = Arc::new(tokio::sync::RwLock::new(None));
        let murmur = Arc::new(MurmurEngine::new(MurmurConfig::default()));
        let noise_sessions = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let (mut client_auth_sk, client_auth_pubkey) = crate::hermes_id::generate_curve25519_keypair();
        let client_auth_secret = crate::MaskedMemory::new(&client_auth_sk);
        zeroize::Zeroize::zeroize(&mut client_auth_sk);

        Ok(Self {
            client,
            dirs,
            route: Mutex::new(route),
            bootstrapped: AtomicBool::new(false),
            circuit_check: AtomicU32::new(0),
            last_rtt_ms: AtomicU32::new(0),
            bytes_sent,
            bytes_recv,
            onion_address: Mutex::new(None),
            onion_service: Mutex::new(None),
            contact_onion_services: Mutex::new(HashMap::new()),
            contact_isolation_tokens: Mutex::new(HashMap::new()),
            incoming_tx: tx,
            incoming_rx: Mutex::new(Some(rx)),
            transfer_tx: t_tx,
            transfer_rx: Mutex::new(Some(t_rx)),
            download_dir,
            stream_semaphore,
            authorized_contacts,
            pending_transfer_approvals,
            transfer_hub,
            noise_static_key,
            noise_identity,
            murmur,
            noise_sessions,
            client_auth_pubkey,
            client_auth_secret,
            last_circuit_hops: Mutex::new(Vec::new()),
            proxy_onion_services: Mutex::new(HashMap::new()),
        })
    }

    pub fn multiplex_context(&self) -> MultiplexContext {
        MultiplexContext {
            tx: self.incoming_tx.clone(),
            transfer_tx: self.transfer_tx.clone(),
            download_dir: Arc::clone(&self.download_dir),
            bytes_recv: Arc::clone(&self.bytes_recv),
            bytes_sent: Arc::clone(&self.bytes_sent),
            authorized_contacts: Arc::clone(&self.authorized_contacts),
            pending_approvals: Arc::clone(&self.pending_transfer_approvals),
            transfer_hub: Arc::clone(&self.transfer_hub),
            noise_static_key: self.noise_static_key.clone(),
            noise_identity: Arc::clone(&self.noise_identity),
            murmur: Arc::clone(&self.murmur),
            noise_sessions: Arc::clone(&self.noise_sessions),
        }
    }

    /// Spawns the shared rendezvous stream accept loop used by primary and per-contact onion services.
    fn spawn_rendezvous_loop<R>(&self, mut rend_requests: R)
    where
        R: futures::Stream<Item = tor_hsservice::RendRequest> + Unpin + Send + 'static,
    {
        let ctx = self.multiplex_context();
        let stream_semaphore = self.stream_semaphore.clone();
        tokio::spawn(async move {
            while let Some(rend_request) = rend_requests.next().await {
                let ctx = ctx.clone();
                let stream_semaphore = stream_semaphore.clone();
                tokio::spawn(async move {
                    let Ok(mut stream_requests) = rend_request.accept().await else {
                        return;
                    };
                    while let Some(stream_request) = stream_requests.next().await {
                        let Ok(permit) = stream_semaphore.clone().try_acquire_owned() else {
                            continue;
                        };
                        let ctx = ctx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let connected = tor_cell::relaycell::msg::Connected::new_empty();
                            let Ok(stream) = stream_request.accept(connected).await else {
                                return;
                            };
                            handle_multiplexed_stream_with_ctx(stream, &ctx).await;
                        });
                    }
                });
            }
        });
    }

    /// Returns the local 32-byte Noise_XX X25519 static public key used in Hermes ID bundle commitments.
    pub fn noise_static_public_key(&self) -> [u8; 32] {
        self.noise_static_key.public
    }

    /// Installs the unlocked OpenPGP identity so incoming `HN01` Noise handshakes can sign Message 2
    /// without repeated OpenPGP signing on prober streams.
    pub async fn set_noise_identity(
        &self,
        pgp_privkey: crate::PrivateKey,
        pgp_pubkey: crate::PublicKey,
        passphrase: &str,
    ) -> Result<()> {
        let static_pub = self.noise_static_key.public;
        let pass_zero = zeroize::Zeroizing::new(passphrase.to_string());
        let node_id = tokio::task::spawn_blocking(move || -> Result<NoiseNodeIdentity> {
            let pgp_fingerprint = crate::public_key_fingerprint(&pgp_pubkey)?;
            let precomputed_auth = crate::session::pack_handshake_auth_payload(
                &pgp_privkey,
                &pass_zero,
                &pgp_fingerprint,
                &static_pub,
            )?;
            Ok(NoiseNodeIdentity::new(
                pgp_privkey,
                pgp_pubkey,
                &pass_zero,
                pgp_fingerprint,
                precomputed_auth,
            ))
        })
        .await
        .map_err(|e| anyhow!("Noise identity task panicked: {e}"))??;

        *self.noise_identity.write().await = Some(node_id);
        Ok(())
    }

    /// Clears active Noise identity credentials and closes active Noise session channels (Panic Lock / session lock).
    pub async fn clear_noise_identity(&self) {
        *self.noise_identity.write().await = None;
        self.noise_sessions.lock().await.clear();
    }

    /// Returns a snapshot of live Murmur cover-traffic metrics.
    pub fn murmur_metrics(&self) -> crate::session::MurmurMetrics {
        self.murmur.metrics.lock().unwrap().clone()
    }

    /// Returns this node's 32-byte Curve25519 Restricted Discovery public key (from OS CSPRNG).
    pub fn client_auth_public_key(&self) -> [u8; 32] {
        self.client_auth_pubkey
    }

    /// Registers a client-auth X25519 private key in Arti's `KeyMgr` so this node can decrypt
    /// Restricted Discovery descriptors when dialing `peer_onion` (never places our private key on remote HS).
    /// When `our_client_auth_secret` is `None`, uses this node's masked local X25519 client-auth secret.
    pub fn register_peer_client_auth_secret(
        &self,
        peer_onion: &str,
        our_client_auth_secret: Option<&[u8; 32]>,
    ) -> Result<[u8; 32]> {
        use arti_client::KeystoreSelector;
        use tor_hscrypto::pk::{HsClientDescEncSecretKey, HsId};
        use tor_llcrypto::pk::curve25519::StaticSecret as Curve25519StaticSecret;
        use zeroize::Zeroize;

        let target = normalize_onion(peer_onion)?;
        let hsid: HsId = target
            .parse()
            .map_err(|e| anyhow!("Invalid onion HsId '{target}': {e}"))?;

        let mut secret_bytes = [0u8; 32];
        match our_client_auth_secret {
            Some(sk) => secret_bytes.copy_from_slice(sk),
            None => {
                let unmasked = self.client_auth_secret.unmask();
                if unmasked.len() != 32 {
                    bail!("Internal masked client-auth key invalid length");
                }
                secret_bytes.copy_from_slice(&unmasked);
            }
        }
        let secret = Curve25519StaticSecret::from(secret_bytes);
        secret_bytes.zeroize();
        let desc_sk = HsClientDescEncSecretKey::from(secret);

        let desc_pk = self
            .client
            .insert_service_discovery_key(KeystoreSelector::Primary, hsid, desc_sk)
            .map_err(|e| anyhow!("Failed storing Tor client-auth secret key for {target}: {e}"))?;
        Ok(desc_pk.to_bytes())
    }

    /// Removes the stored Tor client-auth secret keypair for `peer_onion` from Arti's `KeyMgr`.
    pub fn remove_peer_client_auth_secret(&self, peer_onion: &str) -> Result<bool> {
        use arti_client::KeystoreSelector;
        use tor_hscrypto::pk::HsId;

        let target = normalize_onion(peer_onion)?;
        let hsid: HsId = target
            .parse()
            .map_err(|e| anyhow!("Invalid onion HsId '{target}': {e}"))?;
        let removed = self
            .client
            .remove_service_discovery_key(KeystoreSelector::Primary, hsid)
            .map_err(|e| anyhow!("Failed removing Tor client-auth secret key for {target}: {e}"))?;
        Ok(removed.is_some())
    }

    /// Captures genuine circuit hops from an active `arti_client::DataStream`'s tunnel into `last_circuit_hops`.
    fn record_observed_tunnel(&self, stream: &arti_client::DataStream, rtt_ms: u32) {
        use tor_linkspec::HasAddrs;
        use tor_linkspec::HasRelayIds;
        use tor_proto::client::stream::ClientStreamCtrl;

        let Some(ctrl) = stream.client_stream_ctrl() else {
            return;
        };
        let Some(tunnel) = ctrl.tunnel() else {
            return;
        };
        let paths = tunnel.all_paths();
        let Some(path) = paths.first() else {
            return;
        };

        let maybe_netdir = self
            .client
            .dirmgr()
            .ok()
            .and_then(|dir| dir.netdir(Timeliness::Timely).ok());
        let is_bridge = !self.route.lock().unwrap().bridges.is_empty();
        let transport_desc = self.route.lock().unwrap().describe();

        let mut hops = Vec::new();
        for (idx, entry) in path.hops().iter().enumerate() {
            let Some(chan_target) = entry.as_chan_target() else {
                continue;
            };
            let hop_number = idx + 1;
            let matched_relay = maybe_netdir.as_ref().and_then(|nd| {
                chan_target
                    .rsa_identity()
                    .and_then(|rsa| nd.relays().find(|r| r.rsa_id() == rsa))
            });

            if let Some(relay) = matched_relay {
                let (code, name) = Self::extract_relay_geo(&relay);
                let role = match idx {
                    0 => "Guard",
                    1 => "Middle",
                    _ => "Rendezvous",
                };
                hops.push(CircuitHopInfo {
                    hop_index: hop_number,
                    role: role.to_string(),
                    nickname: Some(relay.rs().nickname().to_string()),
                    fingerprint: relay.rsa_id().to_string(),
                    ip_redacted: None,
                    country_code: code,
                    country_name: name,
                    rtt_ms: (idx == 0 && rtt_ms > 0).then_some(rtt_ms),
                    flags: Self::extract_relay_flags(&relay),
                    version: relay.rs().version.as_ref().map(|v| v.to_string()),
                    protocol: "ntor-v3 Observed Circuit".to_string(),
                });
            } else if idx == 0 && is_bridge {
                hops.push(CircuitHopInfo {
                    hop_index: 1,
                    role: "Bridge".to_string(),
                    nickname: Some(format!("Bridge ({transport_desc})")),
                    fingerprint: chan_target
                        .rsa_identity()
                        .map(|r| r.to_string())
                        .unwrap_or_default(),
                    ip_redacted: None,
                    country_code: "TOR".to_string(),
                    country_name: "Pluggable Transport".to_string(),
                    rtt_ms: (rtt_ms > 0).then_some(rtt_ms),
                    flags: vec!["Bridge".to_string(), "Encrypted".to_string()],
                    version: None,
                    protocol: "ntor-v3 + Pluggable Transport".to_string(),
                });
            } else {
                let mut code = "??".to_string();
                let mut name = "Tor Relay".to_string();
                for addr in chan_target.addrs() {
                    if let std::net::SocketAddr::V4(v4) = addr {
                        if let Some(c) = crate::geoip::lookup_ipv4_country(*v4.ip()) {
                            name = crate::geoip::country_code_to_name(&c);
                            code = c;
                        }
                        break;
                    }
                }
                let role = if idx == 0 {
                    "Guard"
                } else if idx == 1 {
                    "Middle"
                } else {
                    "Rendezvous"
                };
                hops.push(CircuitHopInfo {
                    hop_index: hop_number,
                    role: role.to_string(),
                    nickname: None,
                    fingerprint: chan_target
                        .rsa_identity()
                        .map(|r| r.to_string())
                        .unwrap_or_default(),
                    ip_redacted: None,
                    country_code: code,
                    country_name: name,
                    rtt_ms: (idx == 0 && rtt_ms > 0).then_some(rtt_ms),
                    flags: Vec::new(),
                    version: None,
                    protocol: "ntor-v3 Observed Circuit".to_string(),
                });
            }
        }

        if !hops.is_empty() {
            *self.last_circuit_hops.lock().unwrap() = hops;
        }
    }

    /// Sends an onboarding `connect_request` over an authenticated Noise_XX (`HN01`) Tor channel
    /// pinned to the peer's Hermes ID `(onion_pk, expected_client_auth_pub, expected_bundle_commitment)`.
    pub async fn send_noise_connect_request(
        &self,
        target_onion: &str,
        expected_client_auth_pub: &[u8; 32],
        expected_bundle_commitment: &[u8; 32],
        payload: &[u8],
    ) -> Result<()> {
        if payload.is_empty() || payload.len() > MAX_CHAT_MESSAGE_BYTES {
            bail!("Payload exceeds Noise message size limits");
        }
        let expected_onion_pk = crate::hermes_id::onion_pubkey_from_address(target_onion)?;
        let node_id = self
            .noise_identity
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("Local OpenPGP identity must be unlocked before sending a Noise_XX connect request"))?;

        let token = self.get_or_create_isolation_token(target_onion);
        let mut stream = self.open_peer_stream_isolated(target_onion, Some(&token)).await?;

        let node_priv = node_id.unmask_pgp_privkey();
        let node_pass = node_id.unmask_passphrase();
        let (_raw_auth, _peer_noise_pub, mut session) = crate::session::handshake_as_initiator_for_commitment(
            &mut stream,
            &self.noise_static_key,
            &node_priv,
            &node_pass,
            &node_id.pgp_fingerprint,
            &expected_onion_pk,
            expected_client_auth_pub,
            expected_bundle_commitment,
        )
        .await?;

        let wire = session.write_frame(&mut stream, FRAME_TYPE_DATA, payload).await?;
        let close_wire = session.write_frame(&mut stream, FRAME_TYPE_CLOSE, &[]).await.unwrap_or(0);
        let _ = stream.shutdown().await;
        self.bytes_sent.fetch_add((wire + close_wire) as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Sends a message to a pinned contact over a persistent bidirectional Noise_XX (`HN01`) + Murmur channel,
    /// opening and registering the background session if none is active yet.
    pub async fn send_noise_message_isolated(
        &self,
        target_onion: &str,
        expected_peer_pubkey: &crate::PublicKey,
        isolation_token: Option<&arti_client::IsolationToken>,
        payload: &[u8],
    ) -> Result<()> {
        if payload.is_empty() || payload.len() > MAX_CHAT_MESSAGE_BYTES {
            bail!("Message exceeds Noise limit");
        }
        let expected_fp = crate::public_key_fingerprint(expected_peer_pubkey)?;

        if let Some(existing_tx) = self.noise_sessions.lock().await.get(&expected_fp).cloned() {
            if existing_tx.send(payload.to_vec()).await.is_ok() {
                return Ok(());
            }
            self.noise_sessions.lock().await.remove(&expected_fp);
        }

        let node_id = self
            .noise_identity
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("Local OpenPGP identity must be unlocked before dialing a Noise_XX session"))?;
        let contacts = self.authorized_contacts.read().await.clone();
        let mut peer_list = contacts;
        peer_list.push(expected_peer_pubkey.clone());

        let mut stream = self.open_peer_stream_isolated(target_onion, isolation_token).await?;
        let node_priv = node_id.unmask_pgp_privkey();
        let node_pass = node_id.unmask_passphrase();
        let (verified_peer, session) = crate::session::handshake_as_initiator(
            &mut stream,
            &self.noise_static_key,
            &node_priv,
            &node_pass,
            &node_id.pgp_fingerprint,
            &peer_list,
            Some(&expected_fp),
        )
        .await?;

        let (out_tx, out_rx) = mpsc::channel(64);
        out_tx
            .send(payload.to_vec())
            .await
            .map_err(|_| anyhow!("Failed queuing Noise payload"))?;
        self.noise_sessions
            .lock()
            .await
            .insert(verified_peer.pgp_fingerprint, out_tx);

        let tx_in = self.incoming_tx.clone();
        let bytes_sent = Arc::clone(&self.bytes_sent);
        let bytes_recv = Arc::clone(&self.bytes_recv);
        let murmur = Arc::clone(&self.murmur);
        let sessions_map = Arc::clone(&self.noise_sessions);
        let fp = verified_peer.pgp_fingerprint;
        tokio::spawn(async move {
            drive_established_noise_session(stream, session, tx_in, out_rx, bytes_sent, bytes_recv, murmur).await;
            sessions_map.lock().await.remove(&fp);
        });

        Ok(())
    }

    /// Replace the allowlist of peer public keys authorized for incoming transfers and authenticated frames.
    pub async fn set_authorized_contacts(&self, contacts: Vec<crate::PublicKey>) {
        let mut guard = self.authorized_contacts.write().await;
        *guard = contacts;
    }

    /// Resolve a pending incoming file transfer approval request (`Accept` or `Decline`).
    pub fn resolve_transfer_request(&self, transfer_id: &[u8; 8], accept: bool) -> Result<()> {
        let sender = self
            .pending_transfer_approvals
            .lock()
            .unwrap()
            .remove(transfer_id)
            .ok_or_else(|| anyhow::anyhow!("No pending incoming transfer found for id {}", hex::encode(transfer_id)))?;
        let decision = if accept {
            crate::transfer::IncomingTransferDecision::Accept
        } else {
            crate::transfer::IncomingTransferDecision::Decline
        };
        sender
            .send(decision)
            .map_err(|_| anyhow::anyhow!("Incoming transfer approval receiver already closed"))
    }

    /// Switch to `bridge_lines` (empty = direct) on the running client.
    /// Returns false if they are already in use.
    pub async fn set_bridges(&self, bridge_lines: &[String]) -> Result<bool> {
        let bridges = clean_bridge_lines(bridge_lines);
        if self.route.lock().unwrap().bridges == bridges {
            return Ok(false);
        }
        let (config, route) = prepare_route(bridges, &self.dirs).await?;
        self.client
            .reconfigure(&config, Reconfigure::AllOrNothing)
            .context("Could not apply the new bridge settings")?;
        // The old lyrebird (if any) is dropped, and so stopped, only once Arti has moved off it.
        *self.route.lock().unwrap() = route;
        self.circuit_check.store(0, Ordering::SeqCst);
        Ok(true)
    }

    /// The bridge lines in use (empty when connecting directly).
    pub fn current_bridges(&self) -> Vec<String> {
        self.route.lock().unwrap().bridges.clone()
    }

    pub fn is_bootstrapped(&self) -> bool {
        self.bootstrapped.load(Ordering::SeqCst)
    }

    /// Bootstrapped, and the last circuit check passed.
    pub fn is_usable(&self) -> bool {
        self.is_bootstrapped() && self.circuit_check.load(Ordering::SeqCst) == 1
    }

    /// Prove Tor can carry traffic by resolving a name through a full three-hop circuit to an
    /// exit. A finished bootstrap only proves the directory was downloaded: bridges that are
    /// overloaded, or whose own descriptors can't be fetched, pass it yet carry no circuits.
    /// Returns how long the check took.
    pub async fn check_circuits(&self, timeout: Duration) -> Result<Duration> {
        let started = Instant::now();
        let result = match tokio::time::timeout(timeout, self.client.resolve(CIRCUIT_CHECK_HOST)).await {
            Ok(Ok(_)) => Ok(started.elapsed()),
            Ok(Err(e)) => Err(anyhow::Error::from(e).context("Could not build a Tor circuit")),
            Err(_) => Err(anyhow!("Could not build a Tor circuit within {}s", timeout.as_secs())),
        };
        self.circuit_check.store(if result.is_ok() { 1 } else { 2 }, Ordering::SeqCst);
        result
    }

    /// Connect to the Tor network: download the consensus and enough relay descriptors to build
    /// circuits. `on_progress` is called about twice a second and can return `Break` to stop
    /// waiting. With a `StallPolicy`, gives up when stuck; without one, waits until done.
    pub async fn bootstrap(
        &self,
        stall: Option<StallPolicy>,
        mut on_progress: impl FnMut(&TorStatus) -> ControlFlow<()>,
    ) -> std::result::Result<(), BootstrapError> {
        if self.is_bootstrapped() {
            return Ok(());
        }
        // Run Arti's bootstrap in its own task and never cancel it: a cancelled bootstrap leaves
        // its download task running, and Arti then reports later bootstrap calls as done at once.
        let client = self.client.clone();
        let mut task = tokio::spawn(async move { client.bootstrap().await });

        let started = Instant::now();
        let start_frac = self.client.bootstrap_status().as_frac();
        let mut best = start_frac;
        let mut last_progress = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                res = &mut task => {
                    return match res {
                        Ok(Ok(())) => {
                            self.bootstrapped.store(true, Ordering::SeqCst);
                            let _ = on_progress(&self.status());
                            Ok(())
                        }
                        Ok(Err(e)) => Err(BootstrapError::Failed(e.into())),
                        Err(e) => Err(BootstrapError::Failed(anyhow!("bootstrap task ended: {e}"))),
                    };
                }
                _ = tick.tick() => {
                    let frac = self.client.bootstrap_status().as_frac();
                    if frac > best + 0.005 {
                        best = frac;
                        last_progress = Instant::now();
                    }
                    let status = self.status();
                    if on_progress(&status).is_break() {
                        return Err(BootstrapError::Cancelled);
                    }
                    if let Some(policy) = stall {
                        // If no link could be established to any guard/bridge (0%) after 18s and Arti reports blocked,
                        // this bridge or transport is unreachable; failover promptly instead of hanging for minutes.
                        let initial_connect_failed = best < 0.05 && started.elapsed() >= Duration::from_secs(18) && status.blocked.is_some();

                        // Connecting to a bridge or relay is worth up to 15%; only directory
                        // progress beyond that shows the consensus is actually arriving.
                        let improved = best > start_frac.max(0.15) + 0.005;
                        let stuck = started.elapsed() >= policy.grace && status.blocked.is_some() && !improved;
                        if initial_connect_failed || stuck || last_progress.elapsed() >= policy.no_progress_for {
                            return Err(BootstrapError::Stalled(status.blocked.unwrap_or(status.summary)));
                        }
                    }
                }
            }
        }
    }

    fn extract_relay_geo(relay: &tor_netdir::Relay<'_>) -> (String, String) {
        let mut country_code = "??".to_string();
        let mut country_name = "Tor Relay".to_string();

        for addr in relay.rs().addrs() {
            if let std::net::SocketAddr::V4(v4) = addr {
                let ip = *v4.ip();
                if let Some(code) = crate::geoip::lookup_ipv4_country(ip) {
                    country_name = crate::geoip::country_code_to_name(&code);
                    country_code = code;
                }
                break;
            }
        }
        (country_code, country_name)
    }

    fn extract_relay_flags(relay: &tor_netdir::Relay<'_>) -> Vec<String> {
        let rs = relay.rs();
        let mut flags = Vec::new();
        if rs.is_flagged_guard() { flags.push("Guard".into()); }
        if rs.is_flagged_fast() { flags.push("Fast".into()); }
        if rs.is_flagged_stable() { flags.push("Stable".into()); }
        if rs.is_flagged_hsdir() { flags.push("HSDir".into()); }
        if rs.is_flagged_v2dir() { flags.push("V2Dir".into()); }
        if rs.is_flagged_exit() { flags.push("Exit".into()); }
        if rs.is_flagged_middle_only() { flags.push("MiddleOnly".into()); }
        flags
    }

    pub fn status(&self) -> TorStatus {
        let boot = self.client.bootstrap_status();
        let is_ready = self.is_bootstrapped();
        let maybe_netdir = if is_ready {
            self.client
                .dirmgr()
                .ok()
                .and_then(|dir| dir.netdir(Timeliness::Timely).ok())
        } else {
            None
        };
        let relays = maybe_netdir.as_ref().map(|netdir| netdir.relays().count());
        let rtt = self.last_rtt_ms.load(Ordering::Relaxed);
        let circuits_failing = self.circuit_check.load(Ordering::SeqCst) == 2;
        let blocked = boot.blocked().map(|b| b.to_string()).or_else(|| {
            circuits_failing.then(|| "The directory is downloaded, but no Tor circuit can be built through these bridges".to_string())
        });

        let circuit_hops = if is_ready {
            let observed = self.last_circuit_hops.lock().unwrap().clone();
            if !observed.is_empty() {
                observed
            } else if !self.route.lock().unwrap().bridges.is_empty() {
                let transport = self.route.lock().unwrap().describe();
                vec![CircuitHopInfo {
                    hop_index: 1,
                    role: "Bridge".into(),
                    nickname: Some(format!("Bridge ({transport})")),
                    fingerprint: String::new(),
                    ip_redacted: None,
                    country_code: "TOR".into(),
                    country_name: "Pluggable Transport".into(),
                    rtt_ms: (rtt > 0).then_some(rtt),
                    flags: vec!["Bridge".into(), "Obfuscated".into(), "Encrypted".into()],
                    version: None,
                    protocol: "ntor-v3 + Pluggable Transport".into(),
                }]
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        TorStatus {
            percent: (boot.as_frac() * 100.0).round().clamp(0.0, 100.0) as u32,
            ready: self.is_usable(),
            bootstrapped: self.is_bootstrapped(),
            summary: boot.to_string(),
            blocked,
            relays,
            via: self.route.lock().unwrap().describe(),
            onion: self.onion_state(),
            peer_rtt_ms: (rtt > 0).then_some(rtt),
            circuit_hops,
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: self.bytes_recv.load(Ordering::Relaxed),
        }
    }

    /// The state of our onion service ("Reachable", "Publishing", "Broken", etc.)
    pub fn onion_state(&self) -> Option<String> {
        use tor_hsservice::status::State;
        let svc = self.onion_service.lock().unwrap().clone()?;
        let status = svc.status();
        let state = match status.state() {
            State::Bootstrapping => "Publishing",
            State::Running => "Reachable",
            State::DegradedReachable => "Reachable (degraded)",
            State::DegradedUnreachable => "Unreachable, retrying",
            State::Recovering => "Recovering",
            State::Broken => "Broken",
            State::Shutdown => "Starting",
            #[allow(unreachable_patterns)]
            _ => "Unknown",
        };
        Some(match status.current_problem() {
            Some(problem) if state == "Broken" => format!("Broken: {problem:?}"),
            _ => state.to_string(),
        })
    }

    /// Our onion address, once the service is launched.
    pub fn get_onion_address(&self) -> Option<String> {
        self.onion_address.lock().unwrap().clone()
    }

    /// Launch our onion service (once) and listen for incoming messages. Returns its address.
    /// The service key is kept in Arti's keystore, so the address is stable across restarts.
    /// Peers can reach it once its descriptor is published; `status().onion` reports that.
    pub async fn start_hidden_service(&self) -> Result<String> {
        self.start_hidden_service_with_auth(&[]).await
    }

    /// Launch our onion service with optional client authorization keys for Tor v3 `restricted_discovery`.
    pub async fn start_hidden_service_with_auth(&self, auth_keys: &[[u8; 32]]) -> Result<String> {
        use safelog::DisplayRedacted;
        use tor_hsservice::config::OnionServiceConfigBuilder;

        if let Some(addr) = self.get_onion_address() {
            return Ok(addr);
        }

        let nickname = "hermes".to_string().try_into()?;
        let mut builder = OnionServiceConfigBuilder::default();
        builder.nickname(nickname);
        #[cfg(feature = "hs-pow-full")]
        builder.enable_pow(true);

        if !auth_keys.is_empty() {
            use tor_hscrypto::pk::HsClientDescEncKey;
            use tor_hsservice::config::restricted_discovery::HsClientNickname;
            use tor_llcrypto::pk::curve25519::PublicKey as Curve25519PublicKey;

            let rd = builder.restricted_discovery();
            rd.enabled(true);
            for (idx, &key_bytes) in auth_keys.iter().enumerate() {
                let client_nick: HsClientNickname = format!("client{idx}").parse()?;
                let curve_pk = Curve25519PublicKey::from(key_bytes);
                let client_desc_key = HsClientDescEncKey::from(curve_pk);
                rd.static_keys().access().push((client_nick, client_desc_key));
            }
        }

        let svc_config = builder
            .build()
            .map_err(|e| anyhow!("Onion service config failed: {e}"))?;

        let launch_res = self.client.launch_onion_service(svc_config.clone());
        let (onion_svc, rend_requests) = match launch_res {
            Ok(Some(pair)) => pair,
            Ok(None) => bail!("Onion service is disabled in the Tor config"),
            Err(e) => {
                let err_msg = format!("{e:#}");
                if err_msg.contains("corrupted data in persistent state")
                    || err_msg.contains("KeystoreCorrupted")
                    || err_msg.contains("reading on-disk state")
                {
                    // Auto-repair: purge stale/corrupted intro-point state cache in hss/hermes
                    // Note: Keystore (identity key) is preserved!
                    if let Some(arti) = &self.dirs.arti {
                        let hss_dir = arti.join("state").join("hss").join("hermes");
                        if hss_dir.is_dir() {
                            let _ = std::fs::remove_file(hss_dir.join("iptpub.json"));
                            let _ = std::fs::remove_file(hss_dir.join("ipts.json"));
                            let _ = std::fs::remove_dir_all(hss_dir.join("iptreplay"));
                        }
                    }
                    self.client
                        .launch_onion_service(svc_config)
                        .map_err(|retry_err| anyhow!("Onion service launch failed after cache repair: {retry_err:#}"))?
                        .ok_or_else(|| anyhow!("Onion service is disabled in the Tor config"))?
                } else {
                    bail!("Onion service launch failed: {e:#}");
                }
            }
        };

        let onion_id = onion_svc
            .onion_address()
            .ok_or_else(|| anyhow!("No onion address was generated"))?;
        // HsId's Debug/Display output is redacted by safelog; peers need the real address.
        let addr = onion_id.display_unredacted().to_string();
        *self.onion_address.lock().unwrap() = Some(addr.clone());
        *self.onion_service.lock().unwrap() = Some(onion_svc);
        self.spawn_rendezvous_loop(rend_requests);

        Ok(addr)
    }

    /// Launch a Tor v3 Onion Service that proxies all incoming streams to a local TCP port.
    /// Stores the handle under `proxy_onion_services` so it never overwrites the primary P2P identity.
    pub async fn start_hidden_service_proxy(
        &self,
        local_target_port: u16,
        nickname_str: &str,
    ) -> Result<String> {
        use safelog::DisplayRedacted;
        use tor_hsservice::config::OnionServiceConfigBuilder;

        let nickname = nickname_str.to_string().try_into()?;
        let mut builder = OnionServiceConfigBuilder::default();
        builder.nickname(nickname);
        #[cfg(feature = "hs-pow-full")]
        builder.enable_pow(true);

        let svc_config = builder
            .build()
            .map_err(|e| anyhow!("Onion service config failed: {e}"))?;

        let launch_res = self.client.launch_onion_service(svc_config.clone());
        let (onion_svc, mut rend_requests) = match launch_res {
            Ok(Some(pair)) => pair,
            Ok(None) => bail!("Onion service is disabled in the Tor config"),
            Err(e) => {
                let err_msg = format!("{e:#}");
                if err_msg.contains("corrupted data in persistent state")
                    || err_msg.contains("KeystoreCorrupted")
                    || err_msg.contains("reading on-disk state")
                {
                    if let Some(arti) = &self.dirs.arti {
                        let hss_dir = arti.join("state").join("hss").join(nickname_str);
                        if hss_dir.is_dir() {
                            let _ = std::fs::remove_file(hss_dir.join("iptpub.json"));
                            let _ = std::fs::remove_file(hss_dir.join("ipts.json"));
                            let _ = std::fs::remove_dir_all(hss_dir.join("iptreplay"));
                        }
                    }
                    self.client
                        .launch_onion_service(svc_config)
                        .map_err(|retry_err| anyhow!("Onion service launch failed after cache repair: {retry_err:#}"))?
                        .ok_or_else(|| anyhow!("Onion service is disabled in the Tor config"))?
                } else {
                    bail!("Onion service launch failed: {e:#}");
                }
            }
        };

        let onion_id = onion_svc
            .onion_address()
            .ok_or_else(|| anyhow!("No onion address was generated"))?;
        let addr = onion_id.display_unredacted().to_string();

        self.proxy_onion_services
            .lock()
            .unwrap()
            .insert(nickname_str.to_string(), (addr.clone(), onion_svc));

        let stream_semaphore = Arc::clone(&self.stream_semaphore);
        tokio::spawn(async move {
            use futures::StreamExt;
            while let Some(rend_request) = rend_requests.next().await {
                let sem = Arc::clone(&stream_semaphore);
                tokio::spawn(async move {
                    let Ok(mut stream_requests) = rend_request.accept().await else { return };
                    while let Some(stream_request) = stream_requests.next().await {
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            continue;
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            let connected = tor_cell::relaycell::msg::Connected::new_empty();
                            let Ok(mut tor_stream) = stream_request.accept(connected).await else { return };
                            if let Ok(Ok(mut local_stream)) = tokio::time::timeout(
                                Duration::from_secs(5),
                                tokio::net::TcpStream::connect(("127.0.0.1", local_target_port)),
                            )
                            .await
                            {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(300),
                                    tokio::io::copy_bidirectional(&mut tor_stream, &mut local_stream),
                                )
                                .await;
                            }
                        });
                    }
                });
            }
        });

        Ok(addr)
    }

    /// Stops and drops the primary onion service handle cleanly (so keystore files are released before purging).
    pub fn stop_hidden_service(&self) {
        *self.onion_service.lock().unwrap() = None;
        *self.onion_address.lock().unwrap() = None;
        self.contact_onion_services.lock().unwrap().clear();
        self.proxy_onion_services.lock().unwrap().clear();
    }

    /// Open a stream to a peer's onion service with optional circuit isolation, recording real RTT and tunnel hops.
    pub async fn open_peer_stream_isolated(
        &self,
        target_onion: &str,
        isolation_token: Option<&arti_client::IsolationToken>,
    ) -> Result<arti_client::DataStream> {
        let target = normalize_onion(target_onion)?;
        let started = Instant::now();
        let connect_fut = async {
            if let Some(token) = isolation_token {
                let mut prefs = arti_client::StreamPrefs::new();
                prefs.set_isolation(*token);
                self.client.connect_with_prefs((target.as_str(), PEER_PORT), &prefs).await
            } else {
                self.client.connect((target.as_str(), PEER_PORT)).await
            }
        };
        let stream = tokio::time::timeout(PEER_CONNECT_TIMEOUT, connect_fut)
            .await
            .map_err(|_| {
                anyhow!(
                    "Timed out after {}s reaching {target}. The peer may be offline, or its onion \
                     service may still be publishing (this takes a minute or two after it starts).",
                    PEER_CONNECT_TIMEOUT.as_secs()
                )
            })?
            .with_context(|| format!("Could not reach {target} over Tor"))?;
        let rtt = started.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
        self.last_rtt_ms.store(rtt, Ordering::Relaxed);
        self.record_observed_tunnel(&stream, rtt);
        Ok(stream)
    }

    /// Open a stream to a peer's onion service, recording the round-trip time.
    async fn open_peer_stream(&self, target_onion: &str) -> Result<arti_client::DataStream> {
        self.open_peer_stream_isolated(target_onion, None).await
    }

    /// Check that a peer's onion service is reachable by opening (and closing) a stream to it.
    pub async fn connect_peer(&self, target_onion: &str) -> Result<()> {
        self.open_peer_stream(target_onion).await.map(drop)
    }

    /// Check that a peer's onion service is reachable using a contact-isolated circuit.
    pub async fn connect_peer_isolated(&self, target_onion: &str, token: &arti_client::IsolationToken) -> Result<()> {
        self.open_peer_stream_isolated(target_onion, Some(token)).await.map(drop)
    }

    /// Reads an HTTP/1.1 response with header/body OOM bounds and Slowloris idle/rate guards.
    async fn read_http_stream_response<R: tokio::io::AsyncRead + Unpin>(
        stream: &mut R,
        timeout_duration: Duration,
        target: &str,
    ) -> Result<Vec<u8>> {
        Self::read_http_stream_response_bounded(
            stream,
            timeout_duration,
            Duration::from_secs(15),
            Duration::from_secs(5),
            256,
            target,
        )
        .await
    }

    async fn read_http_stream_response_bounded<R: tokio::io::AsyncRead + Unpin>(
        stream: &mut R,
        total_timeout: Duration,
        idle_timeout: Duration,
        rate_grace: Duration,
        min_bytes_per_sec: usize,
        target: &str,
    ) -> Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;

        const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
        const MAX_HTTP_BODY_BYTES: usize = 256 * 1024 * 1024;
        const MAX_HTTP_RESPONSE_BYTES: usize = MAX_HTTP_BODY_BYTES + MAX_HTTP_HEADER_BYTES;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_length: Option<usize> = None;

        let started = tokio::time::Instant::now();
        let deadline = started + total_timeout;

        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let wait_for = remaining.min(idle_timeout);

            let n = match tokio::time::timeout(wait_for, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e).context("Failed reading HTTP response"),
                Err(_) => {
                    bail!("Timed out reading HTTP response from {target} (Slowloris/idle stall)");
                }
            };

            if buf.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                bail!("HTTP response from {target} exceeds 256 MiB safety cap");
            }
            buf.extend_from_slice(&chunk[..n]);

            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    if pos > MAX_HTTP_HEADER_BYTES {
                        bail!("HTTP header from {target} exceeds {MAX_HTTP_HEADER_BYTES} bytes");
                    }
                    header_end = Some(pos);
                    let header_str = String::from_utf8_lossy(&buf[..pos]);
                    for line in header_str.lines() {
                        let trimmed = line.trim();
                        if trimmed.to_ascii_lowercase().starts_with("content-length:") {
                            if let Some((_, len_str)) = trimmed.split_once(':') {
                                let cl = len_str
                                    .trim()
                                    .parse::<usize>()
                                    .map_err(|_| anyhow!("Invalid Content-Length header from {target}"))?;
                                if cl > MAX_HTTP_BODY_BYTES {
                                    bail!("HTTP Content-Length {cl} from {target} exceeds 256 MiB cap");
                                }
                                content_length = Some(cl);
                            }
                        }
                    }
                } else if buf.len() > MAX_HTTP_HEADER_BYTES {
                    bail!("HTTP header from {target} exceeded {MAX_HTTP_HEADER_BYTES} bytes without terminator");
                }
            }

            if let Some(pos) = header_end {
                let body_received = buf.len() - (pos + 4);
                if let Some(cl) = content_length {
                    if body_received >= cl {
                        break;
                    }
                }
            }

            let elapsed = started.elapsed();
            if elapsed >= rate_grace {
                let min_expected = ((elapsed.as_secs_f64() * min_bytes_per_sec as f64) as usize).max(min_bytes_per_sec);
                if buf.len() < min_expected {
                    bail!("HTTP stream from {target} below minimum throughput threshold ({} B in {:?})", buf.len(), elapsed);
                }
            }
        }

        let pos = header_end.ok_or_else(|| anyhow!("Malformed HTTP response from {target}: missing header terminator"))?;
        let header_str = String::from_utf8_lossy(&buf[..pos]);
        let first_line = header_str.lines().next().unwrap_or_default();
        if !first_line.contains("200") {
            bail!("HTTP error from {target}: {first_line}");
        }

        let body = if let Some(cl) = content_length {
            if buf.len() < pos + 4 + cl {
                bail!("Truncated HTTP body from {target}: got {} of {cl} bytes", buf.len().saturating_sub(pos + 4));
            }
            buf[pos + 4..pos + 4 + cl].to_vec()
        } else {
            buf[pos + 4..].to_vec()
        };

        Ok(body)
    }

    /// Sends an HTTP/1.1 POST request to a remote Onion Service over Tor and returns the response body bytes.
    pub async fn post_onion_http(
        &self,
        target_onion: &str,
        port: u16,
        path: &str,
        json_body: &[u8],
    ) -> Result<Vec<u8>> {
        use tokio::io::AsyncWriteExt;

        let target = normalize_onion(target_onion)?;
        let connect_fut = self.client.connect((target.as_str(), port));
        let mut stream = tokio::time::timeout(Duration::from_secs(35), connect_fut)
            .await
            .map_err(|_| anyhow!("Connection to {target}:{port} timed out"))?
            .with_context(|| format!("Could not reach {target}:{port} over Tor"))?;

        let clean_path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        let req = format!(
            "POST {clean_path} HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json_body.len()
        );

        stream.write_all(req.as_bytes()).await.context("Failed writing HTTP request headers")?;
        stream.write_all(json_body).await.context("Failed writing HTTP request body")?;
        stream.flush().await.context("Failed flushing HTTP request")?;

        Self::read_http_stream_response(&mut stream, Duration::from_secs(20), &target).await
    }

    /// Sends an HTTP/1.1 GET request to a remote Onion Service over Tor and returns the response body bytes.
    pub async fn get_onion_http(
        &self,
        target_onion: &str,
        port: u16,
        path: &str,
    ) -> Result<Vec<u8>> {
        use tokio::io::AsyncWriteExt;

        let target = normalize_onion(target_onion)?;
        let connect_fut = self.client.connect((target.as_str(), port));
        let mut stream = tokio::time::timeout(Duration::from_secs(35), connect_fut)
            .await
            .map_err(|_| anyhow!("Connection to {target}:{port} timed out"))?
            .with_context(|| format!("Could not reach {target}:{port} over Tor"))?;

        let clean_path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        let req = format!(
            "GET {clean_path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
        );

        stream.write_all(req.as_bytes()).await.context("Failed writing HTTP GET headers")?;
        stream.flush().await.context("Failed flushing HTTP GET")?;

        Self::read_http_stream_response(&mut stream, Duration::from_secs(120), &target).await
    }

    /// Sends a direct message over the Tor circuit to a remote Onion Service with traffic padding
    /// and optional circuit isolation.
    pub async fn send_direct_message_isolated(
        &self,
        target_onion: &str,
        isolation_token: Option<&arti_client::IsolationToken>,
        payload: &[u8],
    ) -> Result<()> {
        if payload.is_empty() || payload.len() > MAX_CHAT_MESSAGE_BYTES {
            bail!("Message is {} bytes; the limit is {} bytes", payload.len(), MAX_CHAT_MESSAGE_BYTES);
        }
        let mut stream = self.open_peer_stream_isolated(target_onion, isolation_token).await?;

        let payload_len = payload.len();
        // Calibrate total wire size (12B header + payload + padding) to exact multiple of 498B (TOR_CELL_DATA_LEN)
        let total_wire_size = calculate_padded_size(12 + payload_len);
        let padded_size = total_wire_size - 12;
        let pad_len = padded_size - payload_len;

        // Wire framing: Magic (4B) + Payload Length (4B) + Padded Size (4B) + Payload (NB) + Random Padding (PB)
        stream.write_all(&PADDING_MAGIC).await?;
        stream.write_all(&(payload_len as u32).to_le_bytes()).await?;
        stream.write_all(&(padded_size as u32).to_le_bytes()).await?;
        stream.write_all(payload).await?;

        if pad_len > 0 {
            let mut pad_buf = vec![0u8; pad_len.min(65536)];
            let mut remaining = pad_len;
            while remaining > 0 {
                let to_write = remaining.min(pad_buf.len());
                rand::rngs::OsRng.fill_bytes(&mut pad_buf[..to_write]);
                stream.write_all(&pad_buf[..to_write]).await?;
                remaining -= to_write;
            }
        }
        stream.flush().await?;

        // Total wire bytes: 12 bytes header + padded_size
        self.bytes_sent.fetch_add((12 + padded_size) as u64, Ordering::Relaxed);

        Ok(())
    }

    /// Sends a direct message over the Tor circuit to a remote Onion Service with traffic padding
    pub async fn send_direct_message(&self, target_onion: &str, payload: &[u8]) -> Result<()> {
        self.send_direct_message_isolated(target_onion, None, payload).await
    }

    /// Retrieves or generates a persistent circuit isolation token for a specific contact.
    /// Ensures outgoing Tor streams to this contact never share guard/middle/rendezvous circuits
    /// with other contacts.
    pub fn get_or_create_isolation_token(&self, contact_id: &str) -> arti_client::IsolationToken {
        let mut tokens = self.contact_isolation_tokens.lock().unwrap();
        *tokens
            .entry(contact_id.to_string())
            .or_insert_with(arti_client::IsolationToken::new)
    }

    /// Launches a distinct onion service dedicated to a specific contact to eliminate cross-contact
    /// correlation (Bob and Charlie see completely different onion addresses for Alice).
    ///
    /// If `client_auth_pubkey` is provided (32-byte X25519 public key), Tor v3 `restricted_discovery`
    /// client authorization is enabled, encrypting the descriptor so only that authorized client can decrypt
    /// and discover introduction points.
    pub async fn start_contact_onion_service(
        &self,
        contact_id: &str,
        client_auth_pubkey: Option<[u8; 32]>,
    ) -> Result<String> {
        use safelog::DisplayRedacted;
        use tor_hsservice::config::OnionServiceConfigBuilder;
        use tor_hscrypto::pk::HsClientDescEncKey;
        use tor_hsservice::config::restricted_discovery::HsClientNickname;
        use tor_llcrypto::pk::curve25519::PublicKey as Curve25519PublicKey;

        {
            let map = self.contact_onion_services.lock().unwrap();
            if let Some((addr, _)) = map.get(contact_id) {
                return Ok(addr.clone());
            }
        }

        // Derive deterministic nickname from contact_id (alphanumeric slug)
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(contact_id.as_bytes());
        let hash = hasher.finalize();
        let slug_name = format!("c-{}", &hex::encode(hash)[..12]);
        let nickname = slug_name.try_into()?;

        let mut svc_builder = OnionServiceConfigBuilder::default();
        svc_builder.nickname(nickname);
        #[cfg(feature = "hs-pow-full")]
        svc_builder.enable_pow(true);

        if let Some(auth_key_bytes) = client_auth_pubkey {
            let rd = svc_builder.restricted_discovery();
            rd.enabled(true);
            let client_nick: HsClientNickname = "peer".parse()?;
            let curve_pk = Curve25519PublicKey::from(auth_key_bytes);
            let client_desc_key = HsClientDescEncKey::from(curve_pk);
            rd.static_keys().access().push((client_nick, client_desc_key));
        }

        let svc_config = svc_builder
            .build()
            .map_err(|e| anyhow!("Contact onion service config failed: {e}"))?;

        let (onion_svc, rend_requests) = self
            .client
            .launch_onion_service(svc_config)
            .map_err(|e| anyhow!("Contact onion service launch failed: {e}"))?
            .ok_or_else(|| anyhow!("Onion service is disabled in the Tor config"))?;

        let onion_id = onion_svc
            .onion_address()
            .ok_or_else(|| anyhow!("No onion address was generated for contact"))?;
        let addr = onion_id.display_unredacted().to_string();

        self.contact_onion_services
            .lock()
            .unwrap()
            .insert(contact_id.to_string(), (addr.clone(), onion_svc));
        self.spawn_rendezvous_loop(rend_requests);

        Ok(addr)
    }

    /// Instantly revokes and tears down the onion service dedicated to `contact_id`.
    /// Immediately renders that specific onion address non-existent across the Tor network
    /// without affecting any other contact onion services.
    pub fn revoke_contact_onion_service(&self, contact_id: &str) -> bool {
        self.contact_isolation_tokens.lock().unwrap().remove(contact_id);
        self.contact_onion_services.lock().unwrap().remove(contact_id).is_some()
    }

    /// Take the receiver so it can be passed to Tauri's event loop
    pub fn take_receiver(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.incoming_rx.lock().unwrap().take()
    }

    /// Take the transfer event receiver for Tauri file transfer event loop
    pub fn take_transfer_receiver(&self) -> Option<mpsc::Receiver<IncomingTransferEvent>> {
        self.transfer_rx.lock().unwrap().take()
    }

    /// Set download directory for incoming file transfers
    pub fn set_download_dir(&self, dir: PathBuf) {
        *self.download_dir.lock().unwrap() = dir;
    }

    /// Get current download directory for incoming file transfers
    pub fn get_download_dir(&self) -> PathBuf {
        self.download_dir.lock().unwrap().clone()
    }
}

/// Calculates the overall transfer deadline based on payload size:
/// 30s + (payload_len / 50_000s).
pub fn calculate_overall_deadline(payload_len: usize) -> Duration {
    let overall_secs = 30 + (payload_len as u64 / 50_000);
    let overall_millis = ((payload_len as u64 % 50_000) * 1000) / 50_000;
    Duration::from_secs(overall_secs) + Duration::from_millis(overall_millis)
}

/// Read a framed and padded Hermes message from an incoming async stream with standard timeouts.
///
/// Enforces:
/// 1. Strict `HPAD` magic check with `CHUNK_IDLE_TIMEOUT` (30s). Immediate bail on mismatch.
/// 2. Header parsing: `payload_len <= MAX_CHAT_MESSAGE_BYTES` and valid `padded_size`.
/// 3. Dual-tier timeout: 30s chunk idle timeout + size-scaled overall deadline `30s + (payload_len / 50_000s)`.
/// 4. Bounded 8 KiB chunked read loop into a capacity-limited vector to prevent memory pre-allocation DoS.
/// 5. Zero-heap padding drain using a stack buffer.
pub async fn read_framed_message<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<(Vec<u8>, usize)> {
    read_framed_message_with_timeouts(stream, CHUNK_IDLE_TIMEOUT, None).await
}

/// Read a framed and padded Hermes message with configurable timeouts (for testing and custom channels).
pub async fn read_framed_message_with_timeouts<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    chunk_idle_timeout: Duration,
    custom_overall_deadline: Option<Duration>,
) -> Result<(Vec<u8>, usize)> {
    let header_timeout = chunk_idle_timeout.min(HEADER_READ_TIMEOUT);

    // Step 1: Read Magic (4 bytes) with bounded header_timeout
    let mut magic = [0u8; 4];
    tokio::time::timeout(header_timeout, stream.read_exact(&mut magic))
        .await
        .map_err(|_| anyhow!("Timeout reading frame magic"))?
        .context("Failed to read frame magic")?;

    if magic != PADDING_MAGIC {
        bail!("Invalid frame magic; expected HPAD, got {:?}", magic);
    }

    // Step 2: Read payload_len (4 bytes LE) with bounded header_timeout
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(header_timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| anyhow!("Timeout reading payload length"))?
        .context("Failed to read payload length")?;
    let payload_len = u32::from_le_bytes(len_buf) as usize;

    if payload_len == 0 || payload_len > MAX_CHAT_MESSAGE_BYTES {
        bail!("Invalid payload length: {payload_len} (max {MAX_CHAT_MESSAGE_BYTES})");
    }

    // Step 2b: Read padded_size (4 bytes LE) with bounded header_timeout
    let mut pad_buf = [0u8; 4];
    tokio::time::timeout(header_timeout, stream.read_exact(&mut pad_buf))
        .await
        .map_err(|_| anyhow!("Timeout reading padded size"))?
        .context("Failed to read padded size")?;
    let padded_size = u32::from_le_bytes(pad_buf) as usize;

    if padded_size < payload_len || padded_size > MAX_CHAT_MESSAGE_BYTES * 2 {
        bail!("Invalid padded size: {padded_size}");
    }

    // Step 3: Dual-Tier Timeout: Size-scaled overall deadline
    let overall_deadline = custom_overall_deadline.unwrap_or_else(|| calculate_overall_deadline(payload_len));

    // Step 4 & 5: Bounded chunked read loop + zero-heap padding drain within overall deadline
    let read_body = async {
        let mut payload = Vec::with_capacity(payload_len.min(READ_CHUNK_SIZE));
        let mut remaining = payload_len;
        let mut chunk_buf = [0u8; READ_CHUNK_SIZE];

        while remaining > 0 {
            let to_read = remaining.min(chunk_buf.len());
            let n = tokio::time::timeout(chunk_idle_timeout, stream.read(&mut chunk_buf[..to_read]))
                .await
                .map_err(|_| anyhow!("Chunk read idle timeout"))?
                .context("Stream read error")?;
            if n == 0 {
                bail!("Premature EOF reading payload");
            }
            payload.extend_from_slice(&chunk_buf[..n]);
            remaining -= n;
        }

        let pad_len = padded_size - payload_len;
        if pad_len > 0 {
            let mut sink = [0u8; READ_CHUNK_SIZE];
            let mut pad_remaining = pad_len;
            while pad_remaining > 0 {
                let to_read = pad_remaining.min(sink.len());
                let n = tokio::time::timeout(chunk_idle_timeout, stream.read(&mut sink[..to_read]))
                    .await
                    .map_err(|_| anyhow!("Padding read idle timeout"))?
                    .context("Stream read error")?;
                if n == 0 {
                    bail!("Premature EOF draining padding");
                }
                pad_remaining -= n;
            }
        }

        Ok(payload)
    };

    let payload = tokio::time::timeout(overall_deadline, read_body)
        .await
        .map_err(|_| anyhow!("Overall stream deadline exceeded"))??;

    Ok((payload, 12 + padded_size))
}


/// Helper to securely export an onion service private key from Arti's keystore directory
/// into an encrypted buffer for storage in the Argon2id/XChaCha20-Poly1305 Vault.
pub fn export_onion_service_key_for_vault(arti_dir: &Path, nickname: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let key_file = arti_dir
        .join("state")
        .join("keystore")
        .join("hss")
        .join(nickname)
        .join("ks_hs_id.ed25519_expanded_private");
    if !key_file.is_file() {
        bail!("Onion service private key not found at {}", key_file.display());
    }
    let bytes = std::fs::read(&key_file)?;
    Ok(zeroize::Zeroizing::new(bytes))
}

/// Injects an onion service private key into Arti's keystore directory in-memory/on-unlock
/// from vault decrypted material.
pub fn inject_onion_service_key_from_vault(arti_dir: &Path, nickname: &str, key_bytes: &[u8]) -> Result<()> {
    let key_dir = arti_dir
        .join("state")
        .join("keystore")
        .join("hss")
        .join(nickname);
    create_private_dir(&key_dir)?;
    let key_file = key_dir.join("ks_hs_id.ed25519_expanded_private");
    std::fs::write(&key_file, key_bytes)?;
    restrict_dirs(&arti_dir.join("state"))?;
    Ok(())
}

/// Securely scrubs and purges all plaintext onion keys from disk on vault lock or app shutdown,
/// ensuring zero plaintext key residue remains on unencrypted filesystems.
pub fn purge_plaintext_onion_keystores(arti_dir: &Path) -> Result<()> {
    let keystore_dir = arti_dir.join("state").join("keystore").join("hss");
    if keystore_dir.is_dir() {
        // Securely overwrite files before deleting
        for entry in std::fs::read_dir(&keystore_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                for sub in std::fs::read_dir(&path)? {
                    let sub = sub?;
                    let sub_path = sub.path();
                    if sub_path.is_file() {
                        let len = std::fs::metadata(&sub_path)?.len() as usize;
                        let zero_buf = vec![0u8; len];
                        {
                            use std::io::Write;
                            let mut file = std::fs::OpenOptions::new().write(true).open(&sub_path)?;
                            file.write_all(&zero_buf)?;
                            file.sync_all()?;
                        }
                        let _ = std::fs::remove_file(&sub_path);
                    }
                }
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_bridges_parse() {
        for kind in ["obfs4", "snowflake"] {
            for line in builtin_bridges(kind).unwrap() {
                line.parse::<BridgeConfigBuilder>().unwrap_or_else(|e| panic!("{line}: {e}"));
                assert_eq!(bridge_transport(&line), Some(kind));
            }
        }
    }

    #[test]
    fn transport_of_plain_bridge_is_none() {
        assert_eq!(bridge_transport("1.2.3.4:443 0123456789ABCDEF0123456789ABCDEF01234567"), None);
        assert_eq!(bridge_transport("[2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567"), None);
    }

    #[test]
    fn bridge_prefix_and_blank_lines_are_cleaned() {
        let lines = vec!["  Bridge obfs4 1.2.3.4:443 X  ".to_string(), "   ".to_string()];
        assert_eq!(clean_bridge_lines(&lines), vec!["obfs4 1.2.3.4:443 X".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn migrated_key_dirs_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("hermes-migrate-test-{}", std::process::id()));
        let old = base.join("old");
        std::fs::create_dir_all(old.join("ipts")).unwrap();
        std::fs::write(old.join("ks_hs_id.ed25519_expanded_private"), b"key").unwrap();
        let arti = base.join("arti");
        // A state dir left with default permissions (as the first version of this code did).
        std::fs::create_dir_all(arti.join("state")).unwrap();
        std::fs::set_permissions(arti.join("state"), std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(migrate_onion_key_from(&old, &arti).unwrap());
        let key_dir = arti.join("state/keystore/hss/hermes");
        assert_eq!(std::fs::read(key_dir.join("ks_hs_id.ed25519_expanded_private")).unwrap(), b"key");
        for dir in ["state", "state/keystore", "state/keystore/hss", "state/keystore/hss/hermes", "state/keystore/hss/hermes/ipts"] {
            let mode = std::fs::metadata(arti.join(dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{dir}");
        }
        assert!(!migrate_onion_key_from(&old, &arti).unwrap(), "second run copies nothing");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn onion_addresses_are_validated() {
        let host = "a".repeat(56);
        assert_eq!(normalize_onion(&format!(" HTTP://{}.ONION/ ", host.to_uppercase())).unwrap(), format!("{host}.onion"));
        assert!(normalize_onion("example.com").is_err());
        assert!(normalize_onion("abc.onion").is_err());
        assert!(normalize_onion(&format!("{}.onion", "1".repeat(56))).is_err());
    }

    #[test]
    fn test_calculate_padded_size() {
        assert_eq!(calculate_padded_size(10), 498);
        assert_eq!(calculate_padded_size(498), 498);
        assert_eq!(calculate_padded_size(499), 996);
        assert_eq!(calculate_padded_size(996), 996);
        assert_eq!(calculate_padded_size(997), 1992);
        assert_eq!(calculate_padded_size(1992), 1992);
        assert_eq!(calculate_padded_size(1993), 3984);
        assert_eq!(calculate_padded_size(3984), 3984);
        assert_eq!(calculate_padded_size(3985), 7968);
        assert_eq!(calculate_padded_size(7968), 7968);
        assert_eq!(calculate_padded_size(7969), 15936);
        assert_eq!(calculate_padded_size(15936), 15936);
        assert_eq!(calculate_padded_size(15937), 31872);
        assert_eq!(calculate_padded_size(31872), 31872);
        assert_eq!(calculate_padded_size(31873), 63744);
        assert_eq!(calculate_padded_size(63744), 63744);
        assert_eq!(calculate_padded_size(63745), 127488);
        assert_eq!(calculate_padded_size(127488), 127488);
        assert_eq!(calculate_padded_size(127489), 254976);
        assert_eq!(calculate_padded_size(254976), 254976);
        assert_eq!(calculate_padded_size(254977), 509952);
    }

    #[test]
    fn test_tor_cell_data_len_is_498() {
        assert_eq!(TOR_CELL_DATA_LEN, 498);
        for size in [10, 100, 500, 1500, 50000, 250000] {
            assert_eq!(calculate_padded_size(size) % TOR_CELL_DATA_LEN, 0, "All buckets must align to 498-byte cells");
        }
    }

    #[test]
    fn test_vault_onion_keystore_inject_export_purge_lifecycle() {
        let temp_dir = std::env::temp_dir().join(format!("hermes-ks-test-{}", std::process::id()));
        let arti_dir = temp_dir.join("arti");
        std::fs::create_dir_all(&arti_dir).unwrap();

        let dummy_key = vec![0x42u8; 64];
        let nickname = "test_peer_hs";

        // Inject key from vault
        assert!(inject_onion_service_key_from_vault(&arti_dir, nickname, &dummy_key).is_ok());

        // Export key
        let exported = export_onion_service_key_for_vault(&arti_dir, nickname).unwrap();
        assert_eq!(&exported[..], &dummy_key[..]);

        // Purge keystore
        assert!(purge_plaintext_onion_keystores(&arti_dir).is_ok());

        // After purge, export should fail
        assert!(export_onion_service_key_for_vault(&arti_dir, nickname).is_err());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_read_framed_message_success_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);

        let payload = b"Hello, authenticated and padded Tor mesh network!";
        let payload_len = payload.len();
        let padded_size = calculate_padded_size(payload_len);
        let pad_len = padded_size - payload_len;

        let client_task = tokio::spawn(async move {
            client.write_all(&PADDING_MAGIC).await.unwrap();
            client.write_all(&(payload_len as u32).to_le_bytes()).await.unwrap();
            client.write_all(&(padded_size as u32).to_le_bytes()).await.unwrap();
            client.write_all(payload).await.unwrap();
            let padding = vec![0x55u8; pad_len];
            client.write_all(&padding).await.unwrap();
            client.flush().await.unwrap();
        });

        let (recv_payload, wire_bytes) = read_framed_message(&mut server).await.unwrap();
        client_task.await.unwrap();

        assert_eq!(recv_payload, payload);
        assert_eq!(wire_bytes, 12 + padded_size);
    }

    #[tokio::test]
    async fn test_read_framed_message_rejects_missing_hpad_magic() {
        // Test 1: Non-HPAD magic bytes (e.g. b"UNPD")
        {
            let (mut client, mut server) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                client.write_all(b"UNPD").await.unwrap();
                client.write_all(&10u32.to_le_bytes()).await.unwrap();
                client.write_all(&1024u32.to_le_bytes()).await.unwrap();
            });

            let result = read_framed_message(&mut server).await;
            assert!(result.is_err(), "Non-HPAD magic must be rejected");
            let err = result.unwrap_err().to_string();
            assert!(err.contains("Invalid frame magic") || err.contains("HPAD"), "Unexpected err: {err}");
        }

        // Test 2: Legacy unpadded frame where first 4 bytes were payload length
        {
            let (mut client, mut server) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                client.write_all(&128u32.to_le_bytes()).await.unwrap();
                client.write_all(&[0xAA; 128]).await.unwrap();
            });

            let result = read_framed_message(&mut server).await;
            assert!(result.is_err(), "Legacy unpadded frame without HPAD magic must be rejected");
            let err = result.unwrap_err().to_string();
            assert!(err.contains("Invalid frame magic") || err.contains("HPAD"), "Unexpected err: {err}");
        }
    }

    #[tokio::test]
    async fn test_read_framed_message_rejects_oversized_payload() {
        // Case 1: payload_len > MAX_CHAT_MESSAGE_BYTES (256 KiB + 1)
        {
            let (mut client, mut server) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                client.write_all(&PADDING_MAGIC).await.unwrap();
                let oversized = (MAX_CHAT_MESSAGE_BYTES + 1) as u32;
                client.write_all(&oversized.to_le_bytes()).await.unwrap();
                client.write_all(&oversized.to_le_bytes()).await.unwrap();
            });

            let result = read_framed_message(&mut server).await;
            assert!(result.is_err());
            let err = result.unwrap_err().to_string();
            assert!(err.contains("Invalid payload length"), "Unexpected err: {err}");
        }

        // Case 2: payload_len == 0
        {
            let (mut client, mut server) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                client.write_all(&PADDING_MAGIC).await.unwrap();
                client.write_all(&0u32.to_le_bytes()).await.unwrap();
                client.write_all(&1024u32.to_le_bytes()).await.unwrap();
            });

            let result = read_framed_message(&mut server).await;
            assert!(result.is_err());
            let err = result.unwrap_err().to_string();
            assert!(err.contains("Invalid payload length"), "Unexpected err: {err}");
        }

        // Case 3: padded_size < payload_len
        {
            let (mut client, mut server) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                client.write_all(&PADDING_MAGIC).await.unwrap();
                client.write_all(&100u32.to_le_bytes()).await.unwrap();
                client.write_all(&50u32.to_le_bytes()).await.unwrap();
            });

            let result = read_framed_message(&mut server).await;
            assert!(result.is_err());
            let err = result.unwrap_err().to_string();
            assert!(err.contains("Invalid padded size"), "Unexpected err: {err}");
        }

        // Case 4: padded_size > MAX_CHAT_MESSAGE_BYTES * 2
        {
            let (mut client, mut server) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                client.write_all(&PADDING_MAGIC).await.unwrap();
                client.write_all(&100u32.to_le_bytes()).await.unwrap();
                let excessive_pad = (MAX_CHAT_MESSAGE_BYTES * 2 + 1) as u32;
                client.write_all(&excessive_pad.to_le_bytes()).await.unwrap();
            });

            let result = read_framed_message(&mut server).await;
            assert!(result.is_err());
            let err = result.unwrap_err().to_string();
            assert!(err.contains("Invalid padded size"), "Unexpected err: {err}");
        }
    }

    #[tokio::test]
    async fn test_read_framed_message_chunk_idle_timeout() {
        let (mut client, mut server) = tokio::io::duplex(1024);

        // Client sends magic, headers, and 10 bytes of a declared 100-byte payload, then stalls
        client.write_all(&PADDING_MAGIC).await.unwrap();
        client.write_all(&100u32.to_le_bytes()).await.unwrap();
        client.write_all(&1024u32.to_le_bytes()).await.unwrap();
        client.write_all(&[42u8; 10]).await.unwrap();

        // Test with 50ms chunk idle timeout to deterministically verify stall detection
        let res = read_framed_message_with_timeouts(&mut server, Duration::from_millis(50), None).await;
        assert!(res.is_err(), "Slowloris chunk stall must be rejected by idle timeout");
        let err = res.unwrap_err().to_string();
        assert!(err.contains("idle timeout") || err.contains("timed out"), "Unexpected err: {err}");
    }

    #[tokio::test]
    async fn test_read_framed_message_overall_deadline() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let payload_len: usize = 50_000;
        let padded_size: usize = calculate_padded_size(payload_len);

        let client_task = tokio::spawn(async move {
            client.write_all(&PADDING_MAGIC).await.unwrap();
            client.write_all(&(payload_len as u32).to_le_bytes()).await.unwrap();
            client.write_all(&(padded_size as u32).to_le_bytes()).await.unwrap();

            // Trickle small chunks with 20ms delays (below chunk idle timeout of 5s)
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                if client.write_all(&[42u8; 1000]).await.is_err() {
                    break;
                }
            }
        });

        // Use a 50ms overall deadline with 5s chunk idle timeout
        let res = read_framed_message_with_timeouts(
            &mut server,
            Duration::from_secs(5),
            Some(Duration::from_millis(50)),
        ).await;

        assert!(res.is_err(), "Byte trickle Slowloris must fail overall deadline");
        let err = res.unwrap_err().to_string();
        assert!(
            err.contains("Overall stream deadline exceeded") || err.contains("deadline exceeded"),
            "Unexpected err: {err}"
        );

        let _ = client_task.await;
    }

    #[test]
    fn test_overall_deadline_calculation() {
        let d0 = calculate_overall_deadline(0);
        assert_eq!(d0, Duration::from_secs(30));
        let d50k = calculate_overall_deadline(50_000);
        assert_eq!(d50k, Duration::from_secs(31));
        let d256k = calculate_overall_deadline(256 * 1024);
        assert_eq!(d256k, Duration::from_secs(35) + Duration::from_millis(242));
    }

    #[tokio::test]
    async fn test_stream_semaphore_concurrency_cap_and_drop() {
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_STREAMS));
        assert_eq!(sem.available_permits(), MAX_CONCURRENT_STREAMS);

        let mut permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_STREAMS {
            let permit = sem.clone().try_acquire_owned();
            assert!(permit.is_ok(), "Should acquire up to MAX_CONCURRENT_STREAMS permits");
            permits.push(permit.unwrap());
        }

        assert_eq!(sem.available_permits(), 0);

        // Excess permit attempt must fail without blocking or panicking
        let excess_attempt = sem.clone().try_acquire_owned();
        assert!(excess_attempt.is_err(), "Excess connection attempt must be rejected");

        // Release 1 permit
        permits.pop();
        assert_eq!(sem.available_permits(), 1);

        // Now an incoming stream can acquire the released permit
        let new_permit = sem.clone().try_acquire_owned();
        assert!(new_permit.is_ok());

        // Clean drop of all permits returns capacity to MAX_CONCURRENT_STREAMS
        drop(permits);
        drop(new_permit);
        assert_eq!(sem.available_permits(), MAX_CONCURRENT_STREAMS);
    }

    #[tokio::test]
    async fn test_prefixed_stream_poll_read_and_into_inner() {
        let (mut client, server) = tokio::io::duplex(64);
        let prefix = *b"HERM";
        let mut stream = PrefixedStream::new(prefix, server);

        client.write_all(b"123456").await.unwrap();

        // Read 2 bytes (should get "HE")
        let mut buf2 = [0u8; 2];
        stream.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"HE");

        // Read 4 bytes (should get "RM" from prefix + "12" from inner)
        let mut buf4 = [0u8; 4];
        stream.read_exact(&mut buf4).await.unwrap();
        assert_eq!(&buf4, b"RM12");

        // Read remaining from inner ("3456")
        let mut buf_rem = [0u8; 4];
        stream.read_exact(&mut buf_rem).await.unwrap();
        assert_eq!(&buf_rem, b"3456");
    }

    #[tokio::test]
    async fn test_handle_multiplexed_stream_chat_routing() {
        let (mut client, server) = tokio::io::duplex(1024);
        let (tx, mut rx) = mpsc::channel(10);
        let (transfer_tx, _transfer_rx) = mpsc::channel(10);
        let temp_dir = std::env::temp_dir();
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let authorized_contacts = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let pending_approvals = Arc::new(Mutex::new(std::collections::HashMap::new()));

        let chat_payload = b"Hello Hermes Chat!";
        let client_task = tokio::spawn(async move {
            let padded_size = calculate_padded_size(chat_payload.len());
            client.write_all(&PADDING_MAGIC).await.unwrap();
            client.write_all(&(chat_payload.len() as u32).to_le_bytes()).await.unwrap();
            client.write_all(&(padded_size as u32).to_le_bytes()).await.unwrap();
            client.write_all(chat_payload).await.unwrap();
            let pad_len = padded_size - chat_payload.len();
            if pad_len > 0 {
                client.write_all(&vec![0u8; pad_len]).await.unwrap();
            }
        });

        handle_multiplexed_stream(
            server,
            &tx,
            &transfer_tx,
            &temp_dir,
            &bytes_recv,
            &authorized_contacts,
            &pending_approvals,
        )
        .await;
        client_task.await.unwrap();

        let received = rx.recv().await.expect("Should route to chat incoming_tx");
        assert_eq!(received, chat_payload);
        assert!(bytes_recv.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn test_handle_multiplexed_stream_drops_unknown_magic_and_eof() {
        // Unknown magic
        let (mut client1, server1) = tokio::io::duplex(1024);
        let (tx1, mut rx1) = mpsc::channel(10);
        let (transfer_tx1, mut transfer_rx1) = mpsc::channel(10);
        let temp_dir = std::env::temp_dir();
        let bytes_recv1 = Arc::new(AtomicU64::new(0));
        let authorized_contacts1 = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let pending_approvals1 = Arc::new(Mutex::new(std::collections::HashMap::new()));

        let c1 = tokio::spawn(async move {
            client1.write_all(b"UNKN123456").await.unwrap();
        });
        handle_multiplexed_stream(
            server1,
            &tx1,
            &transfer_tx1,
            &temp_dir,
            &bytes_recv1,
            &authorized_contacts1,
            &pending_approvals1,
        )
        .await;
        c1.await.unwrap();
        assert!(rx1.try_recv().is_err());
        assert!(transfer_rx1.try_recv().is_err());

        // EOF / closed stream before 4 bytes
        let (client2, server2) = tokio::io::duplex(1024);
        drop(client2);
        let (tx2, mut rx2) = mpsc::channel(10);
        let (transfer_tx2, mut transfer_rx2) = mpsc::channel(10);
        let bytes_recv2 = Arc::new(AtomicU64::new(0));
        let authorized_contacts2 = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let pending_approvals2 = Arc::new(Mutex::new(std::collections::HashMap::new()));

        handle_multiplexed_stream(
            server2,
            &tx2,
            &transfer_tx2,
            &temp_dir,
            &bytes_recv2,
            &authorized_contacts2,
            &pending_approvals2,
        )
        .await;
        assert!(rx2.try_recv().is_err());
        assert!(transfer_rx2.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_handle_multiplexed_stream_file_requires_contact_and_approval() {
        let sender = crate::create_identity("s_pass", "alice@test.local", "ecc").unwrap();
        let tid = [0x42; 8];
        let mut manifest = TransferManifest {
            transfer_id: tid,
            filename: "secret.txt".to_string(),
            file_len: 128,
            mime_type: "text/plain".to_string(),
            mode: crate::transfer::TransferMode::Standard,
            root_hash: [0x11; 32],
            chunk_size: crate::transfer::STANDARD_CHUNK_SIZE as u32,
            total_chunks: 1,
            chunk_hashes: vec![[0x22; 32]],
            max_circuits: 1,
            sender_pubkey: sender.public_key.bytes.clone(),
            signature: Vec::new(),
        };
        manifest.sign(&sender.unmask_private_key(), "s_pass").unwrap();

        // Case 1: empty authorized_contacts -> rejected immediately without disk creation
        let temp_dir = std::env::temp_dir().join(format!("hermes_mesh_gate_{}", hex::encode(&rand::random::<[u8; 4]>())));
        let dl_empty = temp_dir.join("empty_contacts");
        let (mut c1, s1) = tokio::io::duplex(8192);
        let (tx1, _rx1) = mpsc::channel(4);
        let (t_tx1, mut t_rx1) = mpsc::channel(4);
        let bytes1 = Arc::new(AtomicU64::new(0));
        let auth1 = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let pend1 = Arc::new(Mutex::new(std::collections::HashMap::new()));

        let m1 = manifest.clone();
        let writer1 = tokio::spawn(async move {
            crate::transfer::write_manifest_frame(&mut c1, &m1).await.unwrap();
        });
        handle_multiplexed_stream(s1, &tx1, &t_tx1, &dl_empty, &bytes1, &auth1, &pend1).await;
        writer1.await.unwrap();
        assert!(!dl_empty.exists());
        match t_rx1.recv().await {
            Some(IncomingTransferEvent::Error(_)) => {}
            other => panic!("Expected rejection Error, got {other:?}"),
        }

        // Case 2: authorized sender + user Decline via pending_approvals -> Request emitted, ABORT returned, no disk dir
        let dl_declined = temp_dir.join("declined_dir");
        let (mut c2, s2) = tokio::io::duplex(16384);
        let (tx2, _rx2) = mpsc::channel(4);
        let (t_tx2, mut t_rx2) = mpsc::channel(4);
        let bytes2 = Arc::new(AtomicU64::new(0));
        let auth2 = Arc::new(tokio::sync::RwLock::new(vec![sender.public_key.clone()]));
        let pend2 = Arc::new(Mutex::new(std::collections::HashMap::<
            [u8; 8],
            tokio::sync::oneshot::Sender<crate::transfer::IncomingTransferDecision>,
        >::new()));

        let m2 = manifest.clone();
        let client2 = tokio::spawn(async move {
            crate::transfer::write_manifest_frame(&mut c2, &m2).await.unwrap();
            crate::transfer::read_ack_frame(&mut c2, &m2.transfer_id, std::time::Duration::from_secs(2))
                .await
                .unwrap()
        });

        let pend2_clone = Arc::clone(&pend2);
        let responder = tokio::spawn(async move {
            match t_rx2.recv().await {
                Some(IncomingTransferEvent::Request { manifest: req_m }) => {
                    assert_eq!(req_m.transfer_id, tid);
                    let sender_ch = pend2_clone.lock().unwrap().remove(&req_m.transfer_id).unwrap();
                    sender_ch.send(crate::transfer::IncomingTransferDecision::Decline).unwrap();
                }
                other => panic!("Expected IncomingTransferEvent::Request, got {other:?}"),
            }
            match t_rx2.recv().await {
                Some(IncomingTransferEvent::Error(_)) => {}
                other => panic!("Expected decline Error event, got {other:?}"),
            }
        });

        handle_multiplexed_stream(s2, &tx2, &t_tx2, &dl_declined, &bytes2, &auth2, &pend2).await;
        let (ack_type, _) = client2.await.unwrap();
        responder.await.unwrap();
        assert_eq!(ack_type, crate::transfer::FRAME_TYPE_TRANSFER_ABORT);
        assert!(!dl_declined.exists());

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_handle_multiplexed_stream_noise_xx_trusted_and_murmur_and_onboarding() {
        let alice = crate::create_identity("alice_p", "alice@mesh.test", "ecc").unwrap();
        let bob = crate::create_identity("bob_p", "bob@mesh.test", "ecc").unwrap();
        let charlie = crate::create_identity("charlie_p", "charlie@mesh.test", "ecc").unwrap();

        let alice_fp = crate::public_key_fingerprint(&alice.public_key).unwrap();
        let bob_fp = crate::public_key_fingerprint(&bob.public_key).unwrap();
        let charlie_fp = crate::public_key_fingerprint(&charlie.public_key).unwrap();

        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();
        let charlie_noise = NoiseStaticKeypair::generate().unwrap();

        let precomputed_bob = crate::session::pack_handshake_auth_payload(
            &bob.unmask_private_key(),
            "bob_p",
            &bob_fp,
            &bob_noise.public,
        )
        .unwrap();

        let (tx, mut rx) = mpsc::channel(16);
        let (transfer_tx, _transfer_rx) = mpsc::channel(8);
        let ctx = MultiplexContext {
            tx,
            transfer_tx,
            download_dir: Arc::new(Mutex::new(std::env::temp_dir())),
            bytes_recv: Arc::new(AtomicU64::new(0)),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            authorized_contacts: Arc::new(tokio::sync::RwLock::new(vec![alice.public_key.clone()])),
            pending_approvals: Arc::new(Mutex::new(HashMap::new())),
            transfer_hub: Arc::new(IncomingParallelTransferHub::new()),
            noise_static_key: bob_noise.clone(),
            noise_identity: Arc::new(tokio::sync::RwLock::new(Some(NoiseNodeIdentity::new(
                (*bob.unmask_private_key()).clone(),
                bob.public_key.clone(),
                "bob_p",
                bob_fp,
                precomputed_bob,
            )))),
            murmur: Arc::new(MurmurEngine::new(MurmurConfig::default())),
            noise_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };

        // 1. Trusted peer (Alice) sends data + cover frame + rekey -> DATA delivered & Murmur metrics updated
        let (mut c_alice, s_alice) = tokio::io::duplex(64 * 1024);
        let ctx_1 = ctx.clone();
        let bob_task_1 = tokio::spawn(async move {
            handle_multiplexed_stream_with_ctx(s_alice, &ctx_1).await;
        });

        let (_peer, mut alice_sess) = crate::session::handshake_as_initiator(
            &mut c_alice,
            &alice_noise,
            &alice.unmask_private_key(),
            "alice_p",
            &alice_fp,
            &[bob.public_key.clone()],
            Some(&bob_fp),
        )
        .await
        .unwrap();

        alice_sess.write_frame(&mut c_alice, FRAME_TYPE_COVER, b"cover-pad").await.unwrap();
        alice_sess.rekey(&mut c_alice).await.unwrap();
        alice_sess.write_frame(&mut c_alice, FRAME_TYPE_DATA, b"noise-trusted-msg").await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"noise-trusted-msg");
        assert_eq!(ctx.murmur.metrics.lock().unwrap().cover_frames_received, 1);

        let _ = alice_sess.write_frame(&mut c_alice, FRAME_TYPE_CLOSE, &[]).await;
        drop(c_alice);
        bob_task_1.await.unwrap();

        // 2. Unknown peer (Charlie) pinned to Bob's commitment cannot send regular chat over Onboarding
        let bob_onion_pk = [0x44u8; 32];
        let bob_client_auth = [0x33u8; 32];
        let bob_commitment = crate::hermes_id::compute_bundle_commitment(
            &bob_onion_pk,
            &bob_fp,
            &bob_noise.public,
            &bob_client_auth,
        );

        let (mut c_charlie_bad, s_charlie_bad) = tokio::io::duplex(64 * 1024);
        let ctx_2 = ctx.clone();
        let bob_task_2 = tokio::spawn(async move {
            handle_multiplexed_stream_with_ctx(s_charlie_bad, &ctx_2).await;
        });
        let (_raw, _np, mut ch_sess_bad) = crate::session::handshake_as_initiator_for_commitment(
            &mut c_charlie_bad,
            &charlie_noise,
            &charlie.unmask_private_key(),
            "charlie_p",
            &charlie_fp,
            &bob_onion_pk,
            &bob_client_auth,
            &bob_commitment,
        )
        .await
        .unwrap();
        ch_sess_bad
            .write_frame(&mut c_charlie_bad, FRAME_TYPE_DATA, br#"{"type":"text","text":"unauthorized"}"#)
            .await
            .unwrap();
        bob_task_2.await.unwrap();
        assert!(rx.try_recv().is_err(), "Onboarding must drop non-connect_request traffic");

        // 3. Unknown peer (Charlie) sending self-authenticated connect_request -> re-encrypted for UI
        let (mut c_charlie_ok, s_charlie_ok) = tokio::io::duplex(64 * 1024);
        let ctx_3 = ctx.clone();
        let bob_task_3 = tokio::spawn(async move {
            handle_multiplexed_stream_with_ctx(s_charlie_ok, &ctx_3).await;
        });
        let (_raw, _np, mut ch_sess_ok) = crate::session::handshake_as_initiator_for_commitment(
            &mut c_charlie_ok,
            &charlie_noise,
            &charlie.unmask_private_key(),
            "charlie_p",
            &charlie_fp,
            &bob_onion_pk,
            &bob_client_auth,
            &bob_commitment,
        )
        .await
        .unwrap();
        let connect_json = serde_json::json!({
            "type": "connect_request",
            "pubHex": hex::encode(&charlie.public_key.bytes),
            "text": "Hi Bob, connect via Noise_XX",
        });
        let connect_bytes = serde_json::to_vec(&connect_json).unwrap();
        ch_sess_ok
            .write_frame(&mut c_charlie_ok, FRAME_TYPE_DATA, &connect_bytes)
            .await
            .unwrap();
        bob_task_3.await.unwrap();

        let forwarded = rx.recv().await.expect("Validated onboarding connect_request should reach UI queue");
        let decrypted = crate::decrypt_message(&forwarded, &bob.unmask_private_key(), "bob_p").unwrap();
        assert_eq!(decrypted, connect_bytes);
    }

    #[tokio::test]
    async fn test_handle_multiplexed_stream_routes_hctp_join_to_hub() {
        let (tx, _rx) = mpsc::channel(4);
        let (transfer_tx, _transfer_rx) = mpsc::channel(4);
        let hub = Arc::new(IncomingParallelTransferHub::new());
        let tid = [0xAAu8; 8];
        let auth_key = [0x55u8; 32];
        let mut join_rx = hub.register(tid, auth_key);

        let ctx = MultiplexContext {
            tx,
            transfer_tx,
            download_dir: Arc::new(Mutex::new(std::env::temp_dir())),
            bytes_recv: Arc::new(AtomicU64::new(0)),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            authorized_contacts: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            pending_approvals: Arc::new(Mutex::new(HashMap::new())),
            transfer_hub: Arc::clone(&hub),
            noise_static_key: NoiseStaticKeypair::generate().unwrap(),
            noise_identity: Arc::new(tokio::sync::RwLock::new(None)),
            murmur: Arc::new(MurmurEngine::new(MurmurConfig::default())),
            noise_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };

        let (mut client, server) = tokio::io::duplex(8192);
        let ctx_srv = ctx.clone();
        let srv_task = tokio::spawn(async move {
            handle_multiplexed_stream_with_ctx(server, &ctx_srv).await;
        });

        let tag = crate::transfer::compute_circuit_join_tag(&auth_key, &tid, 1);
        crate::transfer::write_join_frame(&mut client, &tid, 1, &tag).await.unwrap();
        let (ack_type, ack_idx) = crate::transfer::read_ack_frame(&mut client, &tid, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(ack_type, crate::transfer::FRAME_TYPE_CIRCUIT_JOIN_ACK);
        assert_eq!(ack_idx, 1);

        srv_task.await.unwrap();
        let (joined_idx, _stream) = join_rx.recv().await.expect("HCTP stream must reach transfer_hub");
        assert_eq!(joined_idx, 1);
    }

    #[tokio::test]
    async fn test_read_http_stream_response_bounded_oom_and_slowloris() {
        // 1. Rejects oversized Content-Length (>256 MiB) immediately without buffering body
        let (mut c1, mut s1) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = c1
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 536870912\r\n\r\n")
                .await;
        });
        let err1 = TorMeshNode::read_http_stream_response(&mut s1, Duration::from_secs(2), "admin.onion")
            .await
            .unwrap_err();
        assert!(err1.to_string().contains("256 MiB cap"), "Got: {err1}");

        // 2. Rejects header flood >16 KiB without \r\n\r\n
        let (mut c2, mut s2) = tokio::io::duplex(32 * 1024);
        tokio::spawn(async move {
            let flood = vec![b'A'; 20 * 1024];
            let _ = c2.write_all(&flood).await;
        });
        let err2 = TorMeshNode::read_http_stream_response(&mut s2, Duration::from_secs(2), "admin.onion")
            .await
            .unwrap_err();
        assert!(err2.to_string().contains("exceeded"), "Got: {err2}");

        // 3. Stops Slowloris byte-drip below minimum throughput threshold
        let (mut c3, mut s3) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = c3.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n").await;
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                if c3.write_all(b"X").await.is_err() {
                    break;
                }
            }
        });
        let err3 = TorMeshNode::read_http_stream_response_bounded(
            &mut s3,
            Duration::from_secs(5),
            Duration::from_millis(500),
            Duration::from_millis(80),
            4096,
            "admin.onion",
        )
        .await
        .unwrap_err();
        assert!(err3.to_string().contains("minimum throughput"), "Got: {err3}");
    }

    #[tokio::test]
    async fn test_tor_node_status_no_fake_relays_and_client_auth_keystore() {
        let temp_dir = std::env::temp_dir().join(format!("hermes_node_unit_{}", hex::encode(&rand::random::<[u8; 4]>())));
        let dirs = NodeDirs {
            pt_state: temp_dir.join("pt_state"),
            arti: Some(temp_dir.join("arti")),
        };
        let node = TorMeshNode::new(&[], dirs).await.unwrap();

        // Status must report ZERO fabricated hops when not bootstrapped / no live tunnel built
        let status = node.status();
        assert!(status.circuit_hops.is_empty(), "No fake hops permitted before real tunnel use");

        // Verify Restricted Discovery private key registration / lookup / removal against TorClient KeyMgr
        let peer_onion_pk = [0x61u8; 32];
        let peer_onion = crate::hermes_id::onion_address_from_pubkey(&peer_onion_pk);
        let registered_pub = node.register_peer_client_auth_secret(&peer_onion, None).unwrap();
        assert_eq!(registered_pub, node.client_auth_public_key());
        assert!(node.remove_peer_client_auth_secret(&peer_onion).unwrap());
        assert!(!node.remove_peer_client_auth_secret(&peer_onion).unwrap());

        drop(node);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
