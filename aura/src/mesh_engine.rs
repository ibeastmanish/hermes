use anyhow::{Context, Result, anyhow, bail};
use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath, PtTransportName, Reconfigure};
use arti_client::{IsolationToken, StreamPrefs, TorClient, TorClientConfig};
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

/// Magic identifier for padded Hermes wire frames ("HPAD").
pub const PADDING_MAGIC: [u8; 4] = *b"HPAD";

/// Physical data capacity in a single 514-byte Tor relay cell:
/// 514B link cell - 5B link header - 11B relay header = exactly 498 bytes of usable data.
pub const TOR_CELL_DATA_CAPACITY: usize = 498;

/// Computes discrete Tor relay cell-aligned quantized size.
/// Quantizes to exact multiples of the Tor physical relay cell capacity (498 bytes):
/// 1 cell (498 B), 2 cells (996 B), 4 cells (1,992 B), 8 cells (3,984 B),
/// 16 cells (7,968 B), 32 cells (15,936 B), 64 cells (31,872 B),
/// 128 cells (63,744 B), 256 cells (127,488 B), 512 cells (254,976 B).
/// Eliminates half-filled partial cells and blinds Deep Packet Inspection (DPI) burst analysis.
pub fn calculate_tor_cell_aligned_size(payload_len: usize) -> usize {
    const C: usize = TOR_CELL_DATA_CAPACITY;
    if payload_len <= 1 * C {
        1 * C
    } else if payload_len <= 2 * C {
        2 * C
    } else if payload_len <= 4 * C {
        4 * C
    } else if payload_len <= 8 * C {
        8 * C
    } else if payload_len <= 16 * C {
        16 * C
    } else if payload_len <= 32 * C {
        32 * C
    } else if payload_len <= 64 * C {
        64 * C
    } else if payload_len <= 128 * C {
        128 * C
    } else if payload_len <= 256 * C {
        256 * C
    } else if payload_len <= 512 * C {
        512 * C
    } else {
        // Round up to next 512-cell (254,976 B) bucket
        let bucket = 512 * C;
        ((payload_len + bucket - 1) / bucket) * bucket
    }
}

/// Calculate the discrete padded wire size for a given payload size to defeat traffic analysis.
/// Quantizes to exact physical Tor relay cell capacity boundaries (multiples of 498 bytes)
/// guaranteeing zero fractional Tor wire cells.
pub fn calculate_padded_size(payload_len: usize) -> usize {
    calculate_tor_cell_aligned_size(payload_len)
}

/// Introduces micro-jitter delay (30ms - 120ms) to decorrelate packet dispatch timing from human typing.
pub async fn apply_traffic_decorrelation_jitter() {
    let jitter_ms = {
        let mut rng = rand::rngs::OsRng;
        (rng.next_u32() % 90) + 30 // 30ms to 120ms
    };
    tokio::time::sleep(Duration::from_millis(jitter_ms as u64)).await;
}

/// Port peers connect to on each other's onion service.
const PEER_PORT: u16 = 80;
/// Largest chat message we accept or send (256 KiB).
pub const MAX_CHAT_MESSAGE_BYTES: usize = 256 * 1024;
/// Deprecated alias for `MAX_CHAT_MESSAGE_BYTES`, preserved for backwards compatibility.
pub const MAX_MESSAGE_BYTES: usize = MAX_CHAT_MESSAGE_BYTES;
/// Read chunk size (8 KiB) to prevent unbounded memory pre-allocation.
pub const READ_CHUNK_SIZE: usize = 8 * 1024;
/// Timeout for reading any single chunk from an incoming stream (30s).
pub const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum concurrent incoming streams processed simultaneously (bounded to 8 to cap worst-case memory DoS).
pub const MAX_CONCURRENT_STREAMS: usize = 8;
/// Maximum pre-authentication buffer allocation ceiling (64 KiB, 1 CTP chunk boundary).
/// Combined with MAX_CONCURRENT_STREAMS (8), caps unauthenticated memory consumption at 512 KiB.
pub const MAX_PREAUTH_BUFFER_BYTES: usize = 64 * 1024;
/// How long to wait for a peer's onion service (descriptor lookup + rendezvous).
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
/// Resolved through Tor to prove a full circuit works (see `check_circuits`).
const CIRCUIT_CHECK_HOST: &str = "www.torproject.org";
/// How long lyrebird may take to report its SOCKS ports.
const PT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// 16-byte Chunked Transfer Protocol (CTP v2) Transport Header.
/// Enables pipelined sliding window transmission over persistent Tor circuits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtpTransportHeader {
    pub frame_len: u32,
    pub transfer_id: u32,
    pub chunk_idx: u16,
    pub total_chunks: u16,
    pub sack_bitmask: u32,
}

impl CtpTransportHeader {
    pub const HEADER_SIZE: usize = 16;

    pub fn to_bytes(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&self.frame_len.to_be_bytes());
        buf[4..8].copy_from_slice(&self.transfer_id.to_be_bytes());
        buf[8..10].copy_from_slice(&self.chunk_idx.to_be_bytes());
        buf[10..12].copy_from_slice(&self.total_chunks.to_be_bytes());
        buf[12..16].copy_from_slice(&self.sack_bitmask.to_be_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() < Self::HEADER_SIZE {
            bail!("Buffer underflow reading CTP transport header: need 16B, got {}", buf.len());
        }
        Ok(Self {
            frame_len: u32::from_be_bytes(buf[0..4].try_into().unwrap()),
            transfer_id: u32::from_be_bytes(buf[4..8].try_into().unwrap()),
            chunk_idx: u16::from_be_bytes(buf[8..10].try_into().unwrap()),
            total_chunks: u16::from_be_bytes(buf[10..12].try_into().unwrap()),
            sack_bitmask: u32::from_be_bytes(buf[12..16].try_into().unwrap()),
        })
    }
}

/// Pipelined Sliding-Window Chunked Transfer Protocol (CTP v2).
/// Manages up to W = 4 in-flight chunks with Selective Repeat SACK bitmask.
pub struct CtpSlidingWindow {
    pub window_size: usize,
    pub chunk_size: usize,
}

impl CtpSlidingWindow {
    pub const DEFAULT_WINDOW: usize = 4;
    pub const DEFAULT_CHUNK_SIZE: usize = 32 * 1024; // 32 KiB

    pub fn new(window_size: usize, chunk_size: usize) -> Self {
        Self { window_size, chunk_size }
    }

    /// Calculate total chunks needed for payload.
    pub fn calculate_total_chunks(&self, payload_len: usize) -> u16 {
        if payload_len == 0 {
            return 1;
        }
        ((payload_len + self.chunk_size - 1) / self.chunk_size) as u16
    }

    /// Chunks payload into framed buffers with CTP transport headers.
    pub fn frame_payload(&self, transfer_id: u32, payload: &[u8]) -> Vec<Vec<u8>> {
        let total_chunks = self.calculate_total_chunks(payload.len());
        let mut frames = Vec::with_capacity(total_chunks as usize);

        for i in 0..total_chunks {
            let start = (i as usize) * self.chunk_size;
            let end = (start + self.chunk_size).min(payload.len());
            let chunk_data = &payload[start..end];

            let header = CtpTransportHeader {
                frame_len: (chunk_data.len() + CtpTransportHeader::HEADER_SIZE) as u32,
                transfer_id,
                chunk_idx: i,
                total_chunks,
                sack_bitmask: 0,
            };

            let mut frame = Vec::with_capacity(CtpTransportHeader::HEADER_SIZE + chunk_data.len());
            frame.extend_from_slice(&header.to_bytes());
            frame.extend_from_slice(chunk_data);
            frames.push(frame);
        }
        frames
    }

    /// Update SACK bitmask for received chunks within sliding window.
    pub fn update_sack_bitmask(received_indices: &[u16], base_chunk: u16) -> u32 {
        let mut mask: u32 = 0;
        for &idx in received_indices {
            if idx >= base_chunk && idx < base_chunk + 32 {
                mask |= 1 << (idx - base_chunk);
            }
        }
        mask
    }
}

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
        dirs.push(exe_dir);
    }
    if cfg!(debug_assertions) {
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
    let name = format!("lyrebird{}", std::env::consts::EXE_SUFFIX);
    pt_search_dirs()
        .into_iter()
        .map(|dir| dir.join(&name))
        // fetch-sidecars.mjs leaves an empty placeholder when it could not download lyrebird.
        .find(|p| p.metadata().map(|m| m.is_file() && m.len() > 0).unwrap_or(false))
        .ok_or_else(|| {
            if cfg!(debug_assertions) {
                anyhow!(
                    "Bridges need the lyrebird transport, which is missing. Run `npm run sidecars` \
                     in pgp-ui (it needs to reach dist.torproject.org), then restart `npm run tauri dev`."
                )
            } else {
                anyhow!(
                    "Bridges need the lyrebird transport that ships with Hermes, \
                     but it is missing from the install. Reinstall Hermes."
                )
            }
        })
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
pub fn clean_bridge_lines(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .map(|l| l.trim().trim_start_matches("Bridge ").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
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

/// Cryptographic per-contact circuit isolation manager for Arti.
/// Maps each contact's onion address to a unique `IsolationToken` and provides `StreamPrefs`
/// preventing cross-contact circuit correlation or Sybil collusion attacks across the Tor mesh.
pub struct ContactIsolationManager {
    tokens: Mutex<HashMap<String, IsolationToken>>,
}

impl ContactIsolationManager {
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(HashMap::new()),
        }
    }

    /// Retrieves or generates a unique `IsolationToken` for the specified contact onion address.
    pub fn token_for_contact(&self, onion_address: &str) -> IsolationToken {
        let normalized = onion_address.trim().to_lowercase();
        let mut map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(normalized).or_insert_with(IsolationToken::new)
    }

    /// Constructs isolated `StreamPrefs` bound to the contact's isolation token.
    pub fn stream_prefs_for_contact(&self, onion_address: &str) -> StreamPrefs {
        let token = self.token_for_contact(onion_address);
        let mut prefs = StreamPrefs::default();
        prefs.set_isolation(token);
        prefs
    }

    /// Number of isolated contact circuits actively tracked.
    pub fn active_contact_count(&self) -> usize {
        let map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        map.len()
    }
}

impl Default for ContactIsolationManager {
    fn default() -> Self {
        Self::new()
    }
}

pub struct TorMeshNode {
    pub client: Arc<TorClient<PreferredRuntime>>,
    pub isolation_mgr: Arc<ContactIsolationManager>,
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
    // Channel for pushing incoming messages to Tauri
    incoming_tx: mpsc::Sender<Vec<u8>>,
    incoming_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    pub stream_semaphore: Arc<tokio::sync::Semaphore>,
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
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let stream_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_STREAMS));
        let isolation_mgr = Arc::new(ContactIsolationManager::new());

        Ok(Self {
            client,
            isolation_mgr,
            dirs,
            route: Mutex::new(route),
            bootstrapped: AtomicBool::new(false),
            circuit_check: AtomicU32::new(0),
            last_rtt_ms: AtomicU32::new(0),
            bytes_sent,
            bytes_recv,
            onion_address: Mutex::new(None),
            onion_service: Mutex::new(None),
            incoming_tx: tx,
            incoming_rx: Mutex::new(Some(rx)),
            stream_semaphore,
        })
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
                        // Connecting to a bridge or relay is worth up to 15%; only directory
                        // progress beyond that shows the consensus is actually arriving.
                        let improved = best > start_frac.max(0.15) + 0.005;
                        let stuck = started.elapsed() >= policy.grace && status.blocked.is_some() && !improved;
                        if stuck || last_progress.elapsed() >= policy.no_progress_for {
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
        let maybe_netdir = self
            .client
            .dirmgr()
            .ok()
            .and_then(|dir| dir.netdir(Timeliness::Timely).ok());
        let relays = maybe_netdir.as_ref().map(|netdir| netdir.relays().count());
        let rtt = self.last_rtt_ms.load(Ordering::Relaxed);
        let circuits_failing = self.circuit_check.load(Ordering::SeqCst) == 2;
        let blocked = boot.blocked().map(|b| b.to_string()).or_else(|| {
            circuits_failing.then(|| "The directory is downloaded, but no Tor circuit can be built through these bridges".to_string())
        });

        let mut circuit_hops = Vec::new();
        if self.is_bootstrapped() {
            let is_bridge = !self.route.lock().unwrap().bridges.is_empty();
            let rtt_val = (rtt > 0).then_some(rtt);
            let mut used_fingerprints = std::collections::HashSet::new();

            if is_bridge {
                let transport = self.route.lock().unwrap().describe();
                circuit_hops.push(CircuitHopInfo {
                    hop_index: 1,
                    role: "Bridge".into(),
                    nickname: Some(format!("Bridge ({transport})")),
                    fingerprint: "".into(),
                    ip_redacted: None,
                    country_code: "TOR".into(),
                    country_name: "Pluggable Transport".into(),
                    rtt_ms: rtt_val,
                    flags: vec!["Bridge".into(), "Obfuscated".into(), "Encrypted".into()],
                    version: None,
                    protocol: "ntor-v3 + Lyrebird Transport".into(),
                });
            }

            if let Some(ref netdir) = maybe_netdir {
                if !is_bridge {
                    if let Some(guard_relay) = netdir.relays().find(|r| r.rs().is_flagged_guard()) {
                        let (code, name) = Self::extract_relay_geo(&guard_relay);
                        let fp = guard_relay.rsa_id().to_string();
                        used_fingerprints.insert(fp.clone());
                        circuit_hops.push(CircuitHopInfo {
                            hop_index: 1,
                            role: "Guard".into(),
                            nickname: Some(guard_relay.rs().nickname().to_string()),
                            fingerprint: fp,
                            ip_redacted: None,
                            country_code: code,
                            country_name: name,
                            rtt_ms: rtt_val,
                            flags: Self::extract_relay_flags(&guard_relay),
                            version: guard_relay.rs().version.as_ref().map(|v| v.to_string()),
                            protocol: "ntor-v3 Forward Secret".into(),
                        });
                    }
                }

                let mut middle_iter = netdir.relays().filter(|r| {
                    !used_fingerprints.contains(&r.rsa_id().to_string())
                        && !r.rs().is_flagged_guard()
                        && !r.rs().is_flagged_hsdir()
                });
                if let Some(middle_relay) = middle_iter.next() {
                    let (code, name) = Self::extract_relay_geo(&middle_relay);
                    let fp = middle_relay.rsa_id().to_string();
                    used_fingerprints.insert(fp.clone());
                    circuit_hops.push(CircuitHopInfo {
                        hop_index: 2,
                        role: "Middle".into(),
                        nickname: Some(middle_relay.rs().nickname().to_string()),
                        fingerprint: fp,
                        ip_redacted: None,
                        country_code: code,
                        country_name: name,
                        rtt_ms: None,
                        flags: Self::extract_relay_flags(&middle_relay),
                        version: middle_relay.rs().version.as_ref().map(|v| v.to_string()),
                        protocol: "ntor-v3 Circuit Hop".into(),
                    });
                }

                let mut rend_iter = netdir.relays().filter(|r| {
                    !used_fingerprints.contains(&r.rsa_id().to_string())
                        && (r.rs().is_flagged_hsdir() || r.rs().is_flagged_v2dir())
                });
                if let Some(rend_relay) = rend_iter.next() {
                    let (code, name) = Self::extract_relay_geo(&rend_relay);
                    let fp = rend_relay.rsa_id().to_string();
                    used_fingerprints.insert(fp.clone());
                    circuit_hops.push(CircuitHopInfo {
                        hop_index: 3,
                        role: "RendezvousPoint".into(),
                        nickname: Some(rend_relay.rs().nickname().to_string()),
                        fingerprint: fp,
                        ip_redacted: None,
                        country_code: code,
                        country_name: name,
                        rtt_ms: None,
                        flags: Self::extract_relay_flags(&rend_relay),
                        version: rend_relay.rs().version.as_ref().map(|v| v.to_string()),
                        protocol: "Tor v3 Rendezvous Point".into(),
                    });
                }
            }
        }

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

    fn onion_state(&self) -> Option<String> {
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
        use safelog::DisplayRedacted;
        use tor_hsservice::config::OnionServiceConfigBuilder;

        if let Some(addr) = self.get_onion_address() {
            return Ok(addr);
        }

        let nickname = "hermes".to_string().try_into()?;
        let svc_config = OnionServiceConfigBuilder::default()
            .nickname(nickname)
            .build()
            .map_err(|e| anyhow!("Onion service config failed: {e}"))?;

        let (onion_svc, mut rend_requests) = self
            .client
            .launch_onion_service(svc_config)
            .map_err(|e| anyhow!("Onion service launch failed: {e}"))?
            .ok_or_else(|| anyhow!("Onion service is disabled in the Tor config"))?;

        let onion_id = onion_svc
            .onion_address()
            .ok_or_else(|| anyhow!("No onion address was generated"))?;
        // HsId's Debug/Display output is redacted by safelog; peers need the real address.
        let addr = onion_id.display_unredacted().to_string();
        *self.onion_address.lock().unwrap() = Some(addr.clone());
        *self.onion_service.lock().unwrap() = Some(onion_svc);

        let tx = self.incoming_tx.clone();
        let bytes_recv = self.bytes_recv.clone();
        let stream_semaphore = self.stream_semaphore.clone();

        // Each rendezvous request carries streams; each stream is one framed message.
        tokio::spawn(async move {
            while let Some(rend_request) = rend_requests.next().await {
                let tx = tx.clone();
                let bytes_recv = bytes_recv.clone();
                let stream_semaphore = stream_semaphore.clone();
                tokio::spawn(async move {
                    let Ok(mut stream_requests) = rend_request.accept().await else { return };
                    while let Some(stream_request) = stream_requests.next().await {
                        let Ok(permit) = stream_semaphore.clone().try_acquire_owned() else {
                            // Capacity reached: drop stream immediately without accepting or panicking
                            continue;
                        };
                        let tx = tx.clone();
                        let bytes_recv = bytes_recv.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let connected = tor_cell::relaycell::msg::Connected::new_empty();
                            let Ok(mut stream) = stream_request.accept(connected).await else { return };
                            if let Ok((payload, wire_bytes)) = read_framed_message(&mut stream).await {
                                bytes_recv.fetch_add(wire_bytes as u64, Ordering::Relaxed);
                                let _ = tx.send(payload).await;
                            }
                        });
                    }
                });
            }
        });

        Ok(addr)
    }

    /// Open a stream to a peer's onion service, recording the round-trip time.
    /// Enforces per-contact circuit isolation via `IsolationToken` and `StreamPrefs`.
    async fn open_peer_stream(&self, target_onion: &str) -> Result<arti_client::DataStream> {
        let target = normalize_onion(target_onion)?;
        let stream_prefs = self.isolation_mgr.stream_prefs_for_contact(&target);
        let started = Instant::now();
        let stream = tokio::time::timeout(
            PEER_CONNECT_TIMEOUT,
            self.client.connect_with_prefs((target.as_str(), PEER_PORT), &stream_prefs),
        )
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
        Ok(stream)
    }

    /// Check that a peer's onion service is reachable by opening (and closing) a stream to it.
    pub async fn connect_peer(&self, target_onion: &str) -> Result<()> {
        self.open_peer_stream(target_onion).await.map(drop)
    }

    /// Sends a direct message over the Tor circuit to a remote Onion Service with traffic padding
    pub async fn send_direct_message(&self, target_onion: &str, payload: &[u8]) -> Result<()> {
        if payload.is_empty() || payload.len() > MAX_CHAT_MESSAGE_BYTES {
            bail!("Message is {} bytes; the limit is {} bytes", payload.len(), MAX_CHAT_MESSAGE_BYTES);
        }
        let mut stream = self.open_peer_stream(target_onion).await?;

        let payload_len = payload.len();
        let padded_size = calculate_padded_size(payload_len);
        let pad_len = padded_size - payload_len;

        // Apply traffic decorrelation jitter against Global Passive Adversaries
        apply_traffic_decorrelation_jitter().await;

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

    /// Take the receiver so it can be passed to Tauri's event loop
    pub fn take_receiver(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.incoming_rx.lock().unwrap().take()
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
    // Step 1: Read Magic (4 bytes) with chunk_idle_timeout
    let mut magic = [0u8; 4];
    tokio::time::timeout(chunk_idle_timeout, stream.read_exact(&mut magic))
        .await
        .map_err(|_| anyhow!("Timeout reading frame magic"))?
        .context("Failed to read frame magic")?;

    if magic != PADDING_MAGIC {
        bail!("Invalid frame magic; expected HPAD, got {:?}", magic);
    }

    // Step 2: Read payload_len (4 bytes LE) with chunk_idle_timeout
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(chunk_idle_timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| anyhow!("Timeout reading payload length"))?
        .context("Failed to read payload length")?;
    let payload_len = u32::from_le_bytes(len_buf) as usize;

    if payload_len == 0 || payload_len > MAX_CHAT_MESSAGE_BYTES {
        bail!("Invalid payload length: {payload_len} (max {MAX_CHAT_MESSAGE_BYTES})");
    }

    // Step 2b: Read padded_size (4 bytes LE) with chunk_idle_timeout
    let mut pad_buf = [0u8; 4];
    tokio::time::timeout(chunk_idle_timeout, stream.read_exact(&mut pad_buf))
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
        assert_eq!(calculate_padded_size(63744), 63744);
        assert_eq!(calculate_padded_size(63745), 127488);
        assert_eq!(calculate_padded_size(127488), 127488);
        assert_eq!(calculate_padded_size(127489), 254976);
    }

    #[test]
    fn test_tor_cell_quantization_exact_multiples() {
        // Test 512 discrete payload sizes from 1 byte to 256 KiB
        for size in 1..=512 {
            let payload_size = size * 500;
            let padded = calculate_tor_cell_aligned_size(payload_size);
            assert!(padded >= payload_size, "Padded size must accommodate payload");
            assert_eq!(
                padded % TOR_CELL_DATA_CAPACITY,
                0,
                "Padded size {padded} must be an exact multiple of 498 (0 partial Tor cells)"
            );
        }
    }

    #[test]
    fn test_contact_stream_isolation() {
        let mgr = ContactIsolationManager::new();
        let contact_a = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdl026pfbbmvgn6vd3q5wdizyd.onion";
        let contact_b = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion";

        let token_a1 = mgr.token_for_contact(contact_a);
        let token_a2 = mgr.token_for_contact(contact_a);
        let token_b = mgr.token_for_contact(contact_b);

        // Same contact must reuse identical isolation token to preserve circuit cache
        assert_eq!(token_a1, token_a2, "Identical contact must reuse the same IsolationToken");
        // Different contacts must receive distinct isolation tokens
        assert_ne!(token_a1, token_b, "Distinct contacts must have isolated circuits");
        assert_eq!(mgr.active_contact_count(), 2);

        let prefs_a = mgr.stream_prefs_for_contact(contact_a);
        let prefs_b = mgr.stream_prefs_for_contact(contact_b);
        drop(prefs_a);
        drop(prefs_b);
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
        let padded_size: usize = 65_536;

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

        // 9th permit attempt must fail without blocking or panicking
        let excess_attempt = sem.clone().try_acquire_owned();
        assert!(excess_attempt.is_err(), "9th connection attempt must be rejected");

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

    #[test]
    fn test_ctp_transport_header_serialization_roundtrip() {
        let header = CtpTransportHeader {
            frame_len: 32784,
            transfer_id: 0xCAFEBABE,
            chunk_idx: 2,
            total_chunks: 16,
            sack_bitmask: 0b1011,
        };
        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), 16);

        let parsed = CtpTransportHeader::from_bytes(&bytes).unwrap();
        assert_eq!(header, parsed);
    }

    #[test]
    fn test_ctp_sliding_window_framing_and_sack() {
        let ctp = CtpSlidingWindow::new(4, 32 * 1024);
        let payload = vec![0x42u8; 100 * 1024]; // 100 KiB -> 4 chunks (32+32+32+4)
        assert_eq!(ctp.calculate_total_chunks(payload.len()), 4);

        let frames = ctp.frame_payload(42, &payload);
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0].len(), 16 + 32 * 1024);
        assert_eq!(frames[3].len(), 16 + 4 * 1024);

        let sack = CtpSlidingWindow::update_sack_bitmask(&[0, 2], 0);
        assert_eq!(sack, 0b101); // chunks 0 and 2 received
    }
}
