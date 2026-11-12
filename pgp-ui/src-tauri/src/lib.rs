use std::path::{Path, PathBuf};
use std::collections::HashMap;
use aura::transfer::{send_file_over_tor, TransferMode, TransferProgress};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aura::mesh_engine::{
    bridge_transport, builtin_bridges, clean_bridge_lines, migrate_onion_key, BootstrapError, MoatTunnel, NodeDirs,
    StallPolicy, TorMeshNode, TorStatus, MOAT_MEEK_ARGS,
};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_log::{RotationStrategy, Target, TargetKind};
use tokio::sync::Mutex;

/// Run crypto and file work off the main thread so the window stays responsive
/// (RSA-4096 key generation or Argon2 alone can take seconds on a slow laptop).
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{e:#}"))
}

/// Expand a leading `~`, and resolve a relative path against `base`.
fn resolve_path(path: &str, base: &Path, app: &AppHandle) -> Result<PathBuf, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err("No file path given".into());
    }
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        let home = app.path().home_dir().map_err(|e| e.to_string())?;
        return Ok(home.join(rest));
    }
    let p = PathBuf::from(path);
    Ok(if p.is_absolute() { p } else { base.join(p) })
}

/// Relative vault paths live in the app's data directory: the working directory of an installed
/// app is `/` or Program Files, neither of which is writable.
fn vault_path(path: &str, app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    resolve_path(path, &dir, app)
}

/// Relative file paths are taken from the user's home directory.
fn user_path(path: &str, app: &AppHandle) -> Result<PathBuf, String> {
    let home = app.path().home_dir().map_err(|e| e.to_string())?;
    resolve_path(path, &home, app)
}

#[tauri::command]
async fn create_identity(passphrase: String, user_id: String, algo: String) -> Result<(Vec<u8>, Vec<u8>), String> {
    blocking(move || {
        let identity = aura::create_identity(&passphrase, &user_id, &algo)?;
        Ok((identity.public_key.bytes.clone(), identity.private_key.bytes.clone()))
    })
    .await
}

#[tauri::command]
async fn encrypt_file(in_path: String, out_path: String, pub_key_bytes: Vec<u8>, app: AppHandle) -> Result<String, String> {
    let (input, output) = (user_path(&in_path, &app)?, user_path(&out_path, &app)?);
    blocking(move || {
        aura::encrypt_file(&input, &output, &[aura::PublicKey { bytes: pub_key_bytes }])?;
        Ok(output.display().to_string())
    })
    .await
}

#[tauri::command]
async fn decrypt_file(in_path: String, out_path: String, priv_key_bytes: Vec<u8>, passphrase: String, app: AppHandle) -> Result<String, String> {
    let (input, output) = (user_path(&in_path, &app)?, user_path(&out_path, &app)?);
    blocking(move || {
        aura::decrypt_file(&input, &output, &aura::PrivateKey { bytes: priv_key_bytes }, &passphrase)?;
        Ok(output.display().to_string())
    })
    .await
}

#[tauri::command]
async fn sign_message(message: Vec<u8>, priv_key_bytes: Vec<u8>, passphrase: String) -> Result<Vec<u8>, String> {
    blocking(move || aura::sign_message(&message, &aura::PrivateKey { bytes: priv_key_bytes }, &passphrase)).await
}

#[tauri::command]
async fn verify_message(message: Vec<u8>, signature: Vec<u8>, pub_key_bytes: Vec<u8>) -> Result<bool, String> {
    blocking(move || aura::verify_message(&message, &signature, &aura::PublicKey { bytes: pub_key_bytes })).await
}

#[tauri::command]
async fn encrypt_message(message: Vec<u8>, pub_key_bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    blocking(move || aura::encrypt_message(&message, &[aura::PublicKey { bytes: pub_key_bytes }])).await
}

#[tauri::command]
async fn decrypt_message(ciphertext: Vec<u8>, priv_key_bytes: Vec<u8>, passphrase: String) -> Result<Vec<u8>, String> {
    blocking(move || aura::decrypt_message(&ciphertext, &aura::PrivateKey { bytes: priv_key_bytes }, &passphrase)).await
}

#[tauri::command]
async fn start_temporary_chat() -> Result<(Vec<u8>, Vec<u8>), String> {
    blocking(|| {
        let identity = aura::start_temporary_chat()?;
        Ok((identity.public_key.bytes.clone(), identity.private_key.bytes.clone()))
    })
    .await
}

/// Encrypts the identity into a vault file and returns where it was written.
#[tauri::command]
async fn save_vault(pub_key_bytes: Vec<u8>, priv_key_bytes: Vec<u8>, passphrase: String, path: String, app: AppHandle) -> Result<String, String> {
    let path = vault_path(&path, &app)?;
    blocking(move || {
        let identity = aura::Identity::new(
            aura::PublicKey { bytes: pub_key_bytes },
            aura::PrivateKey { bytes: priv_key_bytes },
        );
        aura::save_identity_to_vault(&identity, &passphrase, &path)?;
        Ok(path.display().to_string())
    })
    .await
}

/// Returns (public key, private key, the vault file that was read).
#[tauri::command]
async fn load_vault(passphrase: String, path: String, app: AppHandle) -> Result<(Vec<u8>, Vec<u8>, String), String> {
    let mut resolved = vault_path(&path, &app)?;
    // Earlier versions resolved relative vault paths against the working directory.
    let legacy = PathBuf::from(path.trim());
    if !resolved.exists() && legacy.is_relative() && legacy.is_file() {
        resolved = legacy;
    }
    blocking(move || {
        let identity = aura::load_identity_from_vault(&passphrase, &resolved)?;
        Ok((identity.public_key.bytes.clone(), identity.private_key.bytes.clone(), resolved.display().to_string()))
    })
    .await
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TransferProgressDto {
    pub transfer_id: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub current_chunk: u32,
    pub total_chunks: u32,
    pub mode: String,
    pub circuit_count: usize,
    pub is_complete: bool,
    pub percent: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TransferStatsDto {
    pub transfer_id: String,
    pub total_bytes: u64,
    pub total_chunks: u32,
    pub chunks_sent: u32,
    pub chunks_retransmitted: u32,
    pub elapsed_ms: u64,
    pub bytes_per_sec: f64,
    pub mode: String,
}

struct AppState {
    tor_node: Mutex<Option<Arc<TorMeshNode>>>,
    // Serializes start_tor_node so a second call never starts a second node.
    tor_start: Mutex<()>,
    // Bumped by every start_tor_node call; a call waiting on bootstrap stops once it is outdated,
    // so new settings (Apply & Reconnect) take effect at once.
    start_generation: AtomicU64,
    active_transfers: Mutex<HashMap<String, TransferProgressDto>>,
    download_dir: Mutex<Option<PathBuf>>,
}


/// With connection assist, when to give up on one way of connecting and try the next: never in
/// the first 2 minutes; after that once Tor reports being stuck with nothing gained, or after 5
/// minutes without progress. A slow but working link is not reported as stuck, so it is kept.
/// After bootstrapping, how many times (and for how long each) to try building a real circuit
/// before deciding a way of connecting can't carry traffic.
const CIRCUIT_CHECKS: usize = 3;
const CIRCUIT_CHECK_TIMEOUT: Duration = Duration::from_secs(40);
/// How often the background health check re-tests circuits once online.
const HEALTH_CHECK_EVERY: Duration = Duration::from_secs(120);

const ASSIST_STALL: StallPolicy = StallPolicy {
    grace: Duration::from_secs(35),
    no_progress_for: Duration::from_secs(45),
};

/// One way of reaching Tor.
#[derive(Clone)]
enum Method {
    /// These bridge lines (empty = connect directly).
    Lines(String, Vec<String>),
    /// webtunnel bridges, fetched from Tor Project's bridge service when this method is reached.
    MoatWebtunnel,
}

impl Method {
    fn label(&self) -> String {
        match self {
            Method::Lines(label, _) => label.clone(),
            Method::MoatWebtunnel => "webtunnel bridges from the Tor bridge service".into(),
        }
    }
    fn transport(&self) -> Option<String> {
        match self {
            Method::Lines(_, lines) => lines.first().map(|l| bridge_transport(l).unwrap_or("plain").to_string()),
            Method::MoatWebtunnel => Some("webtunnel".into()),
        }
    }
}

/// The ways to try, in order: the user's choice first, then (with `assist`) the others.
/// A mixed bridge list is split by transport, because Arti sticks with a bridge whose handshake
/// works even when the network then drops its traffic: an obfs4 bridge in that state would
/// otherwise keep working webtunnel bridges in the same list from ever being tried.
fn connect_methods(use_bridges: bool, bridge_lines: Vec<String>, builtin: Option<&str>, assist: bool) -> Result<Vec<Method>, String> {
    let builtin_method = |kind: &str| -> Result<Method, String> {
        let lines = builtin_bridges(kind).ok_or_else(|| format!("There are no built-in {kind} bridges"))?;
        Ok(Method::Lines(format!("built-in {kind} bridges"), lines))
    };
    let mut methods = Vec::new();
    match (use_bridges, builtin) {
        (false, _) => methods.push(Method::Lines("a direct connection".into(), Vec::new())),
        (true, Some(kind)) => methods.push(builtin_method(kind)?),
        (true, None) => {
            let lines = clean_bridge_lines(&bridge_lines);
            if lines.is_empty() {
                return Err("Bridges are on but no bridge lines were given.".into());
            }
            if !assist {
                methods.push(Method::Lines("your bridges".into(), lines));
            } else {
                // Hardest-to-block transports first.
                let rank = |t: &str| ["webtunnel", "snowflake", "meek_lite", "obfs4"].iter().position(|x| *x == t).unwrap_or(9);
                let mut kinds: Vec<String> = lines.iter().map(|l| bridge_transport(l).unwrap_or("plain").to_string()).collect();
                kinds.sort_by_key(|k| rank(k));
                kinds.dedup();
                for kind in kinds {
                    let group = lines.iter().filter(|l| bridge_transport(l).unwrap_or("plain") == kind).cloned().collect();
                    methods.push(Method::Lines(format!("your {kind} bridges"), group));
                }
            }
        }
    }
    if assist {
        for extra in [builtin_method("snowflake")?, Method::MoatWebtunnel, builtin_method("obfs4")?] {
            if !methods.iter().any(|m| m.transport() == extra.transport()) {
                methods.push(extra);
            }
        }
    }
    Ok(methods)
}

/// A line for the System Logs view, mirrored into the log file.
fn tor_log(app: &AppHandle, level: &str, message: impl Into<String>) {
    let message = message.into();
    let log_level = match level {
        "ERROR" => log::Level::Error,
        "WARN" => log::Level::Warn,
        _ => log::Level::Info,
    };
    log::log!(target: "hermes::tor", log_level, "{message}");
    let _ = app.emit("tor-log", serde_json::json!({ "level": level, "message": message }));
}

/// Called while bootstrapping: reports each new reason Arti gives for being stuck (offline,
/// filtered, clock skew...), and stops waiting once a newer start_tor_node call has begun.
fn bootstrap_monitor<'a>(app: &'a AppHandle, state: &'a AppState, generation: u64) -> impl FnMut(&TorStatus) -> ControlFlow<()> + 'a {
    let mut last = None;
    move |status: &TorStatus| {
        if status.blocked != last {
            if let Some(why) = &status.blocked {
                tor_log(app, "WARN", format!("Tor is stuck at {}%: {why}", status.percent));
            }
            last = status.blocked.clone();
        }
        if state.start_generation.load(Ordering::SeqCst) == generation {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    }
}

fn not_started() -> String {
    "Tor is not running yet. Wait for it to connect, or press Retry.".into()
}

/// Start (or re-apply connection settings to) the Tor node, wait until it can build circuits,
/// and launch our onion service. Returns our onion address. A newer call (for example after
/// the user changes bridge settings) makes a waiting call return an error at once.
///
/// `builtin` picks a bridge set shipped with Hermes ("obfs4" or "snowflake") instead of
/// `bridge_lines`. `next_method` is set when the user presses Apply/Reconnect: if still stuck on
/// one of these methods, skip to the next instead of waiting on it again. With `connection_assist`, a way of connecting that cannot get the consensus
/// is replaced by the next (Snowflake, webtunnel, obfs4), as Tor Browser's Connection Assist
/// does; university and national firewalls often let a bridge handshake through and then
/// silently drop its traffic.
#[tauri::command]
async fn start_tor_node(
    use_bridges: bool,
    bridge_lines: Vec<String>,
    builtin: Option<String>,
    connection_assist: Option<bool>,
    next_method: Option<bool>,
    state: tauri::State<'_, AppState>,
    app: AppHandle,
) -> Result<String, String> {
    let assist = connection_assist.unwrap_or(true);
    let result = start_tor_node_inner(use_bridges, bridge_lines, builtin, assist, next_method.unwrap_or(false), &state, &app).await;
    match &result {
        Err(e) if *e == BootstrapError::Cancelled.to_string() => log::info!(target: "hermes::tor", "start_tor_node: {e}"),
        Err(e) => log::error!(target: "hermes::tor", "start_tor_node failed: {e}"),
        Ok(_) => {}
    }
    result
}

async fn start_tor_node_inner(
    use_bridges: bool,
    bridge_lines: Vec<String>,
    builtin: Option<String>,
    assist: bool,
    next_method: bool,
    state: &AppState,
    app: &AppHandle,
) -> Result<String, String> {
    let license = check_license_internal(app);
    if !license.is_licensed {
        log::info!(target: "hermes::licensing", "Starting Tor in unactivated mode to establish circuits to Creator Command Center");
    }

    log::info!(target: "hermes::tor", "start_tor_node: bridges={use_bridges} builtin={builtin:?} lines={} assist={assist} next={next_method}", bridge_lines.len());
    let generation = state.start_generation.fetch_add(1, Ordering::SeqCst) + 1;
    let _starting = state.tor_start.lock().await;
    if state.start_generation.load(Ordering::SeqCst) != generation {
        return Err(BootstrapError::Cancelled.to_string());
    }
    let methods = connect_methods(use_bridges, bridge_lines, builtin.as_deref(), assist)?;
    let data_dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let pt_state = data_dir.join("pt_state");

    let existing = state.tor_node.lock().await.clone();
    let in_use = existing.as_ref().map(|node| node.current_bridges());
    let position = |lines: &Vec<String>| methods.iter().position(|m| matches!(m, Method::Lines(_, l) if l == lines));
    let mut index = match (&existing, &in_use) {
        // Already online (circuits work) on one of these methods: keep it.
        (Some(node), Some(lines)) if node.is_usable() && position(lines).is_some() => position(lines).unwrap(),
        // Still stuck on one of these methods and the user pressed Reconnect: try something else.
        (Some(_), Some(lines)) if next_method && position(lines).is_some() && methods.len() > 1 => {
            let next = (position(lines).unwrap() + 1) % methods.len();
            tor_log(app, "INFO", format!("Reconnecting: trying {} instead", methods[next].label()));
            next
        }
        // Still connecting on one of these methods (e.g. the window reloaded): carry on with it.
        (Some(_), Some(lines)) if position(lines).is_some() => position(lines).unwrap(),
        _ if next_method && methods.len() > 1 => 1,
        _ => 0,
    };

    let policy = (methods.len() > 1).then_some(ASSIST_STALL);
    let mut failures_in_a_row = 0;
    let node = loop {
        let method = &methods[index % methods.len()];
        let next_label = methods[(index + 1) % methods.len()].label();
        let lines = match method {
            Method::Lines(_, lines) => Ok(lines.clone()),
            Method::MoatWebtunnel => moat_via_meek(&pt_state)
                .await
                .map(|json| moat_lines(&json, Some("webtunnel"), None))
                .and_then(|l| if l.is_empty() { Err("the service returned no webtunnel bridges".into()) } else { Ok(l) }),
        };
        // Set the node up for this method (creating it the first time).
        let setup = match lines {
            Err(e) => Err(e),
            Ok(lines) => {
                // Bind first: a lock guard in the match scrutinee would live through create_node,
                // which takes the same lock.
                let current = state.tor_node.lock().await.clone();
                match current {
                    Some(node) => node.set_bridges(&lines).await.map(|_| node).map_err(|e| format!("{e:#}")),
                    None => create_node(&lines, &data_dir, app).await,
                }
            }
        };
        let node = match setup {
            Ok(node) => node,
            Err(e) => {
                failures_in_a_row += 1;
                if failures_in_a_row >= methods.len() {
                    return Err(e);
                }
                tor_log(app, "WARN", format!("Could not use {}: {e}. Trying {next_label}.", method.label()));
                index += 1;
                continue;
            }
        };
        failures_in_a_row = 0;
        if !node.is_bootstrapped() {
            tor_log(app, "INFO", format!("Connecting to Tor via {}: downloading the network consensus", method.label()));
        }
        match node.bootstrap(policy, bootstrap_monitor(app, state, generation)).await {
            Ok(()) => match verify_circuits(&node, app, state, generation).await? {
                Ok(()) => break node,
                Err(why) if methods.len() > 1 => {
                    tor_log(app, "WARN", format!("{} downloaded the consensus but cannot carry traffic ({why}). Trying {next_label}.", method.label()));
                    index += 1;
                }
                Err(why) => {
                    // Nothing else to try: stay on it (the health check keeps testing) and say so.
                    tor_log(app, "WARN", format!("Tor is connected via {} but circuits are failing ({why}). Turn on connection assist, or pick other bridges.", method.label()));
                    break node;
                }
            },
            Err(BootstrapError::Stalled(why)) => {
                tor_log(app, "WARN", format!("{} could not get the consensus ({why}). Trying {next_label}.", method.label()));
                index += 1;
            }
            Err(e) => return Err(e.to_string()),
        }
    };

    let status = node.status();
    let relays = status.relays.map(|n| format!("{n} relays")).unwrap_or_else(|| "relays".into());
    tor_log(app, "SUCCESS", format!("Tor connected via {}: consensus downloaded, {relays} available", status.via));

    let addr = node.start_hidden_service().await.map_err(|e| format!("{e:#}"))?;
    Ok(addr)
}

/// Build a real circuit, up to CIRCUIT_CHECKS times. The outer error means "stop waiting"
/// (a newer start_tor_node call began); the inner one says why circuits failed.
async fn verify_circuits(node: &TorMeshNode, app: &AppHandle, state: &AppState, generation: u64) -> Result<Result<(), String>, String> {
    let mut why = String::new();
    for attempt in 1..=CIRCUIT_CHECKS {
        if state.start_generation.load(Ordering::SeqCst) != generation {
            return Err(BootstrapError::Cancelled.to_string());
        }
        match node.check_circuits(CIRCUIT_CHECK_TIMEOUT).await {
            Ok(took) => {
                tor_log(app, "INFO", format!("Circuit check passed: a full Tor circuit works ({:.1}s)", took.as_secs_f32()));
                return Ok(Ok(()));
            }
            Err(e) => {
                why = format!("{e:#}");
                tor_log(app, "WARN", format!("Circuit check {attempt}/{CIRCUIT_CHECKS} failed: {why}"));
            }
        }
    }
    Ok(Err(why))
}

/// Re-test circuits every few minutes so "online" stays true, and log when that changes.
fn spawn_health_check(node: Arc<TorMeshNode>, app: AppHandle) {
    let weak = Arc::downgrade(&node);
    drop(node);
    tauri::async_runtime::spawn(async move {
        let mut was_usable = None;
        loop {
            tokio::time::sleep(HEALTH_CHECK_EVERY).await;
            let Some(node) = weak.upgrade() else { return };
            if !node.is_bootstrapped() {
                continue;
            }
            let usable = node.check_circuits(Duration::from_secs(60)).await.is_ok();
            if was_usable.is_some_and(|was| was != usable) || (was_usable.is_none() && !usable) {
                if usable {
                    tor_log(&app, "SUCCESS", "Tor circuits are working again");
                } else {
                    tor_log(&app, "WARN", "Tor circuits stopped working: no circuit could be built. Press Reconnect to try another way of connecting.");
                }
            }
            was_usable = Some(usable);
        }
    });
}

/// Create the Tor node with `lines` (empty = direct) and register it in the app state.
async fn create_node(lines: &[String], data_dir: &Path, app: &AppHandle) -> Result<Arc<TorMeshNode>, String> {
    // Hermes keeps its own Tor directory. Arti's shared default one can be locked by another
    // Arti program (or a second Hermes), which leaves this client unable to download the
    // consensus at all. The onion key is copied over so the address stays the same.
    let arti_dir = data_dir.join("arti");
    match migrate_onion_key(&arti_dir) {
        Ok(true) => tor_log(app, "INFO", "Moved the onion service key into Hermes' own Tor folder; the address is unchanged"),
        Ok(false) => {}
        Err(e) => tor_log(app, "WARN", format!("Could not carry over the old onion key, so the address will change: {e:#}")),
    }
    let hss_hermes = arti_dir.join("state").join("hss").join("hermes");
    if hss_hermes.is_dir() {
        for name in &["iptpub.json", "ipts.json"] {
            let p = hss_hermes.join(name);
            if p.is_file() {
                if let Ok(bytes) = std::fs::read(&p) {
                    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
        }
    }
    let guards_file = arti_dir.join("state").join("state").join("guards.json");
    if guards_file.is_file() {
        if let Ok(content) = std::fs::read_to_string(&guards_file) {
            if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&content) {
                let mut modified = false;
                if let Some(bridges) = json.get_mut("bridges") {
                    if let Some(guards) = bridges.get_mut("guards").and_then(|g| g.as_array_mut()) {
                        let all_unlisted = !guards.is_empty() && guards.iter().all(|g| {
                            g.get("unlisted_since").map_or(false, |u| !u.is_null())
                        });
                        if all_unlisted {
                            guards.clear();
                            if let Some(sample) = bridges.get_mut("sample").and_then(|s| s.as_array_mut()) {
                                sample.clear();
                            }
                            if let Some(confirmed) = bridges.get_mut("confirmed").and_then(|c| c.as_array_mut()) {
                                confirmed.clear();
                            }
                            if let Some(primary) = bridges.get_mut("primary").and_then(|p| p.as_array_mut()) {
                                primary.clear();
                            }
                            modified = true;
                        }
                    }
                }
                if modified {
                    if let Ok(updated) = serde_json::to_string_pretty(&json) {
                        let _ = std::fs::write(&guards_file, updated);
                        tor_log(app, "INFO", "Pruned stale unlisted bridge guards from persistent state");
                    }
                }
            }
        }
    }
    let dirs = NodeDirs { pt_state: data_dir.join("pt_state"), arti: Some(arti_dir) };
    let node = Arc::new(TorMeshNode::new(lines, dirs).await.map_err(|e| format!("{e:#}"))?);
    let state = app.state::<AppState>();
    let default_dl = state.download_dir.lock().await.clone().unwrap_or_else(|| {
        app.path().home_dir().map(|h| h.join("Downloads")).unwrap_or_else(|_| std::env::temp_dir())
    });
    node.set_download_dir(default_dl);

    if let Some(mut rx) = node.take_receiver() {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            while let Some(payload) = rx.recv().await {
                // Still encrypted: the frontend decrypts it with its private key.
                let _ = app.emit("mesh-message-received", payload);
            }
        });
    }

    if let Some(mut rx) = node.take_transfer_receiver() {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let last_emit = Arc::new(std::sync::Mutex::new((std::time::Instant::now(), -1.0f64)));
            while let Some(evt) = rx.recv().await {
                match evt {
                    aura::mesh_engine::IncomingTransferEvent::Progress(p) => {
                        let tid_hex = p.transfer_id.iter().map(|b| format!("{b:02x}")).collect::<String>();
                        let percent = if p.total_bytes > 0 {
                            (p.bytes_transferred as f64 / p.total_bytes as f64) * 100.0
                        } else {
                            100.0
                        };
                        let dto = TransferProgressDto {
                            transfer_id: tid_hex.clone(),
                            bytes_transferred: p.bytes_transferred,
                            total_bytes: p.total_bytes,
                            current_chunk: p.current_chunk,
                            total_chunks: p.total_chunks,
                            mode: p.mode.to_string(),
                            circuit_count: p.circuit_count,
                            is_complete: p.is_complete,
                            percent,
                        };
                        {
                            let state = app.state::<AppState>();
                            let mut map = state.active_transfers.lock().await;
                            map.insert(tid_hex.clone(), dto.clone());
                        }
                        let mut lock = last_emit.lock().unwrap();
                        let (ref mut last_time, ref mut last_pct) = *lock;
                        let now = std::time::Instant::now();
                        let should_emit = p.is_complete
                            || (now.duration_since(*last_time) >= Duration::from_millis(100))
                            || ((percent - *last_pct).abs() >= 1.0);
                        if should_emit {
                            *last_time = now;
                            *last_pct = percent;
                            let _ = app.emit("transfer-progress", &dto);
                        }
                    }
                    aura::mesh_engine::IncomingTransferEvent::Received { manifest, path, stats } => {
                        let tid_hex = stats.transfer_id.iter().map(|b| format!("{b:02x}")).collect::<String>();
                        {
                            let state = app.state::<AppState>();
                            let mut map = state.active_transfers.lock().await;
                            map.remove(&tid_hex);
                        }
                        let stats_dto = TransferStatsDto {
                            transfer_id: tid_hex.clone(),
                            total_bytes: stats.total_bytes,
                            total_chunks: stats.total_chunks,
                            chunks_sent: stats.chunks_sent,
                            chunks_retransmitted: stats.chunks_retransmitted,
                            elapsed_ms: stats.elapsed.as_millis() as u64,
                            bytes_per_sec: stats.bytes_per_sec,
                            mode: stats.mode.to_string(),
                        };
                        let received_payload = serde_json::json!({
                            "transfer_id": tid_hex,
                            "filename": manifest.filename,
                            "file_path": path.display().to_string(),
                            "file_len": manifest.file_len,
                            "sender_pubkey": aura::hex::encode(&manifest.sender_pubkey),
                            "stats": stats_dto,
                        });
                        let _ = app.emit("transfer-received", &received_payload);
                        let _ = app.emit("transfer-complete", &stats_dto);
                    }
                    aura::mesh_engine::IncomingTransferEvent::Error(err) => {
                        log::error!(target: "hermes::transfer", "Incoming transfer error: {err}");
                        let _ = app.emit("transfer-error", &err);
                    }
                }
            }
        });
    }
    spawn_health_check(node.clone(), app.clone());
    *state.tor_node.lock().await = Some(node.clone());
    Ok(node)
}

/// The node, if it has finished connecting to Tor.
async fn ready_node(state: &AppState) -> Result<Arc<TorMeshNode>, String> {
    // Clone the handle so the lock isn't held while we wait on the network.
    let node = state.tor_node.lock().await.clone().ok_or_else(not_started)?;
    if !node.is_bootstrapped() {
        return Err("Tor is still connecting. Try again once the status shows Online.".into());
    }
    Ok(node)
}

#[tauri::command]
async fn connect_peer(target_onion: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let node = ready_node(&state).await?;
    node.connect_peer(&target_onion).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn connect_peer_isolated(
    target_onion: String,
    contact_id: Option<String>,
    isolation_token: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let node = ready_node(&state).await?;
    let key = contact_id.or(isolation_token).unwrap_or_else(|| target_onion.clone());
    let token = node.get_or_create_isolation_token(&key);
    node.connect_peer_isolated(&target_onion, &token)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn send_mesh_message(target_onion: String, payload: Vec<u8>, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let node = ready_node(&state).await?;
    node.send_direct_message(&target_onion, &payload).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn send_mesh_message_isolated(
    target_onion: String,
    contact_id: Option<String>,
    isolation_token: Option<String>,
    payload: Vec<u8>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let node = ready_node(&state).await?;
    let key = contact_id.or(isolation_token).unwrap_or_else(|| target_onion.clone());
    let token = node.get_or_create_isolation_token(&key);
    node.send_direct_message_isolated(&target_onion, Some(&token), &payload)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn pack_authenticated_message(
    payload: Vec<u8>,
    recipient_pub_key_bytes: Vec<u8>,
    sender_priv_key_bytes: Vec<u8>,
    sender_passphrase: String,
) -> Result<Vec<u8>, String> {
    blocking(move || {
        let recipient_pub = aura::PublicKey { bytes: recipient_pub_key_bytes };
        let sender_priv = aura::PrivateKey { bytes: sender_priv_key_bytes };
        aura::pack_authenticated_message(&payload, &recipient_pub, &sender_priv, &sender_passphrase)
    })
    .await
}

#[tauri::command]
async fn unpack_authenticated_message(
    ciphertext: Vec<u8>,
    recipient_pub_key_bytes: Vec<u8>,
    recipient_priv_key_bytes: Vec<u8>,
    recipient_passphrase: String,
    verified_contact_pub_keys: Vec<Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    blocking(move || {
        let recipient_identity = aura::Identity::new(
            aura::PublicKey { bytes: recipient_pub_key_bytes },
            aura::PrivateKey { bytes: recipient_priv_key_bytes },
        );
        let contacts: Vec<aura::PublicKey> = verified_contact_pub_keys
            .into_iter()
            .map(|bytes| aura::PublicKey { bytes })
            .collect();
        let (verified_sender, payload) = aura::unpack_authenticated_message(
            &ciphertext,
            &recipient_identity,
            &recipient_passphrase,
            &contacts,
        )?;
        Ok((verified_sender.bytes, payload))
    })
    .await
}

/// Live state of the Tor node, or null if it has not been started.
#[tauri::command]
async fn get_telemetry(state: tauri::State<'_, AppState>) -> Result<Option<TorStatus>, String> {
    let node = state.tor_node.lock().await.clone();
    Ok(node.map(|n| n.status()))
}

/// Hide (or show) the window while the node keeps routing in the background.
/// On macOS, clicking the Dock icon brings a hidden window back (see `run`).
#[tauri::command]
fn toggle_headless(app_handle: AppHandle, hide: bool) -> Result<(), String> {
    if let Some(window) = app_handle.get_webview_window("main") {
        if hide {
            window.minimize().map_err(|e| e.to_string())?;
        } else {
            window.unminimize().map_err(|e| e.to_string())?;
            window.show().map_err(|e| e.to_string())?;
            window.set_focus().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[tauri::command]
fn format_hermes_id(onion: String, pub_key_hex: String) -> Result<String, String> {
    aura::hermes_id::format_hermes_id_from_hex(&onion, &pub_key_hex).map_err(|e| e.to_string())
}

#[tauri::command]
fn parse_hermes_id(input: String) -> Result<aura::hermes_id::HermesIdentityBundle, String> {
    aura::hermes_id::parse_hermes_id(&input).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_lock_status(app: AppHandle) -> Result<serde_json::Value, String> {
    let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let lock_file = app_dir.join("hermes_app.lock");
    Ok(serde_json::json!({
        "is_configured": lock_file.exists(),
    }))
}

#[tauri::command]
async fn setup_master_lock(password: String, app: AppHandle) -> Result<(), String> {
    blocking(move || {
        let app_dir = app.path().app_data_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
        std::fs::create_dir_all(&app_dir)?;
        let lock_file = app_dir.join("hermes_app.lock");
        let record = aura::create_app_lock_record(&password)?;
        std::fs::write(&lock_file, record)?;
        Ok(())
    }).await
}

#[tauri::command]
async fn verify_master_lock(password: String, app: AppHandle) -> Result<bool, String> {
    blocking(move || {
        let app_dir = app.path().app_data_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
        let lock_file = app_dir.join("hermes_app.lock");
        if !lock_file.exists() {
            return Ok(true);
        }

        let record = std::fs::read(&lock_file)?;
        let valid = aura::verify_app_lock_record(&password, &record)?;
        Ok(valid)
    }).await
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LicenseStatusDto {
    pub is_licensed: bool,
    pub hwid: String,
    pub lic_id: Option<String>,
    pub tier: Option<String>,
    pub expires_at: Option<u64>,
    pub remaining_seconds: Option<u64>,
    pub issued_at: Option<u64>,
    pub metadata: Option<String>,
    pub token: Option<String>,
    pub error: Option<String>,
}

fn get_node_hwid_internal(app: &AppHandle) -> aura::licensing::NodeHwid {
    let read_salt = |p: PathBuf| -> Option<String> {
        std::fs::read_to_string(p.join("hermes_hwid_salt.txt"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let salt = app.path().app_data_dir().ok().and_then(&read_salt)
        .or_else(|| app.path().app_local_data_dir().ok().and_then(&read_salt))
        .or_else(|| std::env::current_dir().ok().and_then(&read_salt));

    aura::licensing::NodeHwid::current_with_salt(salt.as_deref())
}

fn load_local_crl(app: &AppHandle) -> std::collections::HashSet<String> {
    let mut crl = std::collections::HashSet::new();
    let read_crl = |dir: PathBuf| -> Option<String> {
        std::fs::read_to_string(dir.join("hermes_revoked.crl")).ok()
    };
    let content = app.path().app_data_dir().ok().and_then(&read_crl)
        .or_else(|| app.path().app_local_data_dir().ok().and_then(&read_crl))
        .or_else(|| std::env::current_dir().ok().and_then(&read_crl));

    if let Some(text) = content {
        for line in text.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                crl.insert(trimmed.to_string());
            }
        }
    }
    crl
}

fn append_to_local_crl(app: &AppHandle, entries: &[String]) {
    if entries.is_empty() {
        return;
    }
    let mut current = load_local_crl(app);
    let mut added = false;
    for entry in entries {
        let clean = entry.trim();
        if !clean.is_empty() && current.insert(clean.to_string()) {
            added = true;
        }
    }
    if !added {
        return;
    }

    let serialized = current.into_iter().collect::<Vec<_>>().join("\n");
    if let Ok(app_dir) = app.path().app_data_dir() {
        let _ = std::fs::create_dir_all(&app_dir);
        let _ = std::fs::write(app_dir.join("hermes_revoked.crl"), &serialized);
    }
    if let Ok(local_dir) = app.path().app_local_data_dir() {
        let _ = std::fs::create_dir_all(&local_dir);
        let _ = std::fs::write(local_dir.join("hermes_revoked.crl"), &serialized);
    }
}

fn check_license_internal(app: &AppHandle) -> LicenseStatusDto {
    let hwid = get_node_hwid_internal(app);
    let app_dir = match app.path().app_data_dir() {
        Ok(d) => d,
        Err(e) => return LicenseStatusDto {
            is_licensed: false,
            hwid: hwid.formatted,
            lic_id: None,
            tier: None,
            expires_at: None,
            remaining_seconds: None,
            issued_at: None,
            metadata: None,
            token: None,
            error: Some(format!("Failed to resolve app data directory: {e}")),
        },
    };

    let (license_path, clock_path) = {
        let app_lic = app_dir.join("hermes_license.key");
        let app_clock = app_dir.join("hermes_clock.state");
        if app_lic.exists() {
            (app_lic, app_clock)
        } else if let Ok(local_dir) = app.path().app_local_data_dir() {
            let local_lic = local_dir.join("hermes_license.key");
            let local_clock = local_dir.join("hermes_clock.state");
            if local_lic.exists() {
                (local_lic, local_clock)
            } else {
                (app_lic, app_clock)
            }
        } else {
            (app_lic, app_clock)
        }
    };

    if !license_path.exists() {
        return LicenseStatusDto {
            is_licensed: false,
            hwid: hwid.formatted,
            lic_id: None,
            tier: None,
            expires_at: None,
            remaining_seconds: None,
            issued_at: None,
            metadata: None,
            token: None,
            error: Some("No license found. Please enter a valid Creator License key.".into()),
        };
    }

    let token = match std::fs::read_to_string(&license_path) {
        Ok(t) => t.trim().to_string(),
        Err(e) => return LicenseStatusDto {
            is_licensed: false,
            hwid: hwid.formatted,
            lic_id: None,
            tier: None,
            expires_at: None,
            remaining_seconds: None,
            issued_at: None,
            metadata: None,
            token: None,
            error: Some(format!("Failed to read license file: {e}")),
        },
    };

    // Check Certificate Revocation List (CRL)
    let crl = load_local_crl(app);
    let lic_id_opt = aura::licensing::cert::LicenseVerifier::parse_lic_id(&token);
    let is_revoked = crl.contains(&token)
        || lic_id_opt.as_ref().map_or(false, |lid| crl.contains(lid));

    if is_revoked {
        let _ = std::fs::remove_file(&license_path);
        if let Ok(local_dir) = app.path().app_local_data_dir() {
            let _ = std::fs::remove_file(local_dir.join("hermes_license.key"));
        }
        return LicenseStatusDto {
            is_licensed: false,
            hwid: hwid.formatted,
            lic_id: lic_id_opt,
            tier: None,
            expires_at: None,
            remaining_seconds: None,
            issued_at: None,
            metadata: None,
            token: None,
            error: Some("This license certificate has been revoked by the Creator. Access permanently denied.".into()),
        };
    }

    let mut clock_state = aura::licensing::cert::ClockState::load_or_init(&clock_path);
    match aura::licensing::cert::LicenseVerifier::verify(&token, &hwid.formatted, &mut clock_state) {
        Ok(aura::licensing::cert::VerificationResult::Valid { cert, remaining_seconds, tier }) => {
            let _ = clock_state.save(&clock_path);
            LicenseStatusDto {
                is_licensed: true,
                hwid: hwid.formatted,
                lic_id: Some(cert.lic_id),
                tier: Some(tier.as_str().to_string()),
                expires_at: Some(cert.expires_at),
                remaining_seconds: Some(remaining_seconds),
                issued_at: Some(cert.issued_at),
                metadata: Some(cert.metadata),
                token: Some(token),
                error: None,
            }
        }
        Err(e) => LicenseStatusDto {
            is_licensed: false,
            hwid: hwid.formatted,
            lic_id: None,
            tier: None,
            expires_at: None,
            remaining_seconds: None,
            issued_at: None,
            metadata: None,
            token: None,
            error: Some(e.to_string()),
        },
    }
}

#[tauri::command]
fn get_node_hwid(app: AppHandle) -> String {
    get_node_hwid_internal(&app).formatted
}

#[tauri::command]
fn regenerate_node_hwid(app: AppHandle) -> Result<LicenseStatusDto, String> {
    let new_salt = aura::licensing::generate_test_salt();

    // Persist salt to app_data_dir
    if let Ok(app_dir) = app.path().app_data_dir() {
        let _ = std::fs::create_dir_all(&app_dir);
        let _ = std::fs::write(app_dir.join("hermes_hwid_salt.txt"), &new_salt);
        let _ = std::fs::remove_file(app_dir.join("hermes_license.key"));
        let _ = std::fs::remove_file(app_dir.join("hermes_clock.state"));
    }
    // Also mirror to app_local_data_dir for environment parity
    if let Ok(local_dir) = app.path().app_local_data_dir() {
        let _ = std::fs::create_dir_all(&local_dir);
        let _ = std::fs::write(local_dir.join("hermes_hwid_salt.txt"), &new_salt);
        let _ = std::fs::remove_file(local_dir.join("hermes_license.key"));
        let _ = std::fs::remove_file(local_dir.join("hermes_clock.state"));
    }

    let hwid = aura::licensing::NodeHwid::current_with_salt(Some(&new_salt));
    log::info!(target: "hermes::licensing", "Regenerated new testing Node HWID: {}", hwid.formatted);
    let dto = LicenseStatusDto {
        is_licensed: false,
        hwid: hwid.formatted,
        lic_id: None,
        tier: None,
        expires_at: None,
        remaining_seconds: None,
        issued_at: None,
        metadata: None,
        token: None,
        error: Some("New Hardware ID generated. Please activate with a Creator License key for this HWID.".into()),
    };
    let _ = app.emit("license-status-changed", dto.clone());
    Ok(dto)
}

#[tauri::command]
fn reset_node_hwid(app: AppHandle) -> Result<LicenseStatusDto, String> {
    if let Ok(app_dir) = app.path().app_data_dir() {
        let _ = std::fs::remove_file(app_dir.join("hermes_hwid_salt.txt"));
        let _ = std::fs::remove_file(app_dir.join("hermes_license.key"));
        let _ = std::fs::remove_file(app_dir.join("hermes_clock.state"));
    }
    if let Ok(local_dir) = app.path().app_local_data_dir() {
        let _ = std::fs::remove_file(local_dir.join("hermes_hwid_salt.txt"));
        let _ = std::fs::remove_file(local_dir.join("hermes_license.key"));
        let _ = std::fs::remove_file(local_dir.join("hermes_clock.state"));
    }

    let hwid = aura::licensing::NodeHwid::current();
    log::info!(target: "hermes::licensing", "Reset to native hardware HWID: {}", hwid.formatted);
    let dto = LicenseStatusDto {
        is_licensed: false,
        hwid: hwid.formatted,
        lic_id: None,
        tier: None,
        expires_at: None,
        remaining_seconds: None,
        issued_at: None,
        metadata: None,
        token: None,
        error: Some("Reverted to native Hardware ID. Please activate with a Creator License key.".into()),
    };
    let _ = app.emit("license-status-changed", dto.clone());
    Ok(dto)
}

#[tauri::command]
fn get_license_status(app: AppHandle) -> LicenseStatusDto {
    check_license_internal(&app)
}

#[tauri::command]
async fn activate_license(token: String, app: AppHandle) -> Result<LicenseStatusDto, String> {
    let clean_token = token.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    let crl = load_local_crl(&app);
    let lic_id_opt = aura::licensing::cert::LicenseVerifier::parse_lic_id(&clean_token);

    if crl.contains(&clean_token) {
        return Err("This license certificate has been revoked by the Creator. Access permanently denied.".into());
    }
    if let Some(ref lid) = lic_id_opt {
        if crl.contains(lid) {
            return Err(format!("License certificate {lid} has been revoked by the Creator. Access permanently denied."));
        }
    }

    // Rapid online CRL sync with Creator admin server if reachable
    if let Ok(client) = reqwest::Client::builder().timeout(Duration::from_millis(600)).build() {
        if let Ok(res) = client.get("http://127.0.0.1:9090/api/licenses/revoked").send().await {
            if let Ok(revoked_list) = res.json::<Vec<String>>().await {
                if !revoked_list.is_empty() {
                    append_to_local_crl(&app, &revoked_list);
                    if revoked_list.contains(&clean_token) {
                        return Err("This license certificate has been revoked by the Creator. Access permanently denied.".into());
                    }
                    if let Some(ref lid) = lic_id_opt {
                        if revoked_list.contains(lid) {
                            return Err(format!("License certificate {lid} has been revoked by the Creator. Access permanently denied."));
                        }
                    }
                }
            }
        }
    }

    let hwid = get_node_hwid_internal(&app);
    let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let _ = std::fs::create_dir_all(&app_dir);
    let license_path = app_dir.join("hermes_license.key");
    let clock_path = app_dir.join("hermes_clock.state");

    let mut clock_state = aura::licensing::cert::ClockState::load_or_init(&clock_path);
    let result = aura::licensing::cert::LicenseVerifier::verify(&clean_token, &hwid.formatted, &mut clock_state)
        .map_err(|e| e.to_string())?;

    match result {
        aura::licensing::cert::VerificationResult::Valid { cert, remaining_seconds, tier } => {
            let current_crl = load_local_crl(&app);
            if current_crl.contains(&cert.lic_id) || current_crl.contains(&clean_token) {
                return Err(format!("License certificate {} has been revoked by the Creator. Access permanently denied.", cert.lic_id));
            }
            std::fs::write(&license_path, &clean_token).map_err(|e| e.to_string())?;
            let _ = clock_state.save(&clock_path);
            if let Ok(local_dir) = app.path().app_local_data_dir() {
                let _ = std::fs::create_dir_all(&local_dir);
                let _ = std::fs::write(local_dir.join("hermes_license.key"), &clean_token);
                let _ = clock_state.save(local_dir.join("hermes_clock.state"));
            }
            let dto = LicenseStatusDto {
                is_licensed: true,
                hwid: hwid.formatted,
                lic_id: Some(cert.lic_id),
                tier: Some(tier.as_str().to_string()),
                expires_at: Some(cert.expires_at),
                remaining_seconds: Some(remaining_seconds),
                issued_at: Some(cert.issued_at),
                metadata: Some(cert.metadata),
                token: Some(clean_token),
                error: None,
            };
            let _ = app.emit("license-status-changed", dto.clone());
            Ok(dto)
        }
    }
}

#[tauri::command]
async fn process_admin_command(token: String, app: AppHandle) -> Result<String, String> {
    let hwid = get_node_hwid_internal(&app);
    let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;

    let cmd = aura::licensing::verify_admin_command(&token, &hwid.formatted)
        .map_err(|e| format!("Command rejected: {e}"))?;

    match cmd.action {
        aura::licensing::AdminAction::SelfDestruct => {
            log::warn!(target: "hermes::admin", "EXECUTING REMOTE SELF-DESTRUCT COMMAND: {}", cmd.command_id);
            aura::licensing::execute_self_destruct(&app_dir, None);
        }
        aura::licensing::AdminAction::Lock => {
            let mut revoked_entries = Vec::new();
            if let Some(stripped) = cmd.reason.strip_prefix("REVOKED:") {
                let lid = stripped.trim();
                if !lid.is_empty() && lid != "ALL" && lid != "UNKNOWN" && lid != "SPECIFIED" {
                    revoked_entries.push(lid.to_string());
                }
            }
            if let Ok(tok) = std::fs::read_to_string(app_dir.join("hermes_license.key")) {
                let clean = tok.trim().to_string();
                if let Some(lid) = aura::licensing::cert::LicenseVerifier::parse_lic_id(&clean) {
                    revoked_entries.push(lid);
                }
                revoked_entries.push(clean);
            }
            if let Ok(local_dir) = app.path().app_local_data_dir() {
                if let Ok(tok) = std::fs::read_to_string(local_dir.join("hermes_license.key")) {
                    let clean = tok.trim().to_string();
                    if let Some(lid) = aura::licensing::cert::LicenseVerifier::parse_lic_id(&clean) {
                        revoked_entries.push(lid);
                    }
                    revoked_entries.push(clean);
                }
            }
            append_to_local_crl(&app, &revoked_entries);

            let license_path = app_dir.join("hermes_license.key");
            let _ = std::fs::remove_file(license_path);
            if let Ok(local_dir) = app.path().app_local_data_dir() {
                let _ = std::fs::remove_file(local_dir.join("hermes_license.key"));
            }
            let fresh_dto = check_license_internal(&app);
            let _ = app.emit("license-revoked", fresh_dto.clone());
            let _ = app.emit("license-status-changed", fresh_dto);
            log::warn!(target: "hermes::licensing", "Node locked by Creator command: {}", cmd.reason);
            Ok(format!("Node locked: {}", cmd.reason))
        }
        aura::licensing::AdminAction::BroadcastMessage(msg) => {
            Ok(format!("BROADCAST: {msg}"))
        }
    }
}

async fn handle_admin_response(json_res: &serde_json::Value, app: &AppHandle) {
    if let Some(revoked_arr) = json_res.get("revoked_lic_ids").and_then(|v| v.as_array()) {
        let mut revoked_strings = Vec::new();
        for v in revoked_arr {
            if let Some(s) = v.as_str() {
                let clean = s.trim();
                if !clean.is_empty() {
                    revoked_strings.push(clean.to_string());
                }
            }
        }
        if !revoked_strings.is_empty() {
            append_to_local_crl(app, &revoked_strings);
            let fresh = check_license_internal(app);
            if !fresh.is_licensed {
                let _ = app.emit("license-revoked", fresh.clone());
                let _ = app.emit("license-status-changed", fresh);
            }
        }
    }

    if let Some(cmd_token) = json_res.get("admin_command").and_then(|v| v.as_str()) {
        if !cmd_token.trim().is_empty() {
            let _ = process_admin_command(cmd_token.to_string(), app.clone()).await;
        }
    }

    if let Some(ota_val) = json_res.get("ota_offer") {
        if !ota_val.is_null() {
            if let Ok(offer) = serde_json::from_value::<aura::licensing::OtaOffer>(ota_val.clone()) {
                if aura::licensing::verify_ota_offer(&offer, HERMES_VERSION_CODE).is_ok() {
                    let _ = app.emit("ota-offer-available", offer);
                }
            }
        }
    }
}

pub const HERMES_VERSION: &str = "0.1.2";
pub const HERMES_VERSION_CODE: u32 = 1;
pub const DEFAULT_CREATOR_ADMIN_URL: &str = "http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion/api/presence/ping";
pub const DEFAULT_CREATOR_ADMIN_BASE: &str = "http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion";

fn parse_onion_url(url: &str) -> Result<(String, u16, String), String> {
    let trimmed = url.trim();
    let without_scheme = if let Some(stripped) = trimmed.strip_prefix("http://") {
        stripped
    } else if let Some(stripped) = trimmed.strip_prefix("https://") {
        stripped
    } else {
        trimmed
    };

    let (host_port, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };

    let (host, port) = if let Some((h, p)) = host_port.split_once(':') {
        let port_num = p.parse::<u16>().map_err(|_| format!("Invalid port in onion URL: {p}"))?;
        (h.to_string(), port_num)
    } else {
        (host_port.to_string(), 80)
    };

    Ok((host, port, path.to_string()))
}

#[tauri::command]
async fn send_presence_beacon(
    admin_url: Option<String>,
    strict_tor: Option<bool>,
    state: tauri::State<'_, AppState>,
    app: AppHandle,
) -> Result<serde_json::Value, String> {
    let hwid = get_node_hwid_internal(&app);
    let lic = check_license_internal(&app);
    let target = match admin_url {
        Some(ref u) if !u.trim().is_empty() && !u.contains("2ehi57ok") => u.clone(),
        _ => DEFAULT_CREATOR_ADMIN_URL.to_string(),
    };

    let is_strict = strict_tor.unwrap_or(false)
        || std::env::var("HERMES_STRICT_TOR").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);

    let app_dir = app.path().app_data_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let health_status = if aura::licensing::check_recent_rollback(&app_dir).is_some() {
        "CRASH_REVERTED"
    } else {
        "HEALTHY"
    };

    let payload = serde_json::json!({
        "hwid": hwid.formatted,
        "lic_id": lic.lic_id,
        "license_key": lic.token,
        "tier": lic.tier.as_deref().unwrap_or("UNACTIVATED"),
        "version": HERMES_VERSION,
        "version_code": HERMES_VERSION_CODE,
        "health_status": health_status,
        "timestamp": aura::licensing::cert::current_unix_timestamp()
    });

    if target.contains(".onion") {
        let tor_node_opt = {
            let guard = state.tor_node.lock().await;
            guard.clone()
        };

        if let Some(node) = tor_node_opt {
            let (host, port, path) = parse_onion_url(&target)?;
            let payload_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            match node.post_onion_http(&host, port, &path, &payload_bytes).await {
                Ok(resp_bytes) => {
                    if let Ok(json_res) = serde_json::from_slice::<serde_json::Value>(&resp_bytes) {
                        handle_admin_response(&json_res, &app).await;
                        return Ok(json_res);
                    }
                    return Ok(serde_json::json!({ "status": "sent_over_tor" }));
                }
                Err(e) => {
                    log::warn!(target: "hermes::admin", "Beacon over Tor to {target} failed: {e}");
                    if is_strict {
                        log::info!(target: "hermes::admin", "Strict Tor active: skipping localhost dev fallback.");
                        return Ok(serde_json::json!({
                            "status": "tor_failed",
                            "error": format!("{e}"),
                            "message": format!("Strict Tor active: failed to reach {target} over Tor ({e})")
                        }));
                    }
                    log::debug!(target: "hermes::admin", "Beacon over Tor to {target} failed ({e}); checking local admin bridge...");
                }
            }
        } else if is_strict {
            log::info!(target: "hermes::admin", "Strict Tor active: Tor client is not started or still initializing circuits; skipping localhost fallback.");
            return Ok(serde_json::json!({
                "status": "tor_initializing",
                "message": "Strict Tor active: Tor client is not running yet. Complete activation or wait for Tor circuits."
            }));
        }

        if !is_strict {
            // Localhost fallback for developer testing when onion route is establishing or local server is running
            let local_fallback = "http://127.0.0.1:9090/api/presence/ping";
            if let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(2)).build() {
                if let Ok(res) = client.post(local_fallback).json(&payload).send().await {
                    if let Ok(json_res) = res.json::<serde_json::Value>().await {
                        log::info!(target: "hermes::admin", "Beacon delivered via local dev admin bridge (127.0.0.1:9090)");
                        handle_admin_response(&json_res, &app).await;
                        return Ok(json_res);
                    }
                }
            }
        }

        log::debug!(target: "hermes::admin", "Admin endpoint not reachable on this cycle; Tor circuits establishing...");
        return Ok(serde_json::json!({ "status": "tor_connecting", "message": "Establishing Tor circuits to creator onion link..." }));
    }

    // Direct clearnet / localhost request
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;

    match client.post(&target).json(&payload).send().await {
        Ok(res) => {
            if let Ok(json_res) = res.json::<serde_json::Value>().await {
                handle_admin_response(&json_res, &app).await;
                return Ok(json_res);
            }
            Ok(serde_json::json!({ "status": "sent" }))
        }
        Err(e) => {
            Ok(serde_json::json!({ "status": "offline", "error": e.to_string() }))
        }
    }
}

#[tauri::command]
async fn download_and_stage_ota(
    stream_url: String,
    sha256: String,
    admin_base: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let base = admin_base.unwrap_or_else(|| DEFAULT_CREATOR_ADMIN_BASE.to_string());
    let full_url = if stream_url.starts_with("http") {
        stream_url
    } else {
        format!("{}{}", base.trim_end_matches('/'), stream_url)
    };

    let bytes = if full_url.contains(".onion") {
        let node = {
            let guard = state.tor_node.lock().await;
            guard.clone().ok_or_else(|| "Tor client is not connected to download update".to_string())?
        };
        let (host, port, path) = parse_onion_url(&full_url)?;
        node.get_onion_http(&host, port, &path)
            .await
            .map_err(|e| format!("Tor download failed: {e}"))?
    } else {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())?;

        let resp = client.get(&full_url).send().await.map_err(|e| format!("Download failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Server returned HTTP {}", resp.status()));
        }

        resp.bytes().await.map_err(|e| format!("Failed reading stream bytes: {e}"))?.to_vec()
    };

    let exe_path = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let exe_dir = exe_path.parent().unwrap_or_else(|| std::path::Path::new("."));

    let staged_path = aura::licensing::verify_and_stage_binary(&bytes, &sha256, exe_dir)?;
    Ok(format!("Update verified and staged to {}. Please restart Hermes to apply.", staged_path.display()))
}

#[tauri::command]
fn verify_peer_access_pass(token: String) -> Result<bool, String> {
    match aura::licensing::LicenseVerifier::verify_peer_pass(&token) {
        Ok(_) => Ok(true),
        Err(e) => Err(format!("Peer Creator Access Pass rejected: {e}")),
    }
}

#[tauri::command]
async fn fresh_start_tor(state: tauri::State<'_, AppState>, app: AppHandle) -> Result<String, String> {
    {
        let mut node_lock = state.tor_node.lock().await;
        *node_lock = None;
    }
    if let Ok(data_dir) = app.path().app_local_data_dir() {
        let guards_file = data_dir.join("arti").join("state").join("state").join("guards.json");
        if guards_file.is_file() {
            let _ = std::fs::remove_file(&guards_file);
        }
    }
    start_tor_node(false, Vec::new(), None, Some(true), Some(true), state, app).await
}

#[tauri::command]
fn get_transfer_modes() -> Vec<String> {
    vec!["STANDARD".into(), "TURBO".into(), "FOUNTAIN".into()]
}

#[tauri::command]
async fn get_transfer_progress(
    transfer_id: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<TransferProgressDto>, String> {
    let transfers = state.active_transfers.lock().await;
    if let Some(id) = transfer_id {
        Ok(transfers.get(&id).cloned().into_iter().collect())
    } else {
        Ok(transfers.values().cloned().collect())
    }
}

#[tauri::command]
async fn recv_file_transfer(
    save_dir: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let target = if let Some(dir) = save_dir.filter(|s| !s.trim().is_empty()) {
        user_path(&dir, &app)?
    } else {
        let home = app.path().home_dir().map_err(|e| e.to_string())?;
        home.join("Downloads")
    };
    tokio::fs::create_dir_all(&target)
        .await
        .map_err(|e| format!("Failed creating download directory: {e}"))?;
    let mut dir_lock = state.download_dir.lock().await;
    *dir_lock = Some(target.clone());
    if let Some(node) = state.tor_node.lock().await.as_ref() {
        node.set_download_dir(target.clone());
    }
    Ok(target.display().to_string())
}

#[tauri::command]
async fn pick_file() -> Result<Option<String>, String> {
    let file = tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Select File to Transfer")
            .pick_file()
    })
    .await
    .map_err(|e| e.to_string())?;

    Ok(file.map(|p| p.display().to_string()))
}

#[tauri::command]
async fn send_file_transfer(
    file_path: String,
    target_onion: String,
    mode: String,
    circuits: Option<u8>,
    passphrase: String,
    priv_key_bytes: Vec<u8>,
    pub_key_bytes: Option<Vec<u8>>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<TransferStatsDto, String> {
    let node = ready_node(&state).await?;
    let resolved_path = user_path(&file_path, &app)?;
    if !resolved_path.is_file() {
        return Err(format!("File does not exist: {}", resolved_path.display()));
    }

    let privkey = aura::PrivateKey { bytes: priv_key_bytes };
    let sender_pubkey = pub_key_bytes.map(|b| aura::PublicKey { bytes: b });
    let parsed_mode = match mode.to_uppercase().as_str() {
        "TURBO" => TransferMode::Turbo,
        "FOUNTAIN" => TransferMode::Fountain,
        _ => TransferMode::Standard,
    };

    let circuit_count = match parsed_mode {
        TransferMode::Standard => 1,
        TransferMode::Turbo => circuits.unwrap_or(2).clamp(2, 3) as usize,
        TransferMode::Fountain => circuits.unwrap_or(3).clamp(2, 4) as usize,
    };

    let last_emit = Arc::new(std::sync::Mutex::new((std::time::Instant::now(), -1.0f64)));
    let app_handle = app.clone();

    let progress_cb = move |p: TransferProgress| {
        let tid_hex = p.transfer_id.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let percent = if p.total_bytes > 0 {
            (p.bytes_transferred as f64 / p.total_bytes as f64) * 100.0
        } else {
            100.0
        };
        let dto = TransferProgressDto {
            transfer_id: tid_hex,
            bytes_transferred: p.bytes_transferred,
            total_bytes: p.total_bytes,
            current_chunk: p.current_chunk,
            total_chunks: p.total_chunks,
            mode: p.mode.to_string(),
            circuit_count: p.circuit_count,
            is_complete: p.is_complete,
            percent,
        };

        let mut lock = last_emit.lock().unwrap();
        let (ref mut last_time, ref mut last_pct) = *lock;
        let now = std::time::Instant::now();
        let should_emit = p.is_complete
            || (now.duration_since(*last_time) >= Duration::from_millis(100))
            || ((percent - *last_pct).abs() >= 1.0);

        if should_emit {
            *last_time = now;
            *last_pct = percent;
            let _ = app_handle.emit("transfer-progress", &dto);
        }
    };

    let stats = send_file_over_tor(
        &node,
        &target_onion,
        &resolved_path,
        parsed_mode,
        circuit_count,
        &privkey,
        sender_pubkey.as_ref(),
        &passphrase,
        Some(progress_cb),
    )
    .await
    .map_err(|e| format!("{e:#}"))?;

    let tid_hex = stats.transfer_id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    {
        let state = app.state::<AppState>();
        let mut map = state.active_transfers.lock().await;
        map.remove(&tid_hex);
    }
    let dto = TransferStatsDto {
        transfer_id: tid_hex,
        total_bytes: stats.total_bytes,
        total_chunks: stats.total_chunks,
        chunks_sent: stats.chunks_sent,
        chunks_retransmitted: stats.chunks_retransmitted,
        elapsed_ms: stats.elapsed.as_millis() as u64,
        bytes_per_sec: stats.bytes_per_sec,
        mode: stats.mode.to_string(),
    };

    let _ = app.emit("transfer-complete", &dto);
    Ok(dto)
}

const MOAT_DEFAULTS_URL: &str = "https://bridges.torproject.org/moat/circumvention/defaults";

/// POST to Moat, through `proxy` if given.
async fn moat_request(proxy: Option<reqwest::Proxy>, timeout: Duration) -> Result<serde_json::Value, String> {
    let mut client = reqwest::Client::builder().timeout(timeout);
    if let Some(proxy) = proxy {
        client = client.proxy(proxy);
    }
    let resp = client
        .build()
        .map_err(|e| e.to_string())?
        .post(MOAT_DEFAULTS_URL)
        .header("Content-Type", "application/vnd.api+json")
        .body("{}")
        .send()
        .await
        .map_err(|e| format!("{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.json().await.map_err(|e| e.to_string())
}

/// Query Moat through a domain-fronted meek tunnel (lyrebird).
async fn moat_via_meek(pt_state: &Path) -> Result<serde_json::Value, String> {
    let tunnel = MoatTunnel::open(pt_state).await.map_err(|e| format!("{e:#}"))?;
    // PT arguments travel as the SOCKS username; the spec's password for "none" is a NUL byte.
    let proxy = reqwest::Proxy::all(format!("socks5h://{}", tunnel.socks_addr))
        .map_err(|e| e.to_string())?
        .basic_auth(MOAT_MEEK_ARGS, "\0");
    let result = moat_request(Some(proxy), Duration::from_secs(90)).await;
    drop(tunnel);
    result
}

/// Fetch bridges from Tor Project's Moat API. `transport` keeps only lines of that type and
/// `source` only that origin ("builtin", or "bridgedb" for the less widely known ones).
///
/// Like Tor Browser, this goes through a domain-fronted meek tunnel first, so it works where
/// bridges.torproject.org is blocked and the network sees only an ordinary CDN connection.
#[tauri::command]
async fn request_bridges(transport: Option<String>, source: Option<String>, app: AppHandle) -> Result<String, String> {
    let pt_state = app.path().app_local_data_dir().map_err(|e| e.to_string())?.join("pt_state");
    let json = match moat_via_meek(&pt_state).await {
        Ok(json) => json,
        Err(meek_err) => moat_request(None, Duration::from_secs(20)).await.map_err(|direct_err| {
            format!(
                "Could not reach the bridge service (disguised: {meek_err}; direct: {direct_err}). \
                 Use the built-in Snowflake bridges instead."
            )
        })?,
    };

    let all_bridges = moat_lines(&json, transport.as_deref(), source.as_deref());
    if all_bridges.is_empty() {
        return Err("The bridge service returned no matching bridges. Try the built-in bridges.".into());
    }
    Ok(all_bridges.join("\n"))
}

/// Bridge lines from a Moat response, keeping only `transport` and `source` if given.
fn moat_lines(json: &serde_json::Value, transport: Option<&str>, source: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    for setting in json.get("settings").and_then(|v| v.as_array()).into_iter().flatten() {
        let Some(bridges) = setting.get("bridges") else { continue };
        if source.is_some() && bridges.get("source").and_then(|v| v.as_str()) != source {
            continue;
        }
        for s in bridges.get("bridge_strings").and_then(|v| v.as_array()).into_iter().flatten() {
            let Some(line) = s.as_str() else { continue };
            if transport.is_some() && line.split_whitespace().next() != transport {
                continue;
            }
            lines.push(line.to_string());
        }
    }
    lines.sort_by_key(|l| {
        let is_ipv6 = l.split_whitespace().any(|part| part.starts_with('['));
        if is_ipv6 { 1 } else { 0 }
    });
    lines.dedup();
    lines
}

#[tauri::command]
fn log_terminal(level: String, tag: String, message: String) {
    let target = if tag.is_empty() { "hermes::ui" } else { &tag };
    match level.to_lowercase().as_str() {
        "error" => log::error!(target: target, "{}", message),
        "warn" | "warning" => log::warn!(target: target, "{}", message),
        "debug" => log::debug!(target: target, "{}", message),
        _ => log::info!(target: target, "{}", message),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  // Exits when a debugger is attached (Windows); skipped in dev builds so they can be debugged.
  if !cfg!(debug_assertions) {
    aura::protect_process();
  }

  tauri::Builder::default()
    // The plugin defaults to TRACE for every crate, which floods the console and log file with
    // network internals; Info is enough to diagnose problems.
    // Second launches focus the running window instead of starting another Tor client.
    .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }))
    // Arti logs through `tracing`, bridged to `log` (see Cargo.toml), so its messages land in the
    // log file. Its warnings also go to the System Logs view, which is how users can see why Tor
    // is stuck. The plugin's default level (TRACE) would flood everything, so Info is the floor.
    .plugin(
      tauri_plugin_log::Builder::new()
        .level(log::LevelFilter::Info)
        .level_for("tor_dirmgr", log::LevelFilter::Debug)
        .level_for("tor_circmgr", log::LevelFilter::Debug)
        .level_for("tor_guardmgr", log::LevelFilter::Debug)
        .level_for("tor_chanmgr", log::LevelFilter::Debug)
        .level_for("tor_proto", log::LevelFilter::Debug)
        .level_for("tor_netdir", log::LevelFilter::Debug)
        .level_for("arti_client", log::LevelFilter::Debug)
        // The default (one 40 KB file, replaced when full) loses earlier lines within minutes.
        .max_file_size(5_000_000)
        .rotation_strategy(RotationStrategy::KeepSome(3))
        .targets([
            Target::new(TargetKind::Stdout).format(|out, message, record| {
                let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
                let level = record.level();
                let target = record.target();
                let (lvl_color, reset) = match level {
                    log::Level::Error => ("\x1b[1;31m", "\x1b[0m"),
                    log::Level::Warn  => ("\x1b[1;33m", "\x1b[0m"),
                    log::Level::Info  => ("\x1b[1;32m", "\x1b[0m"),
                    log::Level::Debug => ("\x1b[36m", "\x1b[0m"),
                    log::Level::Trace => ("\x1b[90m", "\x1b[0m"),
                };
                let target_styled = if target.starts_with("hermes") || target.starts_with("aura") || target.starts_with("app") {
                    format!("\x1b[1;35m[{}]\x1b[0m", target)
                } else {
                    format!("[{}]", target)
                };
                out.finish(format_args!(
                    "\x1b[90m[{}]\x1b[0m{}[{}{:<5}{}] {}",
                    now,
                    target_styled,
                    lvl_color,
                    level,
                    reset,
                    message
                ))
            }),
            Target::new(TargetKind::LogDir { file_name: None }),
            Target::new(TargetKind::Webview).filter(|meta| {
                meta.level() <= log::Level::Warn && (meta.target().starts_with("tor_") || meta.target().starts_with("arti"))
            }),
        ])
        .build(),
    )
    .setup(|app| {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.show();
            let _ = window.set_focus();
        }
        Ok(())
    })
    .manage(AppState {
        tor_node: Mutex::new(None),
        tor_start: Mutex::new(()),
        start_generation: AtomicU64::new(0),
        active_transfers: Mutex::new(HashMap::new()),
        download_dir: Mutex::new(None),
    })
    .invoke_handler(tauri::generate_handler![
      create_identity,
      encrypt_file,
      decrypt_file,
      sign_message,
      verify_message,
      encrypt_message,
      decrypt_message,
      start_temporary_chat,
      save_vault,
      load_vault,
      start_tor_node,
      connect_peer,
      connect_peer_isolated,
      send_mesh_message,
      send_mesh_message_isolated,
      pack_authenticated_message,
      unpack_authenticated_message,
      get_telemetry,
      toggle_headless,
      request_bridges,
      format_hermes_id,
      parse_hermes_id,
      get_lock_status,
      setup_master_lock,
      verify_master_lock,
      fresh_start_tor,
      get_transfer_modes,
      get_transfer_progress,
      send_file_transfer,
      recv_file_transfer,
      pick_file,
      log_terminal,
      get_node_hwid,
      regenerate_node_hwid,
      reset_node_hwid,
      get_license_status,
      activate_license,
      process_admin_command,
      send_presence_beacon,
      download_and_stage_ota,
      verify_peer_access_pass
    ])
    .build(tauri::generate_context!())
    .expect("error while running tauri application")
    .run(|_app, _event| {
      // A window hidden by "Run Node" comes back when the Dock icon is clicked.
      #[cfg(target_os = "macos")]
      if let tauri::RunEvent::Reopen { .. } = _event {
        if let Some(window) = _app.get_webview_window("main") {
          let _ = window.show();
          let _ = window.set_focus();
        }
      }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(methods: &[Method]) -> Vec<String> {
        methods.iter().map(|m| m.label()).collect()
    }

    #[test]
    fn direct_with_assist_tries_every_transport() {
        let m = connect_methods(false, vec![], None, true).unwrap();
        assert_eq!(labels(&m), [
            "a direct connection",
            "built-in snowflake bridges",
            "webtunnel bridges from the Tor bridge service",
            "built-in obfs4 bridges",
        ]);
    }

    #[test]
    fn mixed_bridge_lines_are_split_hardest_to_block_first() {
        let lines = vec![
            "obfs4 1.2.3.4:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0".to_string(),
            "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://a/b ver=0.0.1".to_string(),
            "Bridge obfs4 5.6.7.8:443 0123456789ABCDEF0123456789ABCDEF01234568 cert=y iat-mode=0".to_string(),
        ];
        let m = connect_methods(true, lines, None, true).unwrap();
        assert_eq!(labels(&m), ["your webtunnel bridges", "your obfs4 bridges", "built-in snowflake bridges"]);
        let Method::Lines(_, obfs4) = &m[1] else { panic!() };
        assert_eq!(obfs4.len(), 2);
    }

    #[test]
    fn without_assist_only_the_users_choice_is_used() {
        let m = connect_methods(true, vec![], Some("snowflake"), false).unwrap();
        assert_eq!(labels(&m), ["built-in snowflake bridges"]);
        assert!(connect_methods(true, vec![" ".into()], None, false).is_err());
    }

    // Needs the network and lyrebird beside the test binary or on PATH:
    //   PATH="$PWD/target/debug:$PATH" cargo test -- --ignored
    #[tokio::test]
    #[ignore = "needs network access and lyrebird"]
    async fn moat_over_meek_returns_bridges() {
        let dir = std::env::temp_dir().join("hermes-moat-test");
        let json = moat_via_meek(&dir).await.expect("moat over meek");
        let settings = json["settings"].as_array().expect("settings array");
        assert!(settings.iter().any(|s| s["bridges"]["bridge_strings"].as_array().is_some_and(|b| !b.is_empty())));
    }
}
