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

async fn install_active_identity(
    state: &AppState,
    identity: aura::Identity,
    passphrase: &str,
) {
    let pub_key = identity.public_key.clone();
    let priv_key = (*identity.unmask_private_key()).clone();
    *state.active_identity.lock().await = Some(identity);
    *state.active_identity_passphrase.lock().await =
        Some(aura::zeroize::Zeroizing::new(passphrase.to_string()));
    if !passphrase.is_empty() {
        let mut pass_lock = state.active_passphrase.lock().await;
        if pass_lock.is_none() {
            *pass_lock = Some(aura::zeroize::Zeroizing::new(passphrase.to_string()));
        }
    }
    if let Some(node) = state.tor_node.lock().await.clone() {
        let _ = node.set_noise_identity(priv_key, pub_key, passphrase).await;
    }
}

async fn active_identity_and_pass(
    state: &AppState,
    override_pass: Option<String>,
) -> Result<(aura::Identity, aura::zeroize::Zeroizing<String>), String> {
    let identity = state
        .active_identity
        .lock()
        .await
        .clone()
        .ok_or_else(|| "No active identity loaded in secure session. Create or load an identity first.".to_string())?;
    let pass = match override_pass {
        Some(p) => aura::zeroize::Zeroizing::new(p),
        None => state
            .active_identity_passphrase
            .lock()
            .await
            .clone()
            .unwrap_or_else(|| aura::zeroize::Zeroizing::new(String::new())),
    };
    Ok((identity, pass))
}

#[tauri::command]
async fn create_identity(
    passphrase: String,
    user_id: String,
    algo: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<u8>, String> {
    let pass_cache = aura::zeroize::Zeroizing::new(passphrase);
    let pass_for_bg = pass_cache.clone();
    let identity = blocking(move || aura::create_identity(&pass_for_bg, &user_id, &algo)).await?;
    let pub_bytes = identity.public_key.bytes.clone();
    install_active_identity(&state, identity, &pass_cache).await;
    Ok(pub_bytes)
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
async fn decrypt_file(
    in_path: String,
    out_path: String,
    passphrase: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let (identity, pass) = active_identity_and_pass(&state, passphrase).await?;
    let (input, output) = (user_path(&in_path, &app)?, user_path(&out_path, &app)?);
    blocking(move || {
        let priv_key = identity.unmask_private_key();
        aura::decrypt_file(&input, &output, &priv_key, &pass)?;
        Ok(output.display().to_string())
    })
    .await
}

#[tauri::command]
async fn sign_message(
    message: Vec<u8>,
    passphrase: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<u8>, String> {
    let (identity, pass) = active_identity_and_pass(&state, passphrase).await?;
    blocking(move || {
        let priv_key = identity.unmask_private_key();
        aura::sign_message(&message, &priv_key, &pass)
    })
    .await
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
async fn decrypt_message(
    ciphertext: Vec<u8>,
    passphrase: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<u8>, String> {
    let (identity, pass) = active_identity_and_pass(&state, passphrase).await?;
    blocking(move || {
        let priv_key = identity.unmask_private_key();
        aura::decrypt_message(&ciphertext, &priv_key, &pass)
    })
    .await
}

#[tauri::command]
async fn start_temporary_chat(state: tauri::State<'_, AppState>) -> Result<Vec<u8>, String> {
    let identity = blocking(aura::start_temporary_chat).await?;
    let pub_bytes = identity.public_key.bytes.clone();
    install_active_identity(&state, identity, "").await;
    Ok(pub_bytes)
}

/// Encrypts the active session identity into a vault file and returns where it was written.
#[tauri::command]
async fn save_vault(
    passphrase: String,
    path: String,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let path = vault_path(&path, &app)?;
    let pass_cache = aura::zeroize::Zeroizing::new(passphrase);
    let identity = state
        .active_identity
        .lock()
        .await
        .clone()
        .ok_or_else(|| "No active cryptographic identity loaded in secure session".to_string())?;
    let id_for_save = identity.clone();
    let pass_for_save = pass_cache.clone();
    let saved_path = blocking(move || {
        aura::save_identity_to_vault(&id_for_save, &pass_for_save, &path)?;
        Ok(path.display().to_string())
    })
    .await?;
    install_active_identity(&state, identity, &pass_cache).await;
    Ok(saved_path)
}

/// Loads and decrypts an identity vault strictly inside Rust session memory, returning `(public_key_bytes, resolved_path)`.
#[tauri::command]
async fn load_vault(
    passphrase: String,
    path: String,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(Vec<u8>, String), String> {
    let mut resolved = vault_path(&path, &app)?;
    // Earlier versions resolved relative vault paths against the working directory.
    let legacy = PathBuf::from(path.trim());
    if !resolved.exists() && legacy.is_relative() && legacy.is_file() {
        resolved = legacy;
    }
    let pass_cache = aura::zeroize::Zeroizing::new(passphrase);
    let pass_for_load = pass_cache.clone();
    let (identity, resolved_str) = blocking(move || {
        let id = aura::load_identity_from_vault(&pass_for_load, &resolved)?;
        Ok((id, resolved.display().to_string()))
    })
    .await?;
    let pub_bytes = identity.public_key.bytes.clone();
    install_active_identity(&state, identity, &pass_cache).await;
    Ok((pub_bytes, resolved_str))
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
    verified_contacts: Mutex<Vec<aura::PublicKey>>,
    active_identity: Mutex<Option<aura::Identity>>,
    active_identity_passphrase: Mutex<Option<aura::zeroize::Zeroizing<String>>>,
    active_passphrase: Mutex<Option<aura::zeroize::Zeroizing<String>>>,
    active_queue_key: Mutex<Option<aura::offline_queue::CachedQueueKey>>,
    contacts_cache: Mutex<Option<String>>,
    verified_ota_offer: Mutex<Option<aura::licensing::OtaOffer>>,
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
        log::info!(target: "hermes::licensing", "Starting Tor client in restricted activation mode (Admin Portal .onion only; P2P hidden service locked until licensed)");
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

    let license = check_license_internal(app);
    if !license.is_licensed {
        return Ok("UNLICENSED_ADMIN_ONLY".to_string());
    }

    restore_and_launch_hidden_service(&node, app, state).await
}

/// Restores any encrypted AVLT Tor onion keystore prior to hidden-service launch, then snapshots
/// newly generated keys into encrypted AVLT storage.
async fn restore_and_launch_hidden_service(
    node: &TorMeshNode,
    app: &AppHandle,
    state: &AppState,
) -> Result<String, String> {
    let data_dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let arti_dir = data_dir.join("arti");
    let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let avlt_path = app_dir.join("hermes_onion_keystore.avlt");
    let pass_opt = state.active_passphrase.lock().await.clone();

    if let Some(ref pass) = pass_opt {
        if !pass.is_empty() && avlt_path.is_file() {
            if let Ok(ks_bytes) = aura::load_avlt_v2_blob(pass, &avlt_path) {
                let _ = aura::mesh_engine::inject_onion_service_key_from_vault(&arti_dir, "hermes", &ks_bytes);
            }
        }
    }

    let addr = node.start_hidden_service().await.map_err(|e| format!("{e:#}"))?;

    if let Some(ref pass) = pass_opt {
        if !pass.is_empty() {
            if let Ok(ks_bytes) = aura::mesh_engine::export_onion_service_key_for_vault(&arti_dir, "hermes") {
                let _ = aura::save_avlt_v2_blob(&ks_bytes, pass, &avlt_path);
            }
        }
    }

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

/// Drains any due offline queue records encrypted in `hermes_offline.queue.vault` once Tor is online
/// and the session passphrase/cached key is unlocked in Rust memory.
async fn flush_offline_queue_once(node: &TorMeshNode, app: &AppHandle) {
    let Ok(app_dir) = app.path().app_data_dir() else {
        return;
    };
    let queue_path = app_dir.join("hermes_offline.queue.vault");
    if !queue_path.is_file() {
        return;
    }

    let state = app.state::<AppState>();
    let pass_opt = state.active_passphrase.lock().await.clone();
    let Some(pass) = pass_opt.filter(|p| !p.is_empty()) else {
        return;
    };
    let cached_key = state.active_queue_key.lock().await.clone();
    let qp_load = queue_path.clone();
    let pass_load = pass.clone();
    let Ok((mut queue, newly_derived)) = blocking(move || {
        aura::offline_queue::OfflineMessageQueue::load_encrypted_with_cached_key(
            &qp_load,
            cached_key.as_ref(),
            &pass_load,
        )
    })
    .await
    else {
        return;
    };

    if let Some(dk) = newly_derived {
        *state.active_queue_key.lock().await = Some(dk);
    }

    let now_secs = aura::licensing::cert::current_unix_timestamp();
    let due = queue.peek_ready(now_secs);
    if due.is_empty() {
        return;
    }

    let mut delivered_count = 0usize;
    let mut changed = false;
    for rec in due {
        let token = node.get_or_create_isolation_token(&rec.recipient_onion);
        let ok = node
            .send_direct_message_isolated(&rec.recipient_onion, Some(&token), &rec.payload)
            .await
            .is_ok();
        let attempt_ts = aura::licensing::cert::current_unix_timestamp();
        if queue.mark_attempt(&rec.id, ok, attempt_ts) {
            changed = true;
            if ok {
                delivered_count += 1;
            }
        }
    }

    if changed {
        if queue.is_empty() {
            let _ = std::fs::remove_file(&queue_path);
        } else {
            let mut key_opt = state.active_queue_key.lock().await.clone();
            if key_opt.is_none() {
                let pass_derive = pass.clone();
                if let Ok(derived) = blocking(move || {
                    aura::offline_queue::OfflineMessageQueue::derive_session_key(&pass_derive)
                })
                .await
                {
                    *state.active_queue_key.lock().await = Some(derived.clone());
                    key_opt = Some(derived);
                }
            }
            let qp_save = queue_path.clone();
            let pass_save = pass.clone();
            let _ = blocking(move || {
                if let Some(ref ck) = key_opt {
                    queue.save_encrypted_with_cached_key(&qp_save, ck)
                } else {
                    queue.save_encrypted(&qp_save, &pass_save)
                }
            })
            .await;
        }
    }

    if delivered_count > 0 {
        let _ = app.emit("offline-queue-flushed", delivered_count);
    }
}

/// Re-test circuits periodically and dispatch any due encrypted offline messages when Tor is online.
fn spawn_health_check(node: Arc<TorMeshNode>, app: AppHandle) {
    let weak = Arc::downgrade(&node);
    drop(node);
    tauri::async_runtime::spawn(async move {
        let mut was_usable = None;
        let mut elapsed_secs = 0u64;
        let tick = Duration::from_secs(15);
        loop {
            tokio::time::sleep(tick).await;
            elapsed_secs = elapsed_secs.saturating_add(15);
            let Some(node) = weak.upgrade() else { return };
            if !node.is_bootstrapped() {
                continue;
            }
            flush_offline_queue_once(&node, &app).await;
            if elapsed_secs < HEALTH_CHECK_EVERY.as_secs() {
                continue;
            }
            elapsed_secs = 0;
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
    let initial_contacts = state.verified_contacts.lock().await.clone();
    node.set_authorized_contacts(initial_contacts).await;
    if let Some(id) = state.active_identity.lock().await.clone() {
        let pass = state
            .active_identity_passphrase
            .lock()
            .await
            .clone()
            .unwrap_or_else(|| aura::zeroize::Zeroizing::new(String::new()));
        let priv_key = (*id.unmask_private_key()).clone();
        let _ = node.set_noise_identity(priv_key, id.public_key.clone(), &pass).await;
    }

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
                    aura::mesh_engine::IncomingTransferEvent::Request { manifest } => {
                        let tid_hex = manifest.transfer_id.iter().map(|b| format!("{b:02x}")).collect::<String>();
                        let req_payload = serde_json::json!({
                            "transfer_id": tid_hex,
                            "filename": manifest.filename,
                            "file_len": manifest.file_len,
                            "mode": manifest.mode.to_string(),
                            "total_chunks": manifest.total_chunks,
                            "sender_pubkey": aura::hex::encode(&manifest.sender_pubkey),
                        });
                        let _ = app.emit("transfer-request", &req_payload);
                    }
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

fn ensure_licensed(app: &AppHandle) -> Result<(), String> {
    let status = check_license_internal(app);
    if status.is_licensed {
        Ok(())
    } else {
        Err(status.error.unwrap_or_else(|| "Active Hermes license required for P2P networking.".into()))
    }
}

#[tauri::command]
async fn connect_peer(target_onion: String, app: AppHandle, state: tauri::State<'_, AppState>) -> Result<(), String> {
    ensure_licensed(&app)?;
    let node = ready_node(&state).await?;
    node.connect_peer(&target_onion).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn connect_peer_isolated(
    target_onion: String,
    contact_id: Option<String>,
    isolation_token: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    ensure_licensed(&app)?;
    let node = ready_node(&state).await?;
    let key = contact_id.or(isolation_token).unwrap_or_else(|| target_onion.clone());
    let token = node.get_or_create_isolation_token(&key);
    node.connect_peer_isolated(&target_onion, &token)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn send_mesh_message(target_onion: String, payload: Vec<u8>, app: AppHandle, state: tauri::State<'_, AppState>) -> Result<(), String> {
    ensure_licensed(&app)?;
    let node = ready_node(&state).await?;
    node.send_direct_message(&target_onion, &payload).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn send_mesh_message_isolated(
    target_onion: String,
    contact_id: Option<String>,
    isolation_token: Option<String>,
    payload: Vec<u8>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    ensure_licensed(&app)?;
    let clean_target = target_onion.trim().to_ascii_lowercase();
    let send_res: anyhow::Result<()> = async {
        let node = ready_node(&state).await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let key = contact_id.or(isolation_token).unwrap_or_else(|| clean_target.clone());
        let token = node.get_or_create_isolation_token(&key);
        node.send_direct_message_isolated(&clean_target, Some(&token), &payload)
            .await
    }
    .await;

    if let Err(err) = send_res {
        // Persist encrypted outbound message into the local AVLT offline queue if unlocked.
        let pass_opt = state.active_passphrase.lock().await.clone();
        if let Some(pass) = pass_opt.filter(|p| !p.is_empty()) {
            if let Ok(app_dir) = app.path().app_data_dir() {
                let queue_path = app_dir.join("hermes_offline.queue.vault");
                let cached_key = state.active_queue_key.lock().await.clone();
                let qp = queue_path.clone();
                let p_clone = pass.clone();
                let onion_for_q = clean_target.clone();
                let payload_for_q = payload.clone();
                let queued_res = blocking(move || {
                    let (mut queue, newly_derived) =
                        aura::offline_queue::OfflineMessageQueue::load_encrypted_with_cached_key(
                            &qp,
                            cached_key.as_ref(),
                            &p_clone,
                        )?;
                    let now_secs = aura::licensing::cert::current_unix_timestamp();
                    queue.enqueue(&onion_for_q, &payload_for_q, now_secs);
                    let session_key = if let Some(ck) = cached_key.or(newly_derived.clone()) {
                        ck
                    } else {
                        aura::offline_queue::OfflineMessageQueue::derive_session_key(&p_clone)?
                    };
                    queue.save_encrypted_with_cached_key(&qp, &session_key)?;
                    Ok(session_key)
                })
                .await;
                if let Ok(sk) = queued_res {
                    *state.active_queue_key.lock().await = Some(sk);
                    let _ = app.emit("offline-message-queued", &clean_target);
                    return Err(format!("QUEUED_OFFLINE: {err:#}"));
                }
            }
        }
        return Err(format!("{err:#}"));
    }
    Ok(())
}

#[tauri::command]
async fn send_noise_connect_request(
    target_onion: String,
    expected_client_auth_hex: String,
    expected_commitment_hex: String,
    payload: Vec<u8>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    ensure_licensed(&app)?;
    let node = ready_node(&state).await?;
    let clean_onion = target_onion.trim().to_ascii_lowercase();
    if !clean_onion.ends_with(".onion") {
        return Err("Valid .onion address is required for Noise_XX channel".to_string());
    }
    let client_auth_bytes = aura::hex::decode(expected_client_auth_hex.trim())
        .map_err(|e| format!("Invalid Hermes ID client auth public key hex: {e}"))?;
    let commitment_bytes = aura::hex::decode(expected_commitment_hex.trim())
        .map_err(|e| format!("Invalid Hermes ID bundle commitment hex: {e}"))?;
    if client_auth_bytes.len() != 32 || commitment_bytes.len() != 32 {
        return Err("Hermes ID client auth key and bundle commitment must be 32 bytes each".to_string());
    }
    let mut client_auth = [0u8; 32];
    let mut commitment = [0u8; 32];
    client_auth.copy_from_slice(&client_auth_bytes);
    commitment.copy_from_slice(&commitment_bytes);

    node.send_noise_connect_request(&clean_onion, &client_auth, &commitment, &payload)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn pack_authenticated_message(
    payload: Vec<u8>,
    recipient_pub_key_bytes: Vec<u8>,
    passphrase: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<u8>, String> {
    let (identity, pass) = active_identity_and_pass(&state, passphrase).await?;
    blocking(move || {
        let recipient_pub = aura::PublicKey { bytes: recipient_pub_key_bytes };
        let sender_priv = identity.unmask_private_key();
        aura::pack_authenticated_message(&payload, &recipient_pub, &sender_priv, &pass)
    })
    .await
}

#[tauri::command]
async fn unpack_authenticated_message(
    ciphertext: Vec<u8>,
    verified_contact_pub_keys: Vec<Vec<u8>>,
    passphrase: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (recipient_identity, pass) = active_identity_and_pass(&state, passphrase).await?;
    blocking(move || {
        let contacts: Vec<aura::PublicKey> = verified_contact_pub_keys
            .into_iter()
            .map(|bytes| aura::PublicKey { bytes })
            .collect();
        let (verified_sender, payload) = aura::unpack_authenticated_message(
            &ciphertext,
            &recipient_identity,
            &pass,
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
async fn format_hermes_id(
    onion: String,
    pub_key_hex: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let node_keys = state.tor_node.lock().await.as_ref().map(|n| {
        (n.client_auth_public_key(), n.noise_static_public_key())
    });
    let (client_auth_opt, noise_pub_opt) = match node_keys {
        Some((ca, ns)) => (Some(ca), Some(ns)),
        None => (None, None),
    };
    let pub_key_bytes = aura::hex::decode(pub_key_hex.trim())
        .map_err(|e| format!("Invalid PGP public key hex: {e}"))?;
    aura::hermes_id::create_hermes_id_from_pgp(
        &onion,
        &pub_key_bytes,
        client_auth_opt.as_ref(),
        noise_pub_opt.as_ref(),
    )
    .map_err(|e| e.to_string())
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
async fn setup_master_lock(
    password: String,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let pass_cache = aura::zeroize::Zeroizing::new(password);
    let pass_bg = pass_cache.clone();
    blocking(move || {
        let app_dir = app.path().app_data_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
        std::fs::create_dir_all(&app_dir)?;
        let lock_file = app_dir.join("hermes_app.lock");
        let record = aura::create_app_lock_record(&pass_bg)?;
        std::fs::write(&lock_file, record)?;
        Ok(())
    })
    .await?;
    if !pass_cache.is_empty() {
        *state.active_passphrase.lock().await = Some(pass_cache);
    }
    Ok(())
}

#[tauri::command]
async fn verify_master_lock(
    password: String,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    let pass_cache = aura::zeroize::Zeroizing::new(password);
    let pass_bg = pass_cache.clone();
    let valid = blocking(move || {
        let app_dir = app.path().app_data_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
        let lock_file = app_dir.join("hermes_app.lock");
        if !lock_file.exists() {
            return Ok(true);
        }

        let record = std::fs::read(&lock_file)?;
        let valid = aura::verify_app_lock_record(&pass_bg, &record)?;
        Ok(valid)
    })
    .await?;
    if valid && !pass_cache.is_empty() {
        *state.active_passphrase.lock().await = Some(pass_cache);
    }
    Ok(valid)
}

#[tauri::command]
async fn lock_node_session(app: AppHandle, state: tauri::State<'_, AppState>) -> Result<(), String> {
    *state.active_identity.lock().await = None;
    *state.active_identity_passphrase.lock().await = None;
    *state.active_passphrase.lock().await = None;
    *state.active_queue_key.lock().await = None;
    *state.contacts_cache.lock().await = None;
    if let Some(node) = state.tor_node.lock().await.clone() {
        node.clear_noise_identity().await;
        node.stop_hidden_service();
    }
    if let Ok(data_dir) = app.path().app_local_data_dir() {
        let _ = aura::mesh_engine::purge_plaintext_onion_keystores(&data_dir.join("arti"));
    }
    Ok(())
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

const MAX_CRL_FILE_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(debug_assertions)]
const MAX_SALT_FILE_BYTES: u64 = 256;
const CLOCK_PERSIST_INTERVAL_SECS: u64 = 60;

fn normalize_license_token(token: &str) -> String {
    token.trim().trim_matches('"').trim_matches('\'').trim().to_string()
}

fn read_bounded_file_to_string(path: &Path, max_bytes: u64, label: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("Failed to stat {label}: {e}"))?;
    if meta.len() > max_bytes {
        return Err(format!("{label} exceeds maximum allowed size ({max_bytes} bytes)"));
    }
    std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {label}: {e}"))
}

fn get_native_node_hwid_internal() -> aura::licensing::NodeHwid {
    aura::licensing::NodeHwid::current_with_salt(None)
}

fn get_node_hwid_internal(app: &AppHandle) -> aura::licensing::NodeHwid {
    #[cfg(debug_assertions)]
    {
        let read_salt = |p: PathBuf| -> Option<String> {
            read_bounded_file_to_string(&p.join("hermes_hwid_salt.txt"), MAX_SALT_FILE_BYTES, "HWID salt")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let salt = app.path().app_data_dir().ok().and_then(&read_salt)
            .or_else(|| app.path().app_local_data_dir().ok().and_then(&read_salt));

        aura::licensing::NodeHwid::current_with_salt(salt.as_deref())
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = app;
        get_native_node_hwid_internal()
    }
}

fn load_local_crl(app: &AppHandle) -> std::collections::HashSet<String> {
    let mut crl = std::collections::HashSet::new();
    let dirs = [
        app.path().app_data_dir().ok(),
        app.path().app_local_data_dir().ok(),
    ];
    for dir_opt in dirs {
        let Some(dir) = dir_opt else { continue; };
        let path = dir.join("hermes_revoked.crl");
        if let Ok(text) = read_bounded_file_to_string(&path, MAX_CRL_FILE_BYTES, "CRL file") {
            for line in text.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    crl.insert(trimmed.to_string());
                }
            }
        }
    }
    crl
}

fn is_token_or_id_revoked(
    crl: &std::collections::HashSet<String>,
    clean_token: &str,
    lic_id: Option<&str>,
) -> bool {
    crl.contains(clean_token) || lic_id.is_some_and(|lid| crl.contains(lid.trim()))
}

fn purge_license_files(app: &AppHandle) {
    if let Ok(app_dir) = app.path().app_data_dir() {
        let _ = std::fs::remove_file(app_dir.join("hermes_license.key"));
    }
    if let Ok(local_dir) = app.path().app_local_data_dir() {
        let _ = std::fs::remove_file(local_dir.join("hermes_license.key"));
    }
}

fn has_persisted_license_key(app: &AppHandle) -> bool {
    let app_has = app.path().app_data_dir().ok().is_some_and(|d| d.join("hermes_license.key").exists());
    let local_has = app.path().app_local_data_dir().ok().is_some_and(|d| d.join("hermes_license.key").exists());
    app_has || local_has
}

fn load_verified_clock_across_dirs(
    app: &AppHandle,
    native_hwid: &str,
    require_existing: bool,
) -> Result<(aura::licensing::cert::ClockState, u64, bool), aura::licensing::cert::VerificationError> {
    let app_clock = app.path().app_data_dir().ok().map(|d| d.join("hermes_clock.state"));
    let local_clock = app.path().app_local_data_dir().ok().map(|d| d.join("hermes_clock.state"));

    let mut max_seen: Option<u64> = None;
    let mut all_mirrors_present = true;

    for path_opt in [&app_clock, &local_clock] {
        let Some(path) = path_opt else { continue; };
        if path.exists() {
            let loaded = aura::licensing::cert::ClockState::load_verified_or_init(path, native_hwid, true)?;
            max_seen = Some(match max_seen {
                Some(prev) => prev.max(loaded.last_seen_unix),
                None => loaded.last_seen_unix,
            });
        } else {
            all_mirrors_present = false;
        }
    }

    match max_seen {
        Some(ts) => Ok((
            aura::licensing::cert::ClockState { last_seen_unix: ts },
            ts,
            !all_mirrors_present,
        )),
        None => {
            if require_existing {
                Err(aura::licensing::cert::VerificationError::ClockStateTampered(
                    "Monotonic clock state missing for existing license".into(),
                ))
            } else {
                let now = aura::licensing::cert::current_unix_timestamp();
                Ok((
                    aura::licensing::cert::ClockState { last_seen_unix: now },
                    0,
                    true,
                ))
            }
        }
    }
}

fn save_verified_clock_across_dirs(
    app: &AppHandle,
    native_hwid: &str,
    clock_state: &aura::licensing::cert::ClockState,
) {
    if let Ok(app_dir) = app.path().app_data_dir() {
        let _ = clock_state.save_verified(app_dir.join("hermes_clock.state"), native_hwid);
    }
    if let Ok(local_dir) = app.path().app_local_data_dir() {
        let _ = clock_state.save_verified(local_dir.join("hermes_clock.state"), native_hwid);
    }
}

fn unlicensed_status(hwid: String, lic_id: Option<String>, error: String) -> LicenseStatusDto {
    LicenseStatusDto {
        is_licensed: false,
        hwid,
        lic_id,
        tier: None,
        expires_at: None,
        remaining_seconds: None,
        issued_at: None,
        metadata: None,
        token: None,
        error: Some(error),
    }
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
    let native_hwid = get_native_node_hwid_internal();
    let app_dir = match app.path().app_data_dir() {
        Ok(d) => d,
        Err(e) => {
            return unlicensed_status(
                hwid.formatted,
                None,
                format!("Failed to resolve app data directory: {e}"),
            );
        }
    };

    let license_path = {
        let app_lic = app_dir.join("hermes_license.key");
        if app_lic.exists() {
            app_lic
        } else if let Ok(local_dir) = app.path().app_local_data_dir() {
            let local_lic = local_dir.join("hermes_license.key");
            if local_lic.exists() {
                local_lic
            } else {
                app_lic
            }
        } else {
            app_lic
        }
    };

    if !license_path.exists() {
        return unlicensed_status(
            hwid.formatted,
            None,
            "No license found. Please enter a valid Creator License key.".into(),
        );
    }

    let token = match read_bounded_file_to_string(
        &license_path,
        aura::licensing::cert::MAX_LICENSE_TOKEN_BYTES as u64,
        "license file",
    ) {
        Ok(t) => normalize_license_token(&t),
        Err(e) => return unlicensed_status(hwid.formatted, None, e),
    };

    // Check Certificate Revocation List (CRL)
    let crl = load_local_crl(app);
    let lic_id_opt = aura::licensing::cert::LicenseVerifier::parse_lic_id(&token);
    if is_token_or_id_revoked(&crl, &token, lic_id_opt.as_deref()) {
        purge_license_files(app);
        return unlicensed_status(
            hwid.formatted,
            lic_id_opt,
            "This license certificate has been revoked by the Creator. Access permanently denied.".into(),
        );
    }

    let (mut clock_state, persisted_seen, needs_mirror_sync) =
        match load_verified_clock_across_dirs(app, &native_hwid.formatted, true) {
            Ok(res) => res,
            Err(e) => return unlicensed_status(hwid.formatted, lic_id_opt, e.to_string()),
        };

    match aura::licensing::cert::LicenseVerifier::verify(&token, &hwid.formatted, &mut clock_state) {
        Ok(aura::licensing::cert::VerificationResult::Valid { cert, remaining_seconds, tier }) => {
            if is_token_or_id_revoked(&crl, &token, Some(&cert.lic_id)) {
                purge_license_files(app);
                return unlicensed_status(
                    hwid.formatted,
                    Some(cert.lic_id),
                    "This license certificate has been revoked by the Creator. Access permanently denied.".into(),
                );
            }
            if needs_mirror_sync || clock_state.last_seen_unix.saturating_sub(persisted_seen) >= CLOCK_PERSIST_INTERVAL_SECS {
                save_verified_clock_across_dirs(app, &native_hwid.formatted, &clock_state);
            }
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
        Err(e) => unlicensed_status(hwid.formatted, lic_id_opt, e.to_string()),
    }
}

#[tauri::command]
fn get_node_hwid(app: AppHandle) -> String {
    get_node_hwid_internal(&app).formatted
}

#[tauri::command]
async fn regenerate_node_hwid(
    state: tauri::State<'_, AppState>,
    app: AppHandle,
) -> Result<LicenseStatusDto, String> {
    #[cfg(not(debug_assertions))]
    {
        let _ = (state, app);
        return Err("HWID test overrides are disabled in release builds.".into());
    }
    #[cfg(debug_assertions)]
    {
        let new_salt = aura::licensing::generate_test_salt();

        // Persist salt to app_data_dir and app_local_data_dir; preserve hermes_clock.state
        // so test HWID rotation can never reset monotonic rollback protection.
        if let Ok(app_dir) = app.path().app_data_dir() {
            let _ = std::fs::create_dir_all(&app_dir);
            let _ = std::fs::write(app_dir.join("hermes_hwid_salt.txt"), &new_salt);
            let _ = std::fs::remove_file(app_dir.join("hermes_license.key"));
        }
        if let Ok(local_dir) = app.path().app_local_data_dir() {
            let _ = std::fs::create_dir_all(&local_dir);
            let _ = std::fs::write(local_dir.join("hermes_hwid_salt.txt"), &new_salt);
            let _ = std::fs::remove_file(local_dir.join("hermes_license.key"));
        }
        if let Some(node) = state.tor_node.lock().await.clone() {
            node.stop_hidden_service();
        }

        let hwid = aura::licensing::NodeHwid::current_with_salt(Some(&new_salt));
        log::info!(target: "hermes::licensing", "Regenerated new testing Node HWID: {}", hwid.formatted);
        let dto = unlicensed_status(
            hwid.formatted,
            None,
            "New Hardware ID generated. Please activate with a Creator License key for this HWID.".into(),
        );
        let _ = app.emit("license-status-changed", dto.clone());
        Ok(dto)
    }
}

#[tauri::command]
async fn reset_node_hwid(
    state: tauri::State<'_, AppState>,
    app: AppHandle,
) -> Result<LicenseStatusDto, String> {
    #[cfg(not(debug_assertions))]
    {
        let _ = (state, app);
        return Err("HWID test overrides are disabled in release builds.".into());
    }
    #[cfg(debug_assertions)]
    {
        if let Ok(app_dir) = app.path().app_data_dir() {
            let _ = std::fs::remove_file(app_dir.join("hermes_hwid_salt.txt"));
            let _ = std::fs::remove_file(app_dir.join("hermes_license.key"));
        }
        if let Ok(local_dir) = app.path().app_local_data_dir() {
            let _ = std::fs::remove_file(local_dir.join("hermes_hwid_salt.txt"));
            let _ = std::fs::remove_file(local_dir.join("hermes_license.key"));
        }
        if let Some(node) = state.tor_node.lock().await.clone() {
            node.stop_hidden_service();
        }

        let hwid = get_native_node_hwid_internal();
        log::info!(target: "hermes::licensing", "Reset to native hardware HWID: {}", hwid.formatted);
        let dto = unlicensed_status(
            hwid.formatted,
            None,
            "Reverted to native Hardware ID. Please activate with a Creator License key.".into(),
        );
        let _ = app.emit("license-status-changed", dto.clone());
        Ok(dto)
    }
}

#[tauri::command]
fn get_license_status(app: AppHandle) -> LicenseStatusDto {
    check_license_internal(&app)
}

#[tauri::command]
async fn activate_license(token: String, state: tauri::State<'_, AppState>, app: AppHandle) -> Result<LicenseStatusDto, String> {
    let clean_token = normalize_license_token(&token);
    if clean_token.len() > aura::licensing::cert::MAX_LICENSE_TOKEN_BYTES {
        return Err("Malformed license token format".into());
    }
    let crl = load_local_crl(&app);
    let lic_id_opt = aura::licensing::cert::LicenseVerifier::parse_lic_id(&clean_token);

    if is_token_or_id_revoked(&crl, &clean_token, lic_id_opt.as_deref()) {
        return Err(match lic_id_opt {
            Some(ref lid) if crl.contains(lid.trim()) => format!(
                "License certificate {lid} has been revoked by the Creator. Access permanently denied."
            ),
            _ => "This license certificate has been revoked by the Creator. Access permanently denied.".into(),
        });
    }

    // Online CRL sync with Creator Admin portal strictly over Tor (.onion only; never localhost/clearnet)
    let tor_node_opt = {
        let guard = state.tor_node.lock().await;
        guard.clone()
    };
    if let Some(ref node) = tor_node_opt {
        if node.is_bootstrapped() {
            let admin_base = default_creator_admin_base();
            if let Ok((host, port, _)) = parse_onion_url(&admin_base) {
                if let Ok(resp_bytes) = node.get_onion_http(&host, port, "/api/licenses/revoked").await {
                    if let Ok(revoked_list) = serde_json::from_slice::<Vec<String>>(&resp_bytes) {
                        if !revoked_list.is_empty() {
                            append_to_local_crl(&app, &revoked_list);
                            let refreshed_crl = load_local_crl(&app);
                            if is_token_or_id_revoked(&refreshed_crl, &clean_token, lic_id_opt.as_deref()) {
                                return Err(match lic_id_opt {
                                    Some(ref lid) if refreshed_crl.contains(lid.trim()) => format!(
                                        "License certificate {lid} has been revoked by the Creator. Access permanently denied."
                                    ),
                                    _ => "This license certificate has been revoked by the Creator. Access permanently denied.".into(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let hwid = get_node_hwid_internal(&app);
    let native_hwid = get_native_node_hwid_internal();
    let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let _ = std::fs::create_dir_all(&app_dir);
    let license_path = app_dir.join("hermes_license.key");

    let require_existing_clock = has_persisted_license_key(&app);
    let (mut clock_state, _, _) =
        load_verified_clock_across_dirs(&app, &native_hwid.formatted, require_existing_clock)
            .map_err(|e| e.to_string())?;
    let result = aura::licensing::cert::LicenseVerifier::verify(&clean_token, &hwid.formatted, &mut clock_state)
        .map_err(|e| e.to_string())?;

    match result {
        aura::licensing::cert::VerificationResult::Valid { cert, remaining_seconds, tier } => {
            let current_crl = load_local_crl(&app);
            if is_token_or_id_revoked(&current_crl, &clean_token, Some(&cert.lic_id)) {
                return Err(format!("License certificate {} has been revoked by the Creator. Access permanently denied.", cert.lic_id));
            }
            std::fs::write(&license_path, &clean_token).map_err(|e| e.to_string())?;
            if let Ok(local_dir) = app.path().app_local_data_dir() {
                let _ = std::fs::create_dir_all(&local_dir);
                let _ = std::fs::write(local_dir.join("hermes_license.key"), &clean_token);
            }
            save_verified_clock_across_dirs(&app, &native_hwid.formatted, &clock_state);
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
            if let Some(node) = tor_node_opt {
                if node.is_bootstrapped() && node.get_onion_address().is_none() {
                    let app_clone = app.clone();
                    tokio::spawn(async move {
                        let st = app_clone.state::<AppState>();
                        match restore_and_launch_hidden_service(&node, &app_clone, &st).await {
                            Ok(addr) => {
                                let _ = app_clone.emit("tor-onion-ready", addr);
                            }
                            Err(e) => {
                                tor_log(&app_clone, "WARN", format!("Could not launch hidden service after activation: {e}"));
                            }
                        }
                    });
                }
            }
            Ok(dto)
        }
    }
}

/// Verifies and executes a signed administrative command, returning its parsed action and summary.
fn execute_admin_command_verified(
    token: &str,
    app: &AppHandle,
) -> Result<(aura::licensing::AdminAction, String), String> {
    let hwid = get_node_hwid_internal(app);
    let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;

    let cmd = aura::licensing::verify_admin_command(token, &hwid.formatted)
        .map_err(|e| format!("Command rejected: {e}"))?;
    check_and_record_admin_nonce(&app_dir, cmd.nonce)?;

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
            if let Ok(tok) = read_bounded_file_to_string(
                &app_dir.join("hermes_license.key"),
                aura::licensing::cert::MAX_LICENSE_TOKEN_BYTES as u64,
                "license file",
            ) {
                let clean = normalize_license_token(&tok);
                if let Some(lid) = aura::licensing::cert::LicenseVerifier::parse_lic_id(&clean) {
                    revoked_entries.push(lid);
                }
                revoked_entries.push(clean);
            }
            if let Ok(local_dir) = app.path().app_local_data_dir() {
                if let Ok(tok) = read_bounded_file_to_string(
                    &local_dir.join("hermes_license.key"),
                    aura::licensing::cert::MAX_LICENSE_TOKEN_BYTES as u64,
                    "license file",
                ) {
                    let clean = normalize_license_token(&tok);
                    if let Some(lid) = aura::licensing::cert::LicenseVerifier::parse_lic_id(&clean) {
                        revoked_entries.push(lid);
                    }
                    revoked_entries.push(clean);
                }
            }
            append_to_local_crl(app, &revoked_entries);
            purge_license_files(app);

            let fresh_dto = check_license_internal(app);
            let _ = app.emit("license-revoked", fresh_dto.clone());
            let _ = app.emit("license-status-changed", fresh_dto);
            log::warn!(target: "hermes::licensing", "Node locked by Creator command: {}", cmd.reason);
            Ok((aura::licensing::AdminAction::Lock, format!("Node locked: {}", cmd.reason)))
        }
        aura::licensing::AdminAction::BroadcastMessage(msg) => {
            let summary = format!("BROADCAST: {msg}");
            Ok((aura::licensing::AdminAction::BroadcastMessage(msg), summary))
        }
    }
}

async fn stop_hidden_service_if_running(app: &AppHandle) {
    if let Some(st) = app.try_state::<AppState>() {
        if let Some(node) = st.tor_node.lock().await.clone() {
            node.stop_hidden_service();
        }
    }
}

#[tauri::command]
async fn process_admin_command(token: String, app: AppHandle) -> Result<String, String> {
    let (action, summary) = execute_admin_command_verified(&token, &app)?;
    match action {
        aura::licensing::AdminAction::BroadcastMessage(msg) => {
            let _ = app.emit("admin-broadcast", msg);
        }
        aura::licensing::AdminAction::Lock => {
            stop_hidden_service_if_running(&app).await;
        }
        aura::licensing::AdminAction::SelfDestruct => {}
    }
    Ok(summary)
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
                stop_hidden_service_if_running(app).await;
                let _ = app.emit("license-revoked", fresh.clone());
                let _ = app.emit("license-status-changed", fresh);
            }
        }
    }

    if let Some(cmd_token) = json_res.get("admin_command").and_then(|v| v.as_str()) {
        if !cmd_token.trim().is_empty() {
            match execute_admin_command_verified(cmd_token, app) {
                Ok((aura::licensing::AdminAction::BroadcastMessage(msg), _)) => {
                    let _ = app.emit("admin-broadcast", msg);
                }
                Ok((aura::licensing::AdminAction::Lock, _)) => {
                    stop_hidden_service_if_running(app).await;
                }
                Ok(_) => {}
                Err(e) => {
                    log::warn!(target: "hermes::admin", "Ignored rejected admin command: {e}");
                }
            }
        }
    }

    if let Some(ota_val) = json_res.get("ota_offer") {
        if ota_val.is_null() {
            if let Some(st) = app.try_state::<AppState>() {
                *st.verified_ota_offer.lock().await = None;
            }
        } else {
            let verified = serde_json::from_value::<aura::licensing::OtaOffer>(ota_val.clone())
                .ok()
                .filter(|offer| aura::licensing::verify_ota_offer(offer, HERMES_VERSION_CODE).is_ok());
            match verified {
                Some(offer) => {
                    if let Some(st) = app.try_state::<AppState>() {
                        *st.verified_ota_offer.lock().await = Some(offer.clone());
                    }
                    let _ = app.emit("ota-offer-available", offer);
                }
                None => {
                    log::warn!(target: "hermes::admin", "Rejected unverified or malformed OTA offer from admin response");
                    if let Some(st) = app.try_state::<AppState>() {
                        *st.verified_ota_offer.lock().await = None;
                    }
                }
            }
        }
    }
}

pub const HERMES_VERSION: &str = "0.1.2";
pub const HERMES_VERSION_CODE: u32 = 1;
pub const DEFAULT_CREATOR_ADMIN_URL: &str = "http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion/api/presence/ping";
pub const DEFAULT_CREATOR_ADMIN_BASE: &str = "http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion";
const LEGACY_DEFAULT_ADMIN_ONION_HOST: &str = "3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion";

fn resolve_admin_base_from_override(override_onion: Option<&str>) -> String {
    if let Some(raw) = override_onion {
        let trimmed = raw.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            let without_path = trimmed
                .strip_suffix("/api/presence/ping")
                .unwrap_or(trimmed)
                .trim_end_matches('/');
            if without_path.contains("://") {
                return without_path.to_string();
            }
            return format!("http://{without_path}");
        }
    }
    DEFAULT_CREATOR_ADMIN_BASE.to_string()
}

/// Returns the active Creator Admin `.onion` base URL, supporting compile-time `HERMES_ADMIN_ONION` override.
pub fn default_creator_admin_base() -> String {
    resolve_admin_base_from_override(option_env!("HERMES_ADMIN_ONION"))
}

/// Returns the active Creator Admin presence ping URL, supporting compile-time `HERMES_ADMIN_ONION` override.
pub fn default_creator_admin_url() -> String {
    format!("{}/api/presence/ping", default_creator_admin_base().trim_end_matches('/'))
}

fn resolve_admin_override(explicit: Option<&str>, compile_override: Option<&str>, default_val: String) -> String {
    let has_compile_override = compile_override.is_some_and(|v| !v.trim().is_empty());
    match explicit {
        Some(raw) => {
            let trimmed = raw.trim();
            let is_stale_default = trimmed.contains("2ehi57ok")
                || (has_compile_override && trimmed.contains(LEGACY_DEFAULT_ADMIN_ONION_HOST));
            if trimmed.is_empty() || is_stale_default {
                default_val
            } else {
                trimmed.to_string()
            }
        }
        None => default_val,
    }
}

fn parse_onion_url(url: &str) -> Result<(String, u16, String), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Admin endpoint URL cannot be empty".into());
    }
    let without_scheme = if let Some(stripped) = trimmed.strip_prefix("http://") {
        stripped
    } else if let Some(stripped) = trimmed.strip_prefix("https://") {
        stripped
    } else if trimmed.contains("://") {
        return Err("Only http:// Tor .onion URLs are permitted".into());
    } else {
        trimmed
    };

    let (host_port, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };

    if host_port.contains('@')
        || host_port.chars().any(|c| c.is_control() || c.is_whitespace())
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Malformed or unsafe characters in Tor .onion admin URL".into());
    }

    let (host, port) = if let Some((h, p)) = host_port.split_once(':') {
        let port_num = p.parse::<u16>().map_err(|_| format!("Invalid port in onion URL: {p}"))?;
        if port_num == 0 {
            return Err("Invalid port 0 in onion URL".into());
        }
        (h.to_string(), port_num)
    } else {
        (host_port.to_string(), 80)
    };

    let lower_host = host.trim().to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.starts_with("127.")
        || !lower_host.ends_with(".onion")
        || lower_host.len() <= ".onion".len()
    {
        return Err(format!(
            "Refusing non-Tor admin endpoint '{host}': only Tor .onion hidden service addresses are permitted"
        ));
    }

    Ok((lower_host, port, path.to_string()))
}

static ADMIN_NONCE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn check_and_record_admin_nonce(app_dir: &Path, nonce: u64) -> Result<(), String> {
    use std::io::Write;

    let _guard = ADMIN_NONCE_LOCK
        .lock()
        .map_err(|_| "Admin nonce mutex poisoned".to_string())?;

    std::fs::create_dir_all(app_dir)
        .map_err(|e| format!("Failed creating admin nonce directory {}: {e}", app_dir.display()))?;

    let nonce_path = app_dir.join("hermes_admin_nonce.state");
    let last_nonce: u64 = match std::fs::read_to_string(&nonce_path) {
        Ok(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                0
            } else {
                trimmed.parse::<u64>().map_err(|e| {
                    format!("Corrupt admin nonce state at {}: {e}", nonce_path.display())
                })?
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => {
            return Err(format!("Failed reading admin nonce state at {}: {e}", nonce_path.display()));
        }
    };

    if nonce <= last_nonce {
        return Err(format!("Replayed or stale admin command nonce {nonce} <= {last_nonce}"));
    }

    let tmp_path = app_dir.join(format!("hermes_admin_nonce.state.{}.tmp", std::process::id()));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed opening temporary admin nonce file {}: {e}", tmp_path.display()))?;
        file.write_all(nonce.to_string().as_bytes()).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            format!("Failed writing admin nonce state: {e}")
        })?;
        file.sync_all().map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            format!("Failed syncing admin nonce state: {e}")
        })?;
    }
    std::fs::rename(&tmp_path, &nonce_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("Failed committing admin nonce state to {}: {e}", nonce_path.display())
    })?;

    Ok(())
}

#[tauri::command]
async fn send_presence_beacon(
    admin_url: Option<String>,
    _strict_tor: Option<bool>,
    state: tauri::State<'_, AppState>,
    app: AppHandle,
) -> Result<serde_json::Value, String> {
    let hwid = get_node_hwid_internal(&app);
    let lic = check_license_internal(&app);
    let target = resolve_admin_override(
        admin_url.as_deref(),
        option_env!("HERMES_ADMIN_ONION"),
        default_creator_admin_url(),
    );

    let (host, port, path) = parse_onion_url(&target)?;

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

    let tor_node_opt = {
        let guard = state.tor_node.lock().await;
        guard.clone()
    };

    if let Some(node) = tor_node_opt {
        if !node.is_bootstrapped() {
            return Ok(serde_json::json!({
                "status": "tor_initializing",
                "message": "Tor circuits bootstrapping; beacon queued until onion routing is ready."
            }));
        }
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
                return Ok(serde_json::json!({
                    "status": "tor_failed",
                    "error": format!("{e}"),
                    "message": format!("Failed to reach Creator .onion service over Tor ({e})")
                }));
            }
        }
    }

    Ok(serde_json::json!({
        "status": "tor_initializing",
        "message": "Tor client not initialized yet; admin communication waits for Tor circuits."
    }))
}

fn resolve_verified_ota_offer_with<F>(
    cached_offer: Option<&aura::licensing::OtaOffer>,
    stream_url: &str,
    sha256: &str,
    build_id: Option<String>,
    version: Option<String>,
    version_code: Option<u32>,
    creator_sig: Option<String>,
    local_version_code: u32,
    verify_fn: F,
) -> Result<aura::licensing::OtaOffer, String>
where
    F: FnOnce(&aura::licensing::OtaOffer, u32) -> Result<(), String>,
{
    let clean_url = stream_url.trim();
    let clean_sha = sha256.trim().to_lowercase();
    if clean_url.is_empty() || clean_sha.is_empty() {
        return Err("OTA download rejected: stream_url and sha256 are required".to_string());
    }

    let offer = match (build_id, version, version_code, creator_sig) {
        (Some(b_id), Some(ver), Some(vc), Some(sig)) => aura::licensing::OtaOffer {
            build_id: b_id,
            label: String::new(),
            version: ver,
            version_code: vc,
            sha256: clean_sha.clone(),
            file_size: 0,
            creator_sig: sig,
            release_notes: String::new(),
            stream_url: clean_url.to_string(),
            mandatory: false,
        },
        (None, None, None, None) => {
            let cached = cached_offer.cloned().ok_or_else(|| {
                "OTA download rejected: no verified OTA offer cached in session".to_string()
            })?;
            if cached.stream_url.trim() != clean_url
                || cached.sha256.trim().to_lowercase() != clean_sha
            {
                return Err(
                    "OTA download rejected: requested stream_url or sha256 does not match verified session OTA offer"
                        .to_string(),
                );
            }
            cached
        }
        _ => {
            return Err(
                "OTA download rejected: incomplete explicit OTA offer fields (supply all of build_id, version, version_code, creator_sig, or omit all to use cached verified offer)"
                    .to_string(),
            );
        }
    };

    verify_fn(&offer, local_version_code)
        .map_err(|e| format!("OTA offer signature verification failed: {e}"))?;

    if offer.file_size > aura::licensing::updater::MAX_OTA_BINARY_BYTES {
        return Err(format!(
            "OTA offer rejected: declared file_size {} exceeds {} byte cap",
            offer.file_size,
            aura::licensing::updater::MAX_OTA_BINARY_BYTES
        ));
    }

    Ok(offer)
}

fn resolve_verified_ota_offer(
    cached_offer: Option<&aura::licensing::OtaOffer>,
    stream_url: &str,
    sha256: &str,
    build_id: Option<String>,
    version: Option<String>,
    version_code: Option<u32>,
    creator_sig: Option<String>,
    local_version_code: u32,
) -> Result<aura::licensing::OtaOffer, String> {
    resolve_verified_ota_offer_with(
        cached_offer,
        stream_url,
        sha256,
        build_id,
        version,
        version_code,
        creator_sig,
        local_version_code,
        aura::licensing::verify_ota_offer,
    )
}

#[tauri::command]
async fn download_and_stage_ota(
    stream_url: String,
    sha256: String,
    admin_base: Option<String>,
    build_id: Option<String>,
    version: Option<String>,
    version_code: Option<u32>,
    creator_sig: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let verified_offer = {
        let cached_guard = state.verified_ota_offer.lock().await;
        resolve_verified_ota_offer(
            cached_guard.as_ref(),
            &stream_url,
            &sha256,
            build_id,
            version,
            version_code,
            creator_sig,
            HERMES_VERSION_CODE,
        )?
    };

    let base = resolve_admin_override(
        admin_base.as_deref(),
        option_env!("HERMES_ADMIN_ONION"),
        default_creator_admin_base(),
    );
    let clean_stream_url = verified_offer.stream_url.trim().to_string();
    let full_url = if clean_stream_url.starts_with("http://") || clean_stream_url.starts_with("https://") {
        clean_stream_url
    } else {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            clean_stream_url.trim_start_matches('/')
        )
    };

    let (host, port, path) = parse_onion_url(&full_url)?;
    let node = {
        let guard = state.tor_node.lock().await;
        guard.clone().ok_or_else(|| "Tor client is not connected to download update".to_string())?
    };
    let bytes = node
        .get_onion_http(&host, port, &path)
        .await
        .map_err(|e| format!("Tor OTA download failed: {e}"))?;

    if verified_offer.file_size > 0 && (bytes.len() as u64) != verified_offer.file_size {
        return Err(format!(
            "OTA binary size mismatch: expected {} bytes, downloaded {} bytes",
            verified_offer.file_size,
            bytes.len()
        ));
    }

    let exe_path = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let exe_dir = exe_path.parent().unwrap_or_else(|| std::path::Path::new("."));

    let staged_path = aura::licensing::verify_and_stage_binary(&bytes, &verified_offer.sha256, exe_dir)?;
    *state.verified_ota_offer.lock().await = None;
    Ok(format!("Update verified over Tor and staged to {}. Please restart Hermes to apply.", staged_path.display()))
}

#[tauri::command]
fn verify_peer_access_pass(token: String, app: AppHandle) -> Result<bool, String> {
    let clean_token = normalize_license_token(&token);
    let cert = aura::licensing::LicenseVerifier::verify_peer_pass(&clean_token)
        .map_err(|e| format!("Peer Creator Access Pass rejected: {e}"))?;
    let crl = load_local_crl(&app);
    if is_token_or_id_revoked(&crl, &clean_token, Some(&cert.lic_id)) {
        return Err(format!("Peer Creator Access Pass {} has been revoked.", cert.lic_id));
    }
    Ok(true)
}

#[tauri::command]
async fn fresh_start_tor(state: tauri::State<'_, AppState>, app: AppHandle) -> Result<String, String> {
    {
        let mut node_lock = state.tor_node.lock().await;
        if let Some(node) = node_lock.take() {
            node.stop_hidden_service();
        }
    }
    if let Ok(data_dir) = app.path().app_local_data_dir() {
        let arti_dir = data_dir.join("arti");
        let _ = aura::mesh_engine::purge_plaintext_onion_keystores(&arti_dir);
        let guards_file = arti_dir.join("state").join("state").join("guards.json");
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
async fn register_verified_contacts(
    contact_pub_keys: Vec<Vec<u8>>,
    state: tauri::State<'_, AppState>,
) -> Result<usize, String> {
    let keys: Vec<aura::PublicKey> = contact_pub_keys
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|bytes| aura::PublicKey { bytes })
        .collect();
    let count = keys.len();
    *state.verified_contacts.lock().await = keys.clone();
    let node_opt = state.tor_node.lock().await.clone();
    if let Some(node) = node_opt {
        node.set_authorized_contacts(keys).await;
    }
    Ok(count)
}

#[tauri::command]
async fn respond_file_transfer(
    transfer_id: String,
    accept: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let raw = aura::hex::decode(transfer_id.trim())
        .map_err(|_| "Invalid transfer_id hex".to_string())?;
    if raw.len() != 8 {
        return Err("Invalid transfer_id length: expected 8 bytes".to_string());
    }
    let mut tid = [0u8; 8];
    tid.copy_from_slice(&raw);
    let node = ready_node(&state).await?;
    node.resolve_transfer_request(&tid, accept).map_err(|e| format!("{e:#}"))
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
async fn save_encrypted_contacts(
    state_json: String,
    passphrase: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    if state_json.len() > 8 * 1024 * 1024 {
        return Err("Contacts store exceeds 8 MiB maximum limit".to_string());
    }
    *state.contacts_cache.lock().await = Some(state_json.clone());

    let effective_pass = match passphrase.filter(|s| !s.is_empty()) {
        Some(p) => {
            let z = aura::zeroize::Zeroizing::new(p);
            *state.active_passphrase.lock().await = Some(z.clone());
            Some(z)
        }
        None => state.active_passphrase.lock().await.clone(),
    };

    let Some(pass) = effective_pass else {
        return Ok(false);
    };

    let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let contacts_path = app_dir.join("hermes_contacts.avlt");
    blocking(move || {
        aura::save_encrypted_contacts(state_json.as_bytes(), &pass, &contacts_path)?;
        Ok(true)
    })
    .await
}

#[tauri::command]
async fn load_encrypted_contacts(
    passphrase: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Option<String>, String> {
    let effective_pass = match passphrase.filter(|s| !s.is_empty()) {
        Some(p) => {
            let z = aura::zeroize::Zeroizing::new(p);
            *state.active_passphrase.lock().await = Some(z.clone());
            Some(z)
        }
        None => state.active_passphrase.lock().await.clone(),
    };

    if let Some(pass) = effective_pass {
        let app_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
        let contacts_path = app_dir.join("hermes_contacts.avlt");
        if contacts_path.is_file() {
            let decrypted = blocking(move || {
                let raw = aura::load_encrypted_contacts(&pass, &contacts_path)?;
                let text = String::from_utf8(raw.to_vec())
                    .map_err(|e| anyhow::anyhow!("Corrupt encrypted contacts UTF-8: {e}"))?;
                Ok(text)
            })
            .await?;
            *state.contacts_cache.lock().await = Some(decrypted.clone());
            return Ok(Some(decrypted));
        }
    }

    Ok(state.contacts_cache.lock().await.clone())
}

async fn execute_send_file_with_events(
    node: &TorMeshNode,
    resolved_path: &PathBuf,
    target_onion: &str,
    mode: &str,
    circuits: Option<u8>,
    passphrase: &str,
    privkey: &aura::PrivateKey,
    sender_pubkey: Option<&aura::PublicKey>,
    app: &AppHandle,
    state: &tauri::State<'_, AppState>,
) -> Result<TransferStatsDto, String> {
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
        node,
        target_onion,
        resolved_path,
        parsed_mode,
        circuit_count,
        privkey,
        sender_pubkey,
        passphrase,
        Some(progress_cb),
    )
    .await
    .map_err(|e| format!("{e:#}"))?;

    let tid_hex = stats.transfer_id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    {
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

#[tauri::command]
async fn send_file_transfer(
    file_path: String,
    target_onion: String,
    mode: String,
    circuits: Option<u8>,
    passphrase: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<TransferStatsDto, String> {
    ensure_licensed(&app)?;
    let (identity, pass) = active_identity_and_pass(&state, passphrase).await?;
    let node = ready_node(&state).await?;
    let resolved_path = user_path(&file_path, &app)?;
    if !resolved_path.is_file() {
        return Err(format!("File does not exist: {}", resolved_path.display()));
    }

    let privkey = identity.unmask_private_key();
    execute_send_file_with_events(
        &node,
        &resolved_path,
        &target_onion,
        &mode,
        circuits,
        &pass,
        &privkey,
        Some(&identity.public_key),
        &app,
        &state,
    )
    .await
}

#[tauri::command]
async fn send_clipboard_media_transfer(
    bytes: Vec<u8>,
    ext: String,
    target_onion: String,
    mode: String,
    circuits: Option<u8>,
    passphrase: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(TransferStatsDto, String), String> {
    ensure_licensed(&app)?;
    if bytes.is_empty() || bytes.len() > 10 * 1024 * 1024 {
        return Err("Clipboard image exceeds 10 MiB transfer bound or is empty".to_string());
    }
    let clean_ext = match ext.trim().to_ascii_lowercase().as_str() {
        "png" => "png",
        "jpg" | "jpeg" => "jpg",
        "gif" => "gif",
        "webp" => "webp",
        other => return Err(format!("Unsupported clipboard image format: {other}")),
    };
    let (identity, pass) = active_identity_and_pass(&state, passphrase).await?;
    let node = ready_node(&state).await?;
    let temp_root = app.path().temp_dir().map_err(|e| e.to_string())?;
    let rand_suffix = aura::hex::encode(rand::random::<[u8; 4]>());
    let filename = format!("clipboard_image_{rand_suffix}.{clean_ext}");
    let tmp_path = temp_root.join(&filename);
    tokio::fs::write(&tmp_path, &bytes)
        .await
        .map_err(|e| format!("Failed staging clipboard transfer file: {e}"))?;

    let privkey = identity.unmask_private_key();
    let send_res = execute_send_file_with_events(
        &node,
        &tmp_path,
        &target_onion,
        &mode,
        circuits,
        &pass,
        &privkey,
        Some(&identity.public_key),
        &app,
        &state,
    )
    .await;
    let _ = tokio::fs::remove_file(&tmp_path).await;
    let dto = send_res?;
    Ok((dto, filename))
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
    // Arti logs through `tracing`, bridged to `log` (see Cargo.toml). Keep Tor internals at Warn
    // so `hermes::*` Info logs stay readable without reactor/consensus Debug spam.
    .plugin(
      tauri_plugin_log::Builder::new()
        .level(log::LevelFilter::Info)
        .level_for("tor_dirmgr", log::LevelFilter::Warn)
        .level_for("tor_circmgr", log::LevelFilter::Warn)
        .level_for("tor_guardmgr", log::LevelFilter::Warn)
        .level_for("tor_chanmgr", log::LevelFilter::Warn)
        .level_for("tor_proto", log::LevelFilter::Warn)
        .level_for("tor_netdir", log::LevelFilter::Warn)
        .level_for("arti_client", log::LevelFilter::Warn)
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
        verified_contacts: Mutex::new(Vec::new()),
        active_identity: Mutex::new(None),
        active_identity_passphrase: Mutex::new(None),
        active_passphrase: Mutex::new(None),
        active_queue_key: Mutex::new(None),
        contacts_cache: Mutex::new(None),
        verified_ota_offer: Mutex::new(None),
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
      save_encrypted_contacts,
      load_encrypted_contacts,
      start_tor_node,
      connect_peer,
      connect_peer_isolated,
      send_mesh_message,
      send_mesh_message_isolated,
      send_noise_connect_request,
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
      lock_node_session,
      fresh_start_tor,
      get_transfer_modes,
      get_transfer_progress,
      send_file_transfer,
      send_clipboard_media_transfer,
      recv_file_transfer,
      register_verified_contacts,
      respond_file_transfer,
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
      if let tauri::RunEvent::Exit = _event {
        if let Some(state) = _app.try_state::<AppState>() {
          if let Some(node) = state.tor_node.blocking_lock().take() {
            node.stop_hidden_service();
          }
          *state.active_identity.blocking_lock() = None;
          *state.active_identity_passphrase.blocking_lock() = None;
          *state.active_passphrase.blocking_lock() = None;
          *state.active_queue_key.blocking_lock() = None;
          *state.contacts_cache.blocking_lock() = None;
          *state.verified_ota_offer.blocking_lock() = None;
        }
        if let Ok(data_dir) = _app.path().app_local_data_dir() {
          let _ = aura::mesh_engine::purge_plaintext_onion_keystores(&data_dir.join("arti"));
        }
      }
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

    #[test]
    fn admin_onion_override_helpers_support_compile_override_and_fallback() {
        assert_eq!(resolve_admin_base_from_override(None), DEFAULT_CREATOR_ADMIN_BASE);
        assert_eq!(resolve_admin_base_from_override(Some("   ")), DEFAULT_CREATOR_ADMIN_BASE);
        assert_eq!(
            resolve_admin_base_from_override(Some("newcreator234567.onion")),
            "http://newcreator234567.onion"
        );
        assert_eq!(
            resolve_admin_base_from_override(Some("http://newcreator234567.onion/")),
            "http://newcreator234567.onion"
        );
        assert_eq!(
            resolve_admin_base_from_override(Some("http://newcreator234567.onion:9091/api/presence/ping/")),
            "http://newcreator234567.onion:9091"
        );

        let fallback_base = default_creator_admin_base();
        let fallback_url = default_creator_admin_url();
        assert!(parse_onion_url(&fallback_base).is_ok());
        assert!(parse_onion_url(&fallback_url).is_ok());

        let new_url = "http://newcreator234567.onion/api/presence/ping".to_string();
        assert_eq!(
            resolve_admin_override(Some(DEFAULT_CREATOR_ADMIN_URL), Some("newcreator234567.onion"), new_url.clone()),
            new_url
        );
        assert_eq!(
            resolve_admin_override(Some("http://custompeer999.onion/api/presence/ping"), Some("newcreator234567.onion"), new_url.clone()),
            "http://custompeer999.onion/api/presence/ping"
        );
        assert_eq!(
            resolve_admin_override(Some(DEFAULT_CREATOR_ADMIN_URL), None, DEFAULT_CREATOR_ADMIN_URL.to_string()),
            DEFAULT_CREATOR_ADMIN_URL
        );
        assert_eq!(
            resolve_admin_override(Some("http://2ehi57okold.onion/api/presence/ping"), None, DEFAULT_CREATOR_ADMIN_URL.to_string()),
            DEFAULT_CREATOR_ADMIN_URL
        );
    }

    #[test]
    fn admin_nonce_enforces_monotonic_persistence_and_surfaces_errors() {
        let root = std::env::temp_dir().join(format!(
            "hermes_nonce_test_{}",
            aura::hex::encode(rand::random::<[u8; 6]>())
        ));
        std::fs::create_dir_all(&root).unwrap();

        // Zero nonce must be rejected when last_nonce defaults to 0
        assert!(check_and_record_admin_nonce(&root, 0).is_err());

        // Strictly increasing nonces succeed and overwrite atomically
        check_and_record_admin_nonce(&root, 1).unwrap();
        check_and_record_admin_nonce(&root, 2).unwrap();
        check_and_record_admin_nonce(&root, 100).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("hermes_admin_nonce.state")).unwrap(),
            "100"
        );

        // Replay and stale nonces are rejected
        assert!(check_and_record_admin_nonce(&root, 100).is_err());
        assert!(check_and_record_admin_nonce(&root, 99).is_err());

        // Concurrent calls with identical next nonce: exactly one wins under ADMIN_NONCE_LOCK
        let mut handles = Vec::new();
        for _ in 0..8 {
            let dir = root.clone();
            handles.push(std::thread::spawn(move || check_and_record_admin_nonce(&dir, 101)));
        }
        let successes = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|res| res.is_ok())
            .count();
        assert_eq!(successes, 1);

        // Corrupt state file fails closed
        std::fs::write(root.join("hermes_admin_nonce.state"), "corrupt-data").unwrap();
        assert!(check_and_record_admin_nonce(&root, 200).is_err());

        // Unwritable app_dir path (existing regular file) fails cleanly instead of ignoring error
        let bad_dir = root.join("not_a_dir");
        std::fs::write(&bad_dir, b"file").unwrap();
        assert!(check_and_record_admin_nonce(&bad_dir, 1).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ota_offer_resolution_requires_verified_matching_offer() {
        let sample_sha = "a".repeat(64);
        let offer = aura::licensing::OtaOffer {
            build_id: "BUILD-2".into(),
            label: "Test".into(),
            version: "0.1.3".into(),
            version_code: HERMES_VERSION_CODE + 1,
            sha256: sample_sha.clone(),
            file_size: 1024,
            creator_sig: "00".repeat(64),
            release_notes: "notes".into(),
            stream_url: "/api/ota/stream/tok123".into(),
            mandatory: false,
        };

        // Missing cached offer and no explicit signature fields -> rejected
        let missing = resolve_verified_ota_offer(
            None,
            "/api/ota/stream/tok123",
            &sample_sha,
            None,
            None,
            None,
            None,
            HERMES_VERSION_CODE,
        );
        assert!(missing.is_err());

        // Incomplete explicit fields -> rejected
        let incomplete = resolve_verified_ota_offer(
            Some(&offer),
            "/api/ota/stream/tok123",
            &sample_sha,
            Some("BUILD-2".into()),
            None,
            None,
            None,
            HERMES_VERSION_CODE,
        );
        assert!(incomplete.is_err());

        // Mismatched stream_url or sha256 against cached offer -> rejected
        assert!(resolve_verified_ota_offer(
            Some(&offer),
            "/api/ota/stream/other",
            &sample_sha,
            None,
            None,
            None,
            None,
            HERMES_VERSION_CODE,
        )
        .is_err());
        assert!(resolve_verified_ota_offer(
            Some(&offer),
            "/api/ota/stream/tok123",
            &"b".repeat(64),
            None,
            None,
            None,
            None,
            HERMES_VERSION_CODE,
        )
        .is_err());

        // Real verify_ota_offer rejects forged creator_sig even when cached/matching
        let bad_sig = resolve_verified_ota_offer(
            Some(&offer),
            "/api/ota/stream/tok123",
            &sample_sha,
            None,
            None,
            None,
            None,
            HERMES_VERSION_CODE,
        );
        assert!(bad_sig.unwrap_err().contains("signature verification failed"));

        // Real verify_ota_offer rejects downgrade/rollback version_code <= local_version_code
        let mut rollback = offer.clone();
        rollback.version_code = HERMES_VERSION_CODE;
        let rollback_err = resolve_verified_ota_offer(
            Some(&rollback),
            "/api/ota/stream/tok123",
            &sample_sha,
            None,
            None,
            None,
            None,
            HERMES_VERSION_CODE,
        );
        assert!(rollback_err.unwrap_err().contains("Rollback"));

        // Matching cached offer with valid verifier succeeds (case-insensitive sha256)
        let ok_cached = resolve_verified_ota_offer_with(
            Some(&offer),
            " /api/ota/stream/tok123 ",
            &sample_sha.to_uppercase(),
            None,
            None,
            None,
            None,
            HERMES_VERSION_CODE,
            |_, _| Ok(()),
        );
        assert!(ok_cached.is_ok());

        // Oversized declared file_size exceeds MAX_OTA_BINARY_BYTES cap -> rejected
        let mut oversized = offer.clone();
        oversized.file_size = aura::licensing::updater::MAX_OTA_BINARY_BYTES + 1;
        let oversized_err = resolve_verified_ota_offer_with(
            Some(&oversized),
            "/api/ota/stream/tok123",
            &sample_sha,
            None,
            None,
            None,
            None,
            HERMES_VERSION_CODE,
            |_, _| Ok(()),
        );
        assert!(oversized_err.unwrap_err().contains("exceeds"));
    }

    #[test]
    fn test_crl_matching_and_token_normalization() {
        let mut crl = std::collections::HashSet::new();
        crl.insert("LIC-REVOKED-001".to_string());
        crl.insert("HERMES-LIC-v1.deadbeef".to_string());

        assert_eq!(normalize_license_token("  \"HERMES-LIC-v1.abc\"  "), "HERMES-LIC-v1.abc");
        assert!(is_token_or_id_revoked(&crl, "HERMES-LIC-v1.other", Some("LIC-REVOKED-001")));
        assert!(is_token_or_id_revoked(&crl, "HERMES-LIC-v1.deadbeef", None));
        assert!(!is_token_or_id_revoked(&crl, "HERMES-LIC-v1.good", Some("LIC-ACTIVE-999")));
    }

    #[test]
    fn test_parse_onion_url_blocks_non_tor_and_control_injection() {
        assert!(parse_onion_url("http://127.0.0.1:3030/api").is_err());
        assert!(parse_onion_url("http://localhost:8080/api").is_err());
        assert!(parse_onion_url("http://user@3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion/api").is_err());
        assert!(parse_onion_url("http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion:0/api").is_err());
        assert!(parse_onion_url("http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion/api\r\nHost: evil").is_err());
        let parsed = parse_onion_url("http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion:8080/api/presence/ping").unwrap();
        assert_eq!(parsed.1, 8080);
        assert_eq!(parsed.2, "/api/presence/ping");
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
