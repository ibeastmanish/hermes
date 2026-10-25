use std::path::{Path, PathBuf};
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
async fn set_screen_protection(window: tauri::WebviewWindow, enabled: bool) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(ns_win) = window.ns_window() {
            let win_ptr = ns_win as usize;
            let _ = window.run_on_main_thread(move || {
                unsafe {
                    extern "C" {
                        fn sel_registerName(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
                        fn objc_msgSend();
                    }
                    let ptr = win_ptr as *mut std::ffi::c_void;
                    if !ptr.is_null() {
                        let sel = sel_registerName(b"setSharingType:\0".as_ptr() as *const _);
                        let msg_send: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, usize) =
                            std::mem::transmute(objc_msgSend as *const ());
                        msg_send(ptr, sel, if enabled { 0 } else { 1 });
                    }
                }
            });
        }
    }
    log::info!("Screen protection set: enabled={}", enabled);
    Ok(enabled)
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
        let identity = aura::Identity {
            public_key: aura::PublicKey { bytes: pub_key_bytes },
            private_key: aura::PrivateKey { bytes: priv_key_bytes },
        };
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

struct AppState {
    tor_node: Mutex<Option<Arc<TorMeshNode>>>,
    // Serializes start_tor_node so a second call never starts a second node.
    tor_start: Mutex<()>,
    // Bumped by every start_tor_node call; a call waiting on bootstrap stops once it is outdated,
    // so new settings (Apply & Reconnect) take effect at once.
    start_generation: AtomicU64,
    // Hermes v2 cached unlocked session for zero-latency cryptographic operations (<0.1 ms).
    session: Mutex<Option<Arc<aura::UnlockedSession>>>,
}

/// With connection assist, when to give up on one way of connecting and try the next: never in
/// the first 2 minutes; after that once Tor reports being stuck with nothing gained, or after 5
/// minutes without progress. A slow but working link is not reported as stuck, so it is kept.
/// Fast-switching connection assist: if a transport gets stuck fetching a consensus
/// (like dead obfs4 bridges), don't freeze for 5 minutes; rotate to Snowflake or direct within 15 seconds.
const CIRCUIT_CHECKS: usize = 3;
const CIRCUIT_CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// How often the background health check re-tests circuits once online.
const HEALTH_CHECK_EVERY: Duration = Duration::from_secs(120);

const ASSIST_STALL: StallPolicy = StallPolicy {
    grace: Duration::from_secs(10),
    no_progress_for: Duration::from_secs(15),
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
        let mut extras = vec![builtin_method("snowflake")?, Method::MoatWebtunnel, builtin_method("obfs4")?];
        if !use_bridges {
            extras.push(Method::Lines("a direct connection".into(), Vec::new()));
        }
        for extra in extras {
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
    let dirs = NodeDirs { pt_state: data_dir.join("pt_state"), arti: Some(arti_dir) };
    let node = Arc::new(TorMeshNode::new(lines, dirs).await.map_err(|e| format!("{e:#}"))?);
    if let Some(mut rx) = node.take_receiver() {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            while let Some(payload) = rx.recv().await {
                // Still encrypted: the frontend decrypts it with its private key.
                let _ = app.emit("mesh-message-received", payload);
            }
        });
    }
    spawn_health_check(node.clone(), app.clone());
    let state = app.state::<AppState>();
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
async fn send_mesh_message(target_onion: String, payload: Vec<u8>, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let node = ready_node(&state).await?;
    node.send_direct_message(&target_onion, &payload).await.map_err(|e| format!("{e:#}"))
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
async fn setup_master_lock(password: String, duress_password: Option<String>, app: AppHandle) -> Result<(), String> {
    blocking(move || {
        let app_dir = app.path().app_data_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
        std::fs::create_dir_all(&app_dir)?;
        let lock_file = app_dir.join("hermes_app.lock");
        let record = aura::create_app_lock_record_with_duress(&password, duress_password.as_deref())?;
        std::fs::write(&lock_file, record)?;
        Ok(())
    }).await
}

#[tauri::command]
async fn verify_master_lock(password: String, app: AppHandle) -> Result<serde_json::Value, String> {
    blocking(move || {
        let app_dir = app.path().app_data_dir().map_err(|e| anyhow::anyhow!("{e}"))?;
        let lock_file = app_dir.join("hermes_app.lock");
        if !lock_file.exists() {
            return Ok(serde_json::json!({
                "valid": true,
                "is_duress": false
            }));
        }

        let record = std::fs::read(&lock_file)?;
        let verification = aura::verify_app_lock_record_duress(&password, &record)?;
        match verification {
            aura::LockVerification::MasterUnlocked => Ok(serde_json::json!({
                "valid": true,
                "is_duress": false
            })),
            aura::LockVerification::DuressDecoyUnlocked => Ok(serde_json::json!({
                "valid": true,
                "is_duress": true
            })),
            aura::LockVerification::InvalidPassword => Ok(serde_json::json!({
                "valid": false,
                "is_duress": false
            })),
        }
    }).await
}

#[tauri::command]
async fn trigger_emergency_panic(state: tauri::State<'_, AppState>) -> Result<(), String> {
    // 1. Immediately drop and zeroize decrypted in-memory session keys
    {
        let mut lock = state.session.lock().await;
        *lock = None;
    }
    log::warn!("EMERGENCY PANIC: In-memory session keys zeroized and cleared");
    Ok(())
}

#[tauri::command]
async fn fresh_start_tor(state: tauri::State<'_, AppState>, app: AppHandle) -> Result<String, String> {
    {
        let mut node_lock = state.tor_node.lock().await;
        *node_lock = None;
    }
    start_tor_node(false, Vec::new(), None, Some(true), Some(true), state, app).await
}

#[tauri::command]
async fn unlock_session(
    passphrase: String,
    pub_key_bytes: Vec<u8>,
    priv_key_bytes: Vec<u8>,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let identity = aura::Identity {
        public_key: aura::PublicKey { bytes: pub_key_bytes },
        private_key: aura::PrivateKey { bytes: priv_key_bytes },
    };
    let session = blocking(move || {
        aura::UnlockedSession::from_identity(&identity, &passphrase)
    })
    .await?;

    let fp_hex = session.fingerprint_hex();
    let mut lock = state.session.lock().await;
    *lock = Some(Arc::new(session));
    Ok(fp_hex)
}

#[tauri::command]
async fn lock_session(state: tauri::State<'_, AppState>) -> Result<(), String> {
    let mut lock = state.session.lock().await;
    *lock = None;
    Ok(())
}

#[tauri::command]
async fn is_session_unlocked(state: tauri::State<'_, AppState>) -> Result<bool, String> {
    let lock = state.session.lock().await;
    Ok(lock.is_some())
}

#[tauri::command]
async fn pack_session_envelope(
    payload_bytes: Vec<u8>,
    recipient_pub_key_bytes: Vec<u8>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<u8>, String> {
    let session_opt = {
        let lock = state.session.lock().await;
        lock.clone()
    };
    let session = session_opt.ok_or_else(|| "Session is locked. Unlock session first.".to_string())?;

    blocking(move || {
        aura::pack_authenticated_session_message(
            &payload_bytes,
            &aura::PublicKey { bytes: recipient_pub_key_bytes },
            &session,
        )
    })
    .await
}

#[tauri::command]
async fn unpack_session_envelope(
    ciphertext: Vec<u8>,
    verified_contacts_bytes: Vec<Vec<u8>>,
    state: tauri::State<'_, AppState>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let session_opt = {
        let lock = state.session.lock().await;
        lock.clone()
    };
    let session = session_opt.ok_or_else(|| "Session is locked. Unlock session first.".to_string())?;

    let verified_contacts: Vec<aura::PublicKey> = verified_contacts_bytes
        .into_iter()
        .map(|b| aura::PublicKey { bytes: b })
        .collect();

    blocking(move || {
        let (verified_sender, payload) = aura::unpack_authenticated_session_message(
            &ciphertext,
            &session,
            &verified_contacts,
        )?;
        Ok((verified_sender.bytes, payload))
    })
    .await
}

#[tauri::command]
async fn send_session_message(
    target_onion: String,
    friend_pub_key_bytes: Vec<u8>,
    payload_bytes: Vec<u8>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let node = ready_node(&state).await?;
    let session_opt = {
        let lock = state.session.lock().await;
        lock.clone()
    };
    let session = session_opt.ok_or_else(|| "Session is locked. Unlock session first.".to_string())?;

    let packet = blocking(move || {
        aura::pack_authenticated_session_message(
            &payload_bytes,
            &aura::PublicKey { bytes: friend_pub_key_bytes },
            &session,
        )
    })
    .await?;

    node.send_direct_message(&target_onion, &packet).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn bench_inject_bit_flip(bit_offset: usize) -> Result<String, String> {
    blocking(move || {
        let payload = b"meet at 6";
        let sender_fp = [0x55u8; 32];
        let recipient_onion = [0x77u8; 32];
        let next_epoch_pk = [0x88u8; 32];
        let envelope = aura::pack_v2_authenticated_envelope(payload, sender_fp, &recipient_onion, next_epoch_pk, 42)?;
        let mut raw = envelope.serialize();
        let total_bits = raw.len() * 8;
        if bit_offset >= total_bits {
            anyhow::bail!("Bit offset {} out of range [0..{}]", bit_offset, total_bits);
        }
        let byte_idx = bit_offset / 8;
        let bit_in_byte = bit_offset % 8;
        raw[byte_idx] ^= 1 << bit_in_byte;

        let start = std::time::Instant::now();
        match aura::AuraEnvelopeV2::deserialize(&raw) {
            Ok(parsed) => {
                let mut filter = aura::ReplayFilter64::new();
                match aura::unpack_v2_authenticated_envelope(&parsed, &recipient_onion, &mut filter) {
                    Ok(_) => anyhow::bail!("Vulnerability! Tampered envelope was accepted with identical output!"),
                    Err(e) => Ok(format!("INT-CTXT REJECTED in {:.2?}: {} (Offset: byte {}, bit {})", start.elapsed(), e, byte_idx, bit_in_byte)),
                }
            }
            Err(e) => Ok(format!("FRAMING REJECTED in {:.2?}: {} (Offset: byte {}, bit {})", start.elapsed(), e, byte_idx, bit_in_byte)),
        }
    })
    .await
}

#[tauri::command]
async fn bench_simulate_davis(swap_target: String) -> Result<String, String> {
    blocking(move || {
        let payload = b"meet at 6";
        let sender_fp = [0x55u8; 32];
        let bob_onion = [0x77u8; 32];
        let charlie_onion = [0x99u8; 32]; // Malicious forwarding target
        let next_epoch_pk = [0x88u8; 32];
        let envelope = aura::pack_v2_authenticated_envelope(payload, sender_fp, &bob_onion, next_epoch_pk, 42)?;

        let start = std::time::Instant::now();
        let mut charlie_filter = aura::ReplayFilter64::new();
        match aura::unpack_v2_authenticated_envelope(&envelope, &charlie_onion, &mut charlie_filter) {
            Ok(_) => anyhow::bail!("Vulnerability! Davis (2001) forwarding was accepted by third party!"),
            Err(e) => Ok(format!("DAVIS FORWARDING REJECTED in {:.2?}: {} (Target: {})", start.elapsed(), e, swap_target)),
        }
    })
    .await
}

#[tauri::command]
async fn bench_simulate_replay(seq_no: u64) -> Result<String, String> {
    blocking(move || {
        let payload = b"meet at 6";
        let sender_fp = [0x55u8; 32];
        let recipient_onion = [0x77u8; 32];
        let next_epoch_pk = [0x88u8; 32];
        let envelope = aura::pack_v2_authenticated_envelope(payload, sender_fp, &recipient_onion, next_epoch_pk, seq_no)?;

        let start = std::time::Instant::now();
        let mut filter = aura::ReplayFilter64::new();
        // Simulate that sequence #42 was already received and processed
        let _ = filter.check_and_update(42);

        match aura::unpack_v2_authenticated_envelope(&envelope, &recipient_onion, &mut filter) {
            Ok(_) => anyhow::bail!("Vulnerability! Replayed or duplicate sequence number was accepted!"),
            Err(e) => Ok(format!("REPLAY ATTACK REJECTED in {:.2?}: {} (Attempted SeqNo #{})", start.elapsed(), e, seq_no)),
        }
    })
    .await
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
    lines.sort();
    lines.dedup();
    lines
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
            Target::new(TargetKind::Stdout),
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
            #[cfg(target_os = "macos")]
            unsafe {
                extern "C" {
                    fn sel_registerName(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
                    fn objc_msgSend();
                }
                if let Ok(ns_win) = window.ns_window() {
                    if !ns_win.is_null() {
                        // NSWindowSharingNone = 0 (prevents window contents from being captured by screenshots, screen recording, or screen share)
                        let sel = sel_registerName(b"setSharingType:\0".as_ptr() as *const _);
                        let msg_send: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, usize) =
                            std::mem::transmute(objc_msgSend as *const ());
                        msg_send(ns_win, sel, 0);
                        log::info!("Hermes Privacy Guard: NSWindowSharingNone enabled (Anti-Screenshot active)");
                    }
                }
            }
        }
        Ok(())
    })
    .manage(AppState {
        tor_node: Mutex::new(None),
        tor_start: Mutex::new(()),
        start_generation: AtomicU64::new(0),
        session: Mutex::new(None),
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
      send_mesh_message,
      get_telemetry,
      toggle_headless,
      request_bridges,
      format_hermes_id,
      parse_hermes_id,
      get_lock_status,
      setup_master_lock,
      verify_master_lock,
      fresh_start_tor,
      unlock_session,
      lock_session,
      is_session_unlocked,
      pack_session_envelope,
      unpack_session_envelope,
      send_session_message,
      set_screen_protection,
      trigger_emergency_panic,
      bench_inject_bit_flip,
      bench_simulate_davis,
      bench_simulate_replay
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
