// Persisted user settings (Settings tab). Keys match the ones used on main so
// existing choices carry over. Storage can be unavailable, so every access is
// guarded and falls back to the default.
export const PREF_KEYS = {
  algo: 'hermes_algo',                 // 'ecc' | 'rsa' | 'nist'
  useBridges: 'hermes_use_bridges',    // 'true' | 'false'
  bridgeType: 'hermes_bridge_type',    // 'obfs4' | 'snowflake'
  bridgeSource: 'hermes_bridge_source',// 'builtin' | 'request' | 'provide'
  bridgeString: 'hermes_bridge_string',// user-provided bridge lines
  requestedBridges: 'hermes_requested_bridges', // lines fetched via "Request a New Bridge"
  // 'true' | 'false': if a way of connecting can't reach Tor, try the next. A new key, so the
  // older "switch to Snowflake" setting (which did less) doesn't carry over.
  connectionAssist: 'hermes_connection_assist',
  // Chunked Transfer Protocol (CTP) & Multi-Circuit transfer preferences
  transferMode: 'hermes_transfer_mode',         // 'standard' | 'turbo' | 'fountain'
  transferCircuits: 'hermes_transfer_circuits', // '1' | '2' | '3' | '4'
  downloadDir: 'hermes_download_dir',           // custom save directory
  keepAlive: 'hermes_keep_alive',               // 'true' | 'false' (chat background persistence)
  strictTor: 'hermes_strict_tor_beacon',        // 'true' | 'false' (strictly wait for Tor; disable localhost:9090 fallback)
};

export const BUILTIN_BRIDGE_TYPES = ['obfs4', 'snowflake'];
export const TRANSFER_MODES = ['standard', 'turbo', 'fountain'];

export function isStrictTorBeacon() {
  return readPref(PREF_KEYS.strictTor, 'true') === 'true';
}

export function readPref(key, fallback) {
  try {
    const value = localStorage.getItem(key);
    return value === null ? fallback : value;
  } catch {
    return fallback;
  }
}

export function writePref(key, value) {
  try { localStorage.setItem(key, String(value)); } catch { /* not persisted */ }
}

export function getTransferMode() {
  const mode = readPref(PREF_KEYS.transferMode, 'standard').toLowerCase();
  return TRANSFER_MODES.includes(mode) ? mode : 'standard';
}

export function getTransferCircuits() {
  const circuits = parseInt(readPref(PREF_KEYS.transferCircuits, '2'), 10);
  return (circuits >= 1 && circuits <= 4) ? circuits : 2;
}

export const splitBridgeLines = (text) =>
  (text || '').split('\n').map(l => l.trim()).filter(Boolean);

// The built-in bridge type to use. Older versions offered meek, which Arti cannot use;
// Snowflake is its closest replacement (also hard for a firewall to block).
export const builtinBridgeType = () => {
  const type = readPref(PREF_KEYS.bridgeType, 'snowflake');
  return BUILTIN_BRIDGE_TYPES.includes(type) ? type : 'snowflake';
};

// Arguments for the start_tor_node command, from the bridge settings.
export function torStartOptions() {
  const useBridges = readPref(PREF_KEYS.useBridges, 'false') === 'true';
  const connectionAssist = readPref(PREF_KEYS.connectionAssist, 'true') !== 'false';
  const options = { useBridges, bridgeLines: [], builtin: null, connectionAssist };
  if (!useBridges) return options;

  const source = readPref(PREF_KEYS.bridgeSource, 'builtin');
  if (source === 'provide') {
    options.bridgeLines = splitBridgeLines(readPref(PREF_KEYS.bridgeString, ''));
    if (!options.bridgeLines.length) {
      options.builtin = builtinBridgeType();
    }
  } else if (source === 'request') {
    options.bridgeLines = splitBridgeLines(readPref(PREF_KEYS.requestedBridges, ''));
    if (!options.bridgeLines.length) {
      options.builtin = builtinBridgeType();
    }
  } else {
    options.builtin = builtinBridgeType();
  }
  return options;
}
