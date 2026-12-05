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
  strictTor: 'hermes_strict_tor_beacon',        // Tor-only admin routing is always enforced
};

export const DEFAULT_CREATOR_ADMIN_ONION_BASE = 'http://3x6czjdepeln4lp3edffs2fqkh75l4guuugfxom54uq5pvx5fkitiuqd.onion';
export const DEFAULT_CREATOR_ADMIN_ONION_URL = `${DEFAULT_CREATOR_ADMIN_ONION_BASE}/api/presence/ping`;

export function isValidAdminOnionUrl(raw) {
  if (!raw || typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('2ehi57ok')) return false;
  const noScheme = trimmed.replace(/^https?:\/\//i, '');
  const hostPort = noScheme.split('/')[0] || '';
  const host = hostPort.split(':')[0].toLowerCase();
  if (!host.endsWith('.onion') || host === '.onion') return false;
  return !host.includes('localhost') && !host.includes('127.0.0.1');
}

export function sanitizeAdminOnionUrl(raw) {
  if (!isValidAdminOnionUrl(raw)) return DEFAULT_CREATOR_ADMIN_ONION_URL;
  const trimmed = raw.trim();
  const noScheme = trimmed.replace(/^https?:\/\//i, '');
  return `http://${noScheme}`;
}

export function getSavedAdminOnionUrl() {
  try {
    const raw = localStorage.getItem('hermes_admin_url');
    const clean = sanitizeAdminOnionUrl(raw);
    if (raw !== null && raw !== clean) {
      localStorage.setItem('hermes_admin_url', clean);
    }
    return clean;
  } catch {
    return DEFAULT_CREATOR_ADMIN_ONION_URL;
  }
}

export const BUILTIN_BRIDGE_TYPES = ['obfs4', 'snowflake'];
export const TRANSFER_MODES = ['standard', 'turbo', 'fountain'];

export function isStrictTorBeacon() {
  return true;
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
  try {
    localStorage.setItem(key, String(value));
    window.dispatchEvent(new CustomEvent('hermes_prefs_updated', {
      detail: { key, value: String(value) },
    }));
  } catch { /* not persisted */ }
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
