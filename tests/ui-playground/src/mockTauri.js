// Mock Tauri API for localhost browser testing without native backend
import { toHex, fromHex, textBytes } from './hex';

// In-memory simulation state
export const simState = {
  torPercent: 100,
  torPhase: 'online',
  onionAddress: 'hermes7xamplev3onionaddresssimulatednode7749abcdef.onion',
  bytesSent: 45056,
  bytesRecv: 128000,
  uptimeSecs: 420,
  appLockConfigured: false,
  lockPassphrase: '',
  circuits: [
    {
      id: 'circ-4091',
      status: 'Ready (Tor Hidden Service)',
      hops: [
        { ip: '185.220.101.5', country: 'NL', country_code: 'NL', role: 'Guard', nickname: 'TorAmsterdamGuard' },
        { ip: '94.23.150.12', country: 'DE', country_code: 'DE', role: 'Middle', nickname: 'FrankfurtRelay02' },
        { ip: 'Hidden (.onion)', country: 'TOR', country_code: 'TOR', role: 'Rendezvous Point', nickname: 'HermesHS' }
      ]
    }
  ],
  guards: [
    { ip: '185.220.101.5', country: 'NL', country_code: 'NL', role: 'Primary Guard', nickname: 'TorAmsterdamGuard' }
  ]
};

// Event bus listeners
const listeners = new Map();

export async function listen(event, callback) {
  if (!listeners.has(event)) {
    listeners.set(event, new Set());
  }
  listeners.get(event).add(callback);
  return () => {
    listeners.get(event)?.delete(callback);
  };
}

export async function emit(event, payload) {
  const cbs = listeners.get(event);
  if (cbs) {
    for (const cb of cbs) {
      try {
        cb({ event, payload });
      } catch (err) {
        console.error(`Error in event listener for ${event}:`, err);
      }
    }
  }
}

// Mock invoke handler
export async function invoke(cmd, args = {}) {
  // Console logging for developer visibility
  // console.debug(`[MockTauri] invoke('${cmd}')`, args);

  switch (cmd) {
    case 'get_telemetry': {
      simState.uptimeSecs += 2;
      return {
        percent: simState.torPercent,
        onion: simState.onionAddress,
        bandwidth: {
          sent_bytes: simState.bytesSent,
          recv_bytes: simState.bytesRecv,
          sent_rate: 1024,
          recv_rate: 2048,
        },
        circuits: simState.circuits,
        guard_relays: simState.guards,
        version: 'Arti 1.2.8 (Simulated Engine)',
        uptime_secs: simState.uptimeSecs,
        blocked: null,
      };
    }

    case 'start_tor_node':
      simState.torPercent = 100;
      simState.torPhase = 'online';
      return simState.onionAddress;

    case 'connect_peer':
      await new Promise(r => setTimeout(r, 600));
      return true;

    case 'send_mesh_message': {
      const len = args.payload ? (args.payload.length || args.payload.byteLength || 1024) : 1024;
      simState.bytesSent += len;
      emit('tor-log', { level: 'INFO', message: `Sent padded Tor frame (${len} B) to ${args.targetOnion}` });
      return true;
    }

    case 'format_hermes_id':
      return `hermes:${args.onion}#${args.pubKeyHex}`;

    case 'parse_hermes_id': {
      const input = (args.input || '').trim();
      const raw = input.replace(/^hermes:\/\/|^hermes:/, '');
      const [onion, pubKey] = raw.split('#');
      return {
        onion: onion || null,
        pub_key_hex: pubKey || null,
      };
    }

    case 'sign_message': {
      // Return a simulated 64-byte signature
      const fakeSig = new Uint8Array(64);
      for (let i = 0; i < 64; i++) fakeSig[i] = (i * 7 + 13) % 256;
      return fakeSig;
    }

    case 'verify_message':
      return true;

    case 'encrypt_message': {
      // In simulator, pass raw message bytes as ciphertext so decrypt can decode it
      return args.message || new Uint8Array([1, 2, 3]);
    }

    case 'decrypt_message': {
      // In simulator, return ciphertext directly as decrypted plaintext
      return args.ciphertext || new Uint8Array([]);
    }

    case 'generate_keypair': {
      const fakePriv = new Uint8Array(32);
      const fakePub = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        fakePriv[i] = (i * 11 + 42) % 256;
        fakePub[i] = (i * 17 + 89) % 256;
      }
      return {
        priv_hex: toHex(fakePriv),
        pub_hex: toHex(fakePub),
        fingerprint: 'A1B2 C3D4 E5F6 0718 293A 4B5C 6D7E 8F90 1234 5678',
      };
    }

    case 'derive_raw_subkeys': {
      const fakeKey = new Uint8Array(32);
      fakeKey.fill(0x5a);
      return {
        master_fingerprint: 'A1B2 C3D4 E5F6 0718 293A 4B5C 6D7E 8F90 1234 5678',
        signing_pub_hex: toHex(fakeKey),
        encryption_pub_hex: toHex(fakeKey),
      };
    }

    case 'get_lock_status':
      return { is_configured: simState.appLockConfigured };

    case 'verify_app_lock':
      return { valid: args.passphrase === (simState.lockPassphrase || '1234') };

    case 'set_app_lock':
      simState.appLockConfigured = true;
      simState.lockPassphrase = args.passphrase;
      return true;

    case 'remove_app_lock':
      simState.appLockConfigured = false;
      simState.lockPassphrase = '';
      return true;

    default:
      console.warn(`[MockTauri] Unhandled invoke cmd: ${cmd}`);
      return {};
  }
}

// -------------------------------------------------------------
// Interactive Simulation Triggers for Test Harness
// -------------------------------------------------------------

/**
 * Triggers an incoming encrypted Tor message to test chat rendering,
 * E2EE decryption, cipher scramble animation, and presence.
 */
export async function triggerSimIncomingMessage({
  text = 'Hello from simulated Tor peer! The quantum encryption protocol is operational.',
  media = null,
  senderOnion = 'peer9xampletoronionaddresssimulated44821abcdef.onion',
  senderPubKey = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  isUnknown = false,
  type = null
} = {}) {
  // If simulated unknown peer, randomize the key
  const finalPubKey = isUnknown
    ? Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join('')
    : senderPubKey;

  const fakeSig = Array.from({ length: 128 }, () => Math.floor(Math.random() * 16).toString(16)).join('');

  const payloadObj = {
    text: text || null,
    media: media || null,
    type: type || null,
    signatureHex: fakeSig,
    pubHex: finalPubKey,
    senderOnion: senderOnion,
    timestamp: Date.now(),
  };

  const payloadBytes = textBytes(JSON.stringify(payloadObj));
  simState.bytesRecv += payloadBytes.length + 1024; // padded

  emit('tor-log', {
    level: 'INFO',
    message: `Received incoming Tor stream: ${payloadBytes.length + 1024} B (HPAD framed)`
  });

  // Emit mesh-message-received event
  await emit('mesh-message-received', payloadBytes);
}

/**
 * Simulates an incoming connection request from an unknown peer.
 */
export async function triggerSimConnectionRequest(introMessage = "Greetings! I would like to establish an encrypted channel with you.") {
  const randOnion = `peer${Math.floor(Math.random() * 899999 + 100000)}torsecurehiddenmeshnode77.onion`;
  const randPub = Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join('');

  await triggerSimIncomingMessage({
    text: introMessage,
    senderOnion: randOnion,
    senderPubKey: randPub,
    isUnknown: true
  });
}

/**
 * Simulates Tor bootstrap progress (0% -> 100%).
 */
export async function triggerSimBootstrapStep(percent) {
  simState.torPercent = percent;
  simState.torPhase = percent >= 100 ? 'online' : 'starting';
  emit('tor-log', {
    level: 'INFO',
    message: `Tor bootstrap progress: ${percent}% [${percent < 50 ? 'Downloading consensus' : percent < 80 ? 'Connecting to guards' : 'Hidden service published'}]`
  });
}
