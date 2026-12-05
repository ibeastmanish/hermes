import React, { useState, useRef, useEffect, useMemo, useCallback } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { Globe, RefreshCw, Send, ShieldCheck, ShieldAlert, Check, Copy, Wifi, WifiOff, Link2, Key, Lock, BookUser, Share2, Ban, X, Flame, Timer, Paperclip, Zap, UploadCloud, AlertTriangle, FileText, ChevronDown, Info, Clock, FolderOpen } from 'lucide-react';
import { getTransferMode, getTransferCircuits, PREF_KEYS } from '../prefs';
import './SecureChat.css';
import { toHex, fromHex, textBytes } from '../hex';
import { getContactsSnapshot, getBlockedPeersSnapshot, loadEncryptedContactsState, saveContactsList, saveBlockedPeersList } from '../contactsStore';
import PhoneBook from './PhoneBook';
import { ScrambleText } from '../animations/cipherScramble';
import ClickSpark from './ClickSpark';
import DisappearingTimer from './DisappearingTimer';

const DISAPPEARING_PRESETS = [
  { label: 'Off', seconds: 0 },
  { label: '30s', seconds: 30 },
  { label: '1m', seconds: 60 },
  { label: '5m', seconds: 300 },
  { label: '1h', seconds: 3600 },
  { label: '24h', seconds: 86400 },
];

const MAX_PENDING_REQUESTS = 20;
const MAX_INLINE_IMAGE_RAW_BYTES = 140 * 1024;
const MAX_HANDSHAKE_AGE_MS = 5 * 60 * 1000;
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const SAFE_IMAGE = /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/;

async function computePubKeyFingerprintHex(pubHex) {
  if (!pubHex || !pubHex.trim()) return '';
  try {
    const bytes = fromHex(pubHex.trim(), 'Public key');
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return toHex(new Uint8Array(digest));
  } catch {
    return '';
  }
}

function buildCanonicalHandshakePreimage({ type, sender_onion, recipient_onion, sender_fp, timestamp, nonce }) {
  return JSON.stringify({
    version: 2,
    type: String(type || ''),
    sender_onion: String(sender_onion || '').trim().toLowerCase(),
    recipient_onion: String(recipient_onion || '').trim().toLowerCase(),
    sender_fp: String(sender_fp || '').trim().toLowerCase(),
    timestamp: Number(timestamp),
    nonce: String(nonce || ''),
  });
}

function randomNonceHex() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

const ChatMessageItem = React.memo(function ChatMessageItem({ msg, isVaporizing, onBurn }) {
  const handleBurn = useCallback(() => {
    if (onBurn) onBurn(msg.id);
  }, [onBurn, msg.id]);

  if (msg.type === 'system') {
    return (
      <div className="system-event-pill">
        <Flame size={12} color="#ff7b00" />
        <span>{msg.text}</span>
      </div>
    );
  }

  const isSent = msg.type === 'sent';

  return (
    <div 
      className={`msg-container ${isVaporizing ? 'vaporizing' : ''}`}
      style={{
        alignSelf: isSent ? 'flex-end' : 'flex-start',
        maxWidth: '75%',
        display: 'flex',
        flexDirection: 'column',
        alignItems: isSent ? 'flex-end' : 'flex-start'
      }}
    >
      <div
        style={{
          background: isSent ? 'var(--accent)' : 'var(--tint-strong)',
          color: isSent ? 'var(--on-accent)' : 'var(--text-primary)',
          padding: '10px 14px',
          borderRadius: isSent ? '12px 12px 2px 12px' : '12px 12px 12px 2px',
          fontSize: '14px',
          wordBreak: 'break-word',
          border: isSent ? 'none' : '1px solid var(--panel-border)',
          width: '100%',
          boxSizing: 'border-box'
        }}
      >
        {msg.media ? (
          <img src={msg.media} alt="Secure Media" style={{ maxWidth: '100%', borderRadius: '4px', border: '1px solid var(--line-strong)' }}/>
        ) : (
          msg.type === 'received' ? (
            <ScrambleText text={msg.text} duration={320} animate={msg.animate ?? false} />
          ) : (
            msg.text
          )
        )}
        {msg.burnAt && msg.ttl && (
          <DisappearingTimer 
            burnAt={msg.burnAt} 
            ttl={msg.ttl} 
            onBurn={handleBurn} 
          />
        )}
      </div>
      <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '3px', display: 'flex', alignItems: 'center', gap: '4px' }}>
        <span>{msg.time}</span>
        {msg.verified ? (
          <span className="badge-pgp-verified" style={{ color: 'var(--success)', display: 'flex', alignItems: 'center', gap: '3px' }}>
            <ShieldCheck size={12} className="shield-icon-anim" /> PGP Verified
          </span>
        ) : (
          <span style={{ opacity: 0.5 }}>Unsigned</span>
        )}
      </div>
    </div>
  );
});

const ChatInputBar = React.memo(function ChatInputBar({
  conn,
  sending,
  onSendMessage,
  onPasteMedia,
  onOpenTransferModal,
}) {
  const [draft, setDraft] = useState('');

  const handleSubmit = (e) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || !conn || sending) return;
    onSendMessage(text);
    setDraft('');
  };

  return (
    <form onSubmit={handleSubmit} style={{ display: 'flex', gap: '8px', padding: '12px 16px', background: 'var(--inset-strong)', borderTop: '1px solid var(--panel-border)', alignItems: 'center' }}>
      <button 
        type="button"
        onClick={onOpenTransferModal}
        disabled={!conn}
        title={conn ? "Send verified chunked file (CTP)" : "Connect to a peer to send files"}
        style={{
          background: 'transparent',
          border: '1px solid var(--panel-border)',
          borderRadius: '8px',
          padding: '9px 12px',
          color: conn ? 'var(--accent)' : 'var(--text-secondary)',
          cursor: conn ? 'pointer' : 'not-allowed',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          transition: 'all 0.2s',
        }}
      >
        <Paperclip size={18} />
      </button>
      <input 
        type="text" 
        placeholder={conn ? "Type message, paste image (Ctrl+V), or attach file..." : "Connect via Tor Onion Link to chat..."}
        value={draft}
        onChange={e => setDraft(e.target.value)}
        onPaste={onPasteMedia}
        disabled={!conn || sending}
        style={{ flex: 1, background: 'var(--surface-2)', border: '1px solid var(--panel-border)', color: 'var(--text-primary)', padding: '10px 14px', borderRadius: '8px', fontSize: '14px' }}
      />
      <ClickSpark sparkColor="var(--accent)" sparkCount={10}>
        <button type="submit" disabled={!conn || sending || !draft.trim()} style={{ padding: '0 20px', background: (conn && draft.trim()) ? 'var(--accent)' : 'var(--tint-strong)', color: (conn && draft.trim()) ? 'var(--on-accent)' : 'var(--text-secondary)', border: 'none', borderRadius: '8px', cursor: (conn && draft.trim()) ? 'pointer' : 'not-allowed', display: 'flex', alignItems: 'center', gap: '6px' }}>
          {sending ? "Sending..." : <><Send size={15}/> Send</>}
        </button>
      </ClickSpark>
    </form>
  );
});

function SecureChat({ keys, showNotification, onionAddress, tor, torPhase, torError, onRetryTor, onCopyPublicKey, licenseStatus }) {
  const [peerInput, setPeerInput] = useState('');
  const [friendId, setFriendId] = useState('');
  const [friendPubKey, setFriendPubKey] = useState('');
  const [conn, setConn] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [awaitingApproval, setAwaitingApproval] = useState(false);
  const [messages, setMessages] = useState([]);
  const [copied, setCopied] = useState(false);
  const [hermesId, setHermesId] = useState('');
  const [copiedHermes, setCopiedHermes] = useState(false);
  const [showAdvancedConnection, setShowAdvancedConnection] = useState(false);

  useEffect(() => {
    if (onionAddress && keys?.pub) {
      invoke('format_hermes_id', { onion: onionAddress, pubKeyHex: keys.pub })
        .then(hid => setHermesId(hid))
        .catch(err => console.error('Failed to compute Hermes ID:', err));
    } else {
      setHermesId('');
    }
  }, [onionAddress, keys?.pub]);
  const [sending, setSending] = useState(false);
  const [showPhoneBook, setShowPhoneBook] = useState(false);
  const [pendingRequests, setPendingRequests] = useState([]);
  const [pendingFileTransfers, setPendingFileTransfers] = useState([]);
  const [blockedPeers, setBlockedPeers] = useState(() => getBlockedPeersSnapshot());
  const [showBlockedModal, setShowBlockedModal] = useState(false);
  const [disappearingTtl, setDisappearingTtl] = useState(0);
  const [showTtlMenu, setShowTtlMenu] = useState(false);
  const [vaporizingIds, setVaporizingIds] = useState(new Set());
  const [showTransferModal, setShowTransferModal] = useState(false);
  const [transferPath, setTransferPath] = useState('');
  const [transferMode, setTransferMode] = useState(getTransferMode);
  const [transferCircuits, setTransferCircuits] = useState(getTransferCircuits);
  const [isTransferring, setIsTransferring] = useState(false);
  const [activeTransfer, setActiveTransfer] = useState(null);

  useEffect(() => {
    const handlePrefsUpdate = (e) => {
      const key = e?.detail?.key;
      if (key === PREF_KEYS.transferMode) setTransferMode(getTransferMode());
      if (key === PREF_KEYS.transferCircuits) setTransferCircuits(getTransferCircuits());
    };
    window.addEventListener('hermes_prefs_updated', handlePrefsUpdate);
    return () => window.removeEventListener('hermes_prefs_updated', handlePrefsUpdate);
  }, []);

  const torOnline = torPhase === 'online';
  const myId = useMemo(() => {
    return onionAddress || (torPhase === 'error' ? 'Tor is not connected' : 'Connecting to Tor...');
  }, [onionAddress, torPhase]);

  const connectionStatus = useMemo(() => {
    if (conn) return 'Tor Circuit Established (E2EE Active)';
    if (awaitingApproval) return 'Connection Request Sent: Waiting for peer to Accept...';
    if (connecting) return 'Building Tor circuit to peer...';
    if (torPhase === 'error') return 'Tor Connection Error';
    if (torOnline) return `Tor Node Online · onion ${(tor?.onion || 'starting').toLowerCase()}`;
    if (tor) return tor.blocked ? `Tor stuck at ${tor.percent}%: ${tor.blocked}` : `Connecting to Tor ${tor.percent}%`;
    return 'Starting Tor...';
  }, [conn, awaitingApproval, connecting, torPhase, torOnline, tor]);

  const messagesEndRef = useRef(null);
  const contactsRef = useRef([]);
  const blockedRef = useRef(blockedPeers);

  useEffect(() => {
    blockedRef.current = blockedPeers;
  }, [blockedPeers]);

  const syncVerifiedContacts = useCallback((activeFriendHex) => {
    const keyMap = new Map();
    for (const c of contactsRef.current || []) {
      const hex = c?.pubKeyHex?.trim()?.toLowerCase();
      if (hex && hex.length >= 32) {
        try {
          keyMap.set(hex, Array.from(fromHex(hex, 'Contact public key')));
        } catch {
          // Skip invalid contact public key hex.
        }
      }
    }
    const pinnedHex = activeFriendHex?.trim()?.toLowerCase();
    if (pinnedHex && pinnedHex.length >= 32) {
      try {
        keyMap.set(pinnedHex, Array.from(fromHex(pinnedHex, 'Peer public key')));
      } catch {
        // Skip invalid active peer public key hex.
      }
    }
    invoke('register_verified_contacts', { contactPubKeys: Array.from(keyMap.values()) }).catch(() => {});
  }, []);

  const refreshContacts = useCallback(() => {
    contactsRef.current = getContactsSnapshot();
    const curBlocked = getBlockedPeersSnapshot();
    setBlockedPeers(curBlocked);
    blockedRef.current = curBlocked;
    syncVerifiedContacts(friendPubKey);
  }, [syncVerifiedContacts, friendPubKey]);

  useEffect(() => {
    loadEncryptedContactsState()
      .then(() => refreshContacts())
      .catch(() => refreshContacts());
  }, [keys?.pub, refreshContacts]);

  useEffect(() => {
    refreshContacts();
    window.addEventListener('hermes_contacts_updated', refreshContacts);
    return () => window.removeEventListener('hermes_contacts_updated', refreshContacts);
  }, [refreshContacts, torPhase]);

  const lastPeerActivityRef = useRef(Date.now());
  const seenHandshakeNoncesRef = useRef(new Set());
  const parsedPeerBundleRef = useRef(null);

  // Send strictly authenticated control message (disconnect, ping, pong) — no unsigned fallback
  const sendControlMessage = useCallback(async (type, text = '') => {
    const fId = latest.current.friendId;
    const fPub = latest.current.friendPubKey;
    const curKeys = latest.current.keys;
    const curOnion = latest.current.onionAddress;
    if (!fId || !fPub || !curKeys?.pub) return;
    try {
      const payloadStr = JSON.stringify({
        type,
        text: text || type,
        pubHex: curKeys.pub,
        senderOnion: curOnion || null,
        senderHermesId: hermesId || null,
        timestamp: Date.now()
      });
      const ciphertext = await invoke('pack_authenticated_message', {
        payload: textBytes(payloadStr),
        recipientPubKeyBytes: fromHex(fPub, "Peer's public key"),
      });
      await invoke('send_mesh_message_isolated', { targetOnion: fId, contactId: fId, payload: ciphertext });
    } catch (e) {
      console.warn(`Control message dispatch failed (${type}):`, e);
    }
  }, [hermesId]);

  // Cleanup on unmount (e.g. user leaves SecureChat when Chat Keep-Alive is false)
  useEffect(() => {
    return () => {
      if (latest.current.conn && latest.current.friendId && latest.current.friendPubKey) {
        sendControlMessage('disconnect', 'Peer left the session');
      }
    };
  }, [sendControlMessage]);

  // Mutual ping-pong heartbeat and silence timeout (every 30s)
  useEffect(() => {
    if (!conn) return;
    lastPeerActivityRef.current = Date.now();
    const interval = setInterval(async () => {
      const now = Date.now();
      const elapsedSinceActivity = now - lastPeerActivityRef.current;
      // 90 seconds without any packet/heartbeat from peer => dead circuit or peer offline
      if (elapsedSinceActivity > 90000) {
        setConn(false);
        setAwaitingApproval(false);
        setMessages(prev => [...prev, {
          id: Date.now() + Math.random(),
          text: 'Peer connection timed out (90s inactivity). Circuit closed.',
          type: 'received',
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          verified: true
        }]);
        showNotification('Peer connection timed out (90s inactivity).', 'warn');
        return;
      }
      // Send a lightweight ping to keep circuit warm and elicit pong
      try {
        await sendControlMessage('ping');
      } catch (err) {
        console.debug('Heartbeat ping error:', err);
      }
    }, 30000);

    return () => clearInterval(interval);
  }, [conn, sendControlMessage, showNotification]);

  const buildSignedHandshakePayload = useCallback(async ({ type, text, recipientOnion, includeCreatorPass }) => {
    if (!keys?.pub) {
      throw new Error('Create or load an identity first — handshakes must be cryptographically signed.');
    }
    const timestamp = Date.now();
    const nonce = randomNonceHex();
    const senderFp = await computePubKeyFingerprintHex(keys.pub);
    const cleanRecipient = (recipientOnion || '').trim().toLowerCase();
    const preimage = buildCanonicalHandshakePreimage({
      type,
      sender_onion: onionAddress || '',
      recipient_onion: cleanRecipient,
      sender_fp: senderFp,
      timestamp,
      nonce,
    });
    const sigBytes = await invoke('sign_message', {
      message: textBytes(preimage),
    });
    return JSON.stringify({
      version: 2,
      type,
      text,
      signatureHex: toHex(sigBytes),
      pubHex: keys.pub,
      sender_fp: senderFp,
      senderOnion: onionAddress || null,
      recipient_onion: cleanRecipient || null,
      senderHermesId: hermesId || null,
      creatorPass: includeCreatorPass ? (licenseStatus?.token || null) : undefined,
      timestamp,
      nonce,
    });
  }, [keys?.pub, onionAddress, hermesId, licenseStatus?.token]);

  // The message listener subscribes once and reads identity and pinned peer key
  // through refs, so typing in a field never re-subscribes it.
  const latest = useRef({});
  useEffect(() => {
    latest.current = {
      keys,
      friendPubKey,
      friendId,
      peerInput,
      showNotification,
      onionAddress,
      blockedPeers,
      conn,
      sendControlMessage,
      buildSignedHandshakePayload,
    };
  });

  // Listen for incoming messages and file transfers from Tor Circuit
  useEffect(() => {
    let unlisten;
    let cancelled = false;
    let unlistenProgress;
    let unlistenComplete;
    let unlistenReceived;
    let unlistenError;
    let unlistenTransferRequest;
    const notify = (msg, typ) => latest.current.showNotification?.(msg, typ);

    listen('transfer-request', (event) => {
      const req = event.payload;
      if (!req || !req.transfer_id) return;
      const senderHex = req.sender_pubkey?.toLowerCase();
      const contact = contactsRef.current.find(c => c.pubKeyHex?.toLowerCase() === senderHex);
      const senderLabel = contact?.alias || (senderHex ? `Key ${senderHex.slice(0, 12)}...` : 'Verified Peer');
      setPendingFileTransfers(prev => {
        if (prev.some(item => item.transfer_id === req.transfer_id)) return prev;
        return [...prev, { ...req, senderLabel, receivedAt: Date.now() }];
      });
      notify(`Incoming file offer: ${req.filename} from ${senderLabel}`, 'info');
    }).then(fn => { if (cancelled) fn(); else unlistenTransferRequest = fn; });

    listen('transfer-progress', (event) => {
      setActiveTransfer(event.payload);
    }).then(fn => { if (cancelled) fn(); else unlistenProgress = fn; });

    listen('transfer-complete', () => {
      setActiveTransfer(null);
    }).then(fn => { if (cancelled) fn(); else unlistenComplete = fn; });

    listen('transfer-error', (event) => {
      setActiveTransfer(null);
      notify(`Transfer error: ${event.payload || 'Transfer failed'}`, 'error');
    }).then(fn => { if (cancelled) fn(); else unlistenError = fn; });

    listen('transfer-received', (event) => {
      const data = event.payload;
      setActiveTransfer(null);
      if (data?.transfer_id) {
        setPendingFileTransfers(prev => prev.filter(item => item.transfer_id !== data.transfer_id));
      }
      if (data) {
        const stats = data.stats || {};
        const durationSec = stats.elapsed_ms ? (stats.elapsed_ms / 1000).toFixed(1) : '0';
        const speedKb = stats.bytes_per_sec ? (stats.bytes_per_sec / 1024).toFixed(0) : '0';
        const sizeMb = data.file_len ? (data.file_len / (1024 * 1024)).toFixed(2) : '0';
        const filename = data.filename || 'file';

        const senderKey = data.sender_pubkey?.toLowerCase();
        const contact = contactsRef.current.find(c => c.pubKeyHex?.toLowerCase() === senderKey);
        const isCurrentFriend = latest.current.friendPubKey?.toLowerCase() === senderKey;
        const senderLabel = contact?.alias || (isCurrentFriend ? 'Peer' : (senderKey ? `Key ${senderKey.substring(0, 8)}...` : 'Unknown Peer'));
        const isVerified = Boolean(contact || isCurrentFriend);

        setMessages(prev => [...prev, {
          id: Date.now() + Math.random(),
          text: `📥 File received from ${senderLabel}: ${filename} (${sizeMb} MB in ${durationSec}s · ${speedKb} KB/s)\nSaved to: ${data.file_path}`,
          type: 'received',
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          verified: isVerified,
          animate: false,
        }]);
        notify(`File received: ${filename} (${sizeMb} MB) from ${senderLabel}`, isVerified ? 'success' : 'info');
      }
    }).then(fn => { if (cancelled) fn(); else unlistenReceived = fn; });

    listen('mesh-message-received', async (event) => {
      const { keys, friendPubKey } = latest.current;
      const rawBytes = event.payload; // encrypted bytes

      // Enforce end-to-end encryption: a message can ONLY be read after it
      // decrypts in Rust MaskedMemory with our active identity. Plaintext is never parsed or shown.
      if (!keys?.pub) {
        notify('Encrypted message received, but no identity is loaded to decrypt it.', 'error');
        return;
      }

      let plainBytes = null;
      let isVerified = false;

      // 1. Gather all verified contact public keys
      const rawContactsList = contactsRef.current;
      const verifiedPubKeysHex = new Set();
      if (friendPubKey && friendPubKey.trim()) {
        verifiedPubKeysHex.add(friendPubKey.trim().toLowerCase());
      }
      for (const c of rawContactsList) {
        if (c.pubKeyHex && c.pubKeyHex.trim()) {
          verifiedPubKeysHex.add(c.pubKeyHex.trim().toLowerCase());
        }
      }

      // 2. Try Aura native authenticated unpack first (with anti-replay, anti-forwarding, and signature verification)
      if (verifiedPubKeysHex.size > 0) {
        try {
          const verifiedContactKeys = Array.from(verifiedPubKeysHex).map(k => fromHex(k));
          const [, unpackedBytes] = await invoke('unpack_authenticated_message', {
            ciphertext: rawBytes,
            verifiedContactPubKeys: verifiedContactKeys,
          });
          plainBytes = unpackedBytes;
          isVerified = true;
        } catch {
          // If native unpack fails (e.g. handshake request or legacy format), proceed to decrypt fallback
        }
      }

      if (!isVerified) {
        try {
          plainBytes = await invoke('decrypt_message', { ciphertext: rawBytes });
        } catch (err) {
          notify(`Dropped unencrypted or undecryptable message: ${err}`, 'error');
          return;
        }
      }

      if (!plainBytes) return;

      // If plainBytes was decrypted from an Aura authenticated envelope (sig_len + sig + 60-byte header),
      // extract the actual inner payload bytes.
      if (plainBytes && plainBytes.length >= 64) {
        const u8 = new Uint8Array(plainBytes);
        const sigLen = ((u8[0] << 24) >>> 0) | (u8[1] << 16) | (u8[2] << 8) | u8[3];
        if (sigLen > 0 && 4 + sigLen + 60 <= u8.length) {
          const envOffset = 4 + sigLen;
          const payloadLen = ((u8[envOffset + 56] << 24) >>> 0) | (u8[envOffset + 57] << 16) | (u8[envOffset + 58] << 8) | u8[envOffset + 59];
          if (envOffset + 60 + payloadLen <= u8.length) {
            plainBytes = Array.from(u8.subarray(envOffset + 60, envOffset + 60 + payloadLen));
          }
        }
      }

      let payloadObj;
      try {
        payloadObj = JSON.parse(new TextDecoder().decode(new Uint8Array(plainBytes)));
      } catch {
        payloadObj = null;
      }
      if (!payloadObj || typeof payloadObj !== 'object') {
        notify('Dropped a malformed message.', 'error');
        return;
      }

      const senderPub = (payloadObj.pubHex || '').toLowerCase();
      const senderOnion = (payloadObj.senderOnion || '').toLowerCase();

      // 1. BLOCKED PEERS CHECK: Silently drop if sender public key or onion is blocked
      const rawBlocked = blockedRef.current;
      const isBlocked = rawBlocked.some(b => 
        (b.pubKeyHex && b.pubKeyHex.toLowerCase() === senderPub) ||
        (b.onion && senderOnion && b.onion.toLowerCase() === senderOnion)
      );
      if (isBlocked) {
        console.log('Silently dropped message from blocked peer.');
        return;
      }

      const text = typeof payloadObj?.text === 'string' ? payloadObj.text : null;
      const media = typeof payloadObj?.media === 'string' && SAFE_IMAGE.test(payloadObj.media) ? payloadObj.media : null;
      const isConnectAccepted = payloadObj.type === 'connect_accepted';
      const isConnectDeclined = payloadObj.type === 'connect_declined';
      const isConnectRequest = payloadObj.type === 'connect_request';
      const isDisconnect = payloadObj.type === 'disconnect';
      const isPing = payloadObj.type === 'ping';
      const isPong = payloadObj.type === 'pong';

      if (text === null && media === null && !isConnectAccepted && !isConnectDeclined && !isConnectRequest && !isDisconnect && !isPing && !isPong) {
        notify('Dropped a malformed message.', 'error');
        return;
      }

      // 2. VERIFY CANONICAL HANDSHAKE SIGNATURE, BINDING, AND ANTI-REPLAY
      if (isConnectRequest || isConnectAccepted || isConnectDeclined) {
        const ts = Number(payloadObj.timestamp);
        if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > MAX_HANDSHAKE_AGE_MS) {
          notify('Dropped expired or timestamp-skewed handshake frame.', 'warn');
          return;
        }
        if (typeof payloadObj.nonce !== 'string' || payloadObj.nonce.length < 16) {
          notify('Dropped handshake frame missing cryptographic nonce.', 'warn');
          return;
        }
        const localOnion = (latest.current.onionAddress || '').trim().toLowerCase();
        const declaredRecipient = (payloadObj.recipient_onion || '').trim().toLowerCase();
        if (localOnion && declaredRecipient && declaredRecipient !== localOnion) {
          notify('Dropped forwarded handshake addressed to another node.', 'warn');
          return;
        }
        const replayKey = `${senderPub}:${payloadObj.nonce}`;
        if (seenHandshakeNoncesRef.current.has(replayKey)) {
          notify('Dropped replayed handshake frame.', 'warn');
          return;
        }
        if (!isVerified) {
          if (typeof payloadObj.signatureHex !== 'string' || !payloadObj.pubHex) {
            notify('Dropped unsigned handshake frame.', 'error');
            return;
          }
          try {
            const expectedFp = await computePubKeyFingerprintHex(payloadObj.pubHex);
            if (!expectedFp || (payloadObj.sender_fp || '').toLowerCase() !== expectedFp) {
              isVerified = false;
            } else {
              const preimage = buildCanonicalHandshakePreimage({
                type: payloadObj.type,
                sender_onion: payloadObj.senderOnion || '',
                recipient_onion: declaredRecipient || localOnion,
                sender_fp: expectedFp,
                timestamp: ts,
                nonce: payloadObj.nonce,
              });
              isVerified = await invoke('verify_message', {
                message: textBytes(preimage),
                signature: fromHex(payloadObj.signatureHex),
                pubKeyBytes: fromHex(payloadObj.pubHex),
              });
            }
          } catch {
            isVerified = false;
          }
        }
        if (isVerified) {
          if (seenHandshakeNoncesRef.current.size > 4096) {
            seenHandshakeNoncesRef.current.clear();
          }
          seenHandshakeNoncesRef.current.add(replayKey);
        }
      }

      if (!isVerified) {
        notify('Dropped incoming message: signature verification failed.', 'error');
        return;
      }

      // 3. CHECK IF SENDER IS KNOWN:
      // Known if matches currently active friendPubKey, OR matches a contact in Phone Book
      const pinned = (friendPubKey || '').replace(/\s+/g, '').toLowerCase();
      const isCurrentPeer = !!pinned && senderPub === pinned;

      const rawContacts = contactsRef.current;
      const existingContact = rawContacts.find(c => 
        (c.pubKeyHex && c.pubKeyHex.toLowerCase() === senderPub) ||
        (c.onion && senderOnion && c.onion.toLowerCase() === senderOnion)
      );

      // Strictly Passive Presence: update lastActive in encrypted contacts store
      if (existingContact) {
        const updatedContacts = rawContacts.map(c => 
          c.id === existingContact.id ? { ...c, lastActive: Date.now() } : c
        );
        saveContactsList(updatedContacts).catch(() => {});
      }

      // 4. HANDLE 'connect_accepted' HANDSHAKE CONFIRMATION (creatorPass mandatory)
      if (isConnectAccepted) {
        if (!payloadObj.creatorPass) {
          notify('Connection severed: Peer missing Creator Access Pass on connect_accepted.', 'error');
          return;
        }
        try {
          await invoke('verify_peer_access_pass', { token: payloadObj.creatorPass });
        } catch (e) {
          console.warn('[SECURITY] Peer connect_accepted rejected: Invalid Creator Access Pass:', e);
          notify(`Connection severed: Peer license invalid (${e})`, 'error');
          return;
        }
        setConn(true);
        setAwaitingApproval(false);
        lastPeerActivityRef.current = Date.now();
        if (senderOnion) {
          setFriendId(senderOnion);
          latest.current.friendId = senderOnion;
        }
        if (payloadObj.senderHermesId) {
          setPeerInput(payloadObj.senderHermesId);
        } else if (senderOnion && (!latest.current.peerInput || latest.current.peerInput.endsWith('.onion'))) {
          setPeerInput(senderOnion);
        }
        if (payloadObj.pubHex) {
          setFriendPubKey(payloadObj.pubHex);
          latest.current.friendPubKey = payloadObj.pubHex;

          try {
            const contacts = getContactsSnapshot();
            const exists = contacts.some(c => 
              (payloadObj.pubHex && c.pubKeyHex?.toLowerCase() === payloadObj.pubHex.toLowerCase()) ||
              (senderOnion && c.onion?.toLowerCase() === senderOnion.toLowerCase())
            );
            if (!exists) {
              const aliasName = senderOnion 
                ? `Peer-${senderOnion.substring(0, 8)}` 
                : `Key-${payloadObj.pubHex.substring(0, 8)}`;
              const newContact = {
                id: Date.now().toString(),
                alias: aliasName,
                onion: senderOnion || '',
                hermesId: payloadObj.senderHermesId || '',
                pubKeyHex: payloadObj.pubHex,
                tags: ['contacts'],
                pinned: false,
                lastActive: Date.now(),
                addedAt: Date.now()
              };
              saveContactsList([newContact, ...contacts]).catch(() => {});
            }
          } catch (e) {
            console.error('Failed to auto-save accepted peer to Phone Book:', e);
          }
        }
        setMessages(prev => [...prev, {
          id: Date.now() + Math.random(),
          text: 'Peer accepted your connection request. Secure E2EE channel established.',
          type: 'received',
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          verified: true
        }]);
        notify('Peer accepted your connection request! Circuit active.', 'success');
        return;
      }

      // 4b. HANDLE 'connect_declined' HANDSHAKE REJECTION
      if (isConnectDeclined) {
        setConn(false);
        setAwaitingApproval(false);
        setMessages(prev => [...prev, {
          id: Date.now() + Math.random(),
          text: 'Peer declined your connection request.',
          type: 'received',
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          verified: true
        }]);
        notify('Peer declined your connection request.', 'error');
        return;
      }

      // 4c. HANDLE 'disconnect' CONTROL MESSAGE
      if (isDisconnect) {
        if (isCurrentPeer || (existingContact && latest.current.conn)) {
          setConn(false);
          setAwaitingApproval(false);
          setMessages(prev => [...prev, {
            id: Date.now() + Math.random(),
            text: payloadObj.text || 'Peer disconnected the session.',
            type: 'received',
            time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
            verified: true
          }]);
          notify('Peer has disconnected the session.', 'info');
        }
        return;
      }

      // 4d. HANDLE 'ping' HEARTBEAT
      if (isPing) {
        if (isCurrentPeer || (existingContact && latest.current.conn)) {
          lastPeerActivityRef.current = Date.now();
          latest.current.sendControlMessage?.('pong')?.catch(() => {});
        }
        return;
      }

      // 4e. HANDLE 'pong' HEARTBEAT REPLY
      if (isPong) {
        if (isCurrentPeer || (existingContact && latest.current.conn)) {
          lastPeerActivityRef.current = Date.now();
        }
        return;
      }

      // 5. IF SENDER IS KNOWN (Active peer or in Phone Book):
      if (!isConnectRequest && !isDisconnect && !isPing && !isPong && (isCurrentPeer || existingContact)) {
        lastPeerActivityRef.current = Date.now();
        // If not currently chatting with them but they are a saved contact and we are idle:
        if (!isCurrentPeer && (!friendPubKey || !latest.current.conn)) {
          if (senderOnion) setFriendId(senderOnion);
          if (payloadObj.pubHex) setFriendPubKey(payloadObj.pubHex);
          setConn(true);
        setAwaitingApproval(false);
        }
        const incomingTtl = typeof payloadObj?.ttl === 'number' && payloadObj.ttl > 0 ? payloadObj.ttl : undefined;
        setMessages(prev => [...prev, {
          id: Date.now() + Math.random(),
          text,
          media,
          type: 'received',
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          verified: true,
          animate: true,
          ttl: incomingTtl,
          burnAt: incomingTtl ? Date.now() + (incomingTtl * 1000) : undefined,
        }]);
        notify(incomingTtl ? `Received message (self-destructs in ${incomingTtl}s)` : 'Received a verified, encrypted message.', 'success');
        return;
      }

      // 6. IF SENDER IS UNKNOWN -> CONNECTION REQUEST WORKFLOW
      if (isConnectRequest) {
        if (payloadObj.timestamp) {
          const age = Math.abs(Date.now() - payloadObj.timestamp);
          if (age > 5 * 60 * 1000) {
            console.warn(`Dropped stale connect_request (${Math.round(age / 1000)}s old)`);
            return;
          }
        }
        if (isCurrentPeer && latest.current.conn) {
          console.info('Already connected to peer; re-acknowledging handshake');
          const ackTarget = senderOnion || latest.current.friendId;
          const peerPub = payloadObj.pubHex || latest.current.friendPubKey;
          if (ackTarget && peerPub && latest.current.buildSignedHandshakePayload) {
            latest.current.buildSignedHandshakePayload({
              type: 'connect_accepted',
              text: 'Connection request accepted.',
              recipientOnion: ackTarget,
              includeCreatorPass: true,
            })
              .then((ackPayload) => invoke('pack_authenticated_message', {
                payload: textBytes(ackPayload),
                recipientPubKeyBytes: fromHex(peerPub, "Peer's public key"),
              }))
              .then((encBytes) => invoke('send_mesh_message_isolated', {
                targetOnion: ackTarget,
                contactId: ackTarget,
                payload: encBytes,
              }))
              .catch(() => {});
          }
          return;
        }
      }

      // Cryptographically verify peer Creator Access Pass before displaying request
      if (isConnectRequest) {
        if (!payloadObj.creatorPass) {
          console.warn('[SECURITY] Peer rejected: No Creator Access Pass attached to connect_request.');
          notify('Connection blocked: Peer has no Creator Access Pass.', 'warn');
          return;
        }
        try {
          await invoke('verify_peer_access_pass', { token: payloadObj.creatorPass });
        } catch (e) {
          console.warn('[SECURITY] Peer rejected: Creator Access Pass verification failed:', e);
          notify(`Connection blocked: Peer license invalid (${e})`, 'warn');
          return;
        }
      }

      // Queue into pendingRequests for user acceptance/declination (capped at MAX_PENDING_REQUESTS)
      setPendingRequests(prev => {
        if (prev.length >= MAX_PENDING_REQUESTS) {
          console.warn('[SECURITY] Dropped incoming connection request: pending request queue at capacity');
          return prev;
        }
        if (prev.some(r => r.id === (payloadObj.signatureHex || payloadObj.nonce || payloadObj.pubHex))) return prev;
        return [...prev, {
          id: payloadObj.signatureHex || payloadObj.nonce || String(Date.now() + Math.random()),
          senderOnion: payloadObj.senderOnion || null,
          senderPubKey: payloadObj.pubHex,
          senderHermesId: payloadObj.senderHermesId || null,
          preview: isConnectRequest ? 'Peer requested to establish an encrypted connection' : (text || (media ? '[Encrypted Image Attachment]' : '[Encrypted Content]')),
          rawPayload: payloadObj,
          timestamp: Date.now(),
          verified: isVerified
        }];
      });
      notify('New connection request from unknown peer!', 'info');
    }).then(fn => { if (cancelled) fn(); else unlisten = fn; });

    return () => {
      cancelled = true;
      if (unlisten) unlisten();
      if (unlistenProgress) unlistenProgress();
      if (unlistenComplete) unlistenComplete();
      if (unlistenReceived) unlistenReceived();
      if (unlistenError) unlistenError();
      if (unlistenTransferRequest) unlistenTransferRequest();
    };
  }, []);

  const handleRespondFileTransfer = useCallback(async (req, accept) => {
    setPendingFileTransfers(prev => prev.filter(item => item.transfer_id !== req.transfer_id));
    try {
      await invoke('respond_file_transfer', { transferId: req.transfer_id, accept });
      if (accept) {
        showNotification(`Accepted incoming file: ${req.filename}`, 'success');
      } else {
        showNotification(`Declined incoming file: ${req.filename}`, 'info');
      }
    } catch (e) {
      showNotification(`File transfer decision error: ${e}`, 'error');
    }
  }, [showNotification]);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };
  useEffect(() => scrollToBottom(), [messages]);

  const copyToClipboard = async (text) => {
    if (!onionAddress) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      showNotification('Tor Node Address copied!', 'success');
      setTimeout(() => setCopied(false), 2000);
    } catch (e) {
      showNotification('Could not copy: ' + e, 'error');
    }
  };

  const copyHermesId = async () => {
    if (!onionAddress || !keys?.pub) return;
    try {
      const hid = await invoke('format_hermes_id', { onion: onionAddress, pubKeyHex: keys.pub });
      await navigator.clipboard.writeText(hid);
      setCopiedHermes(true);
      setTimeout(() => setCopiedHermes(false), 2000);
      showNotification('Hermes ID copied! Share this unified ID with your peer.', 'success');
    } catch (e) {
      showNotification(`Failed to format Hermes ID: ${e}`, 'error');
    }
  };

  const handlePeerInput = async (value) => {
    setPeerInput(value);
    const trimmed = value.trim();
    parsedPeerBundleRef.current = null;
    if (trimmed.startsWith('hermes:') || trimmed.startsWith('hermes://')) {
      try {
        const parsed = await invoke('parse_hermes_id', { input: trimmed });
        if (parsed.onion) {
          parsedPeerBundleRef.current = parsed;
          setFriendId(parsed.onion);
          if (parsed.pub_key_hex) {
            setFriendPubKey(parsed.pub_key_hex);
          }
          showNotification('Hermes ID verified! Click Connect to send a connection request.', 'success');
          return;
        }
      } catch {
        // Still typing or invalid formatting
      }
    }
    setFriendId(trimmed);
  };

  const connectToFriend = async () => {
    let target = friendId.trim().toLowerCase();
    let activeBundle = parsedPeerBundleRef.current;
    if (!target && (peerInput.startsWith('hermes:') || peerInput.startsWith('hermes://'))) {
      try {
        const parsed = await invoke('parse_hermes_id', { input: peerInput.trim() });
        if (parsed.onion) {
          activeBundle = parsed;
          parsedPeerBundleRef.current = parsed;
          target = parsed.onion.toLowerCase();
          setFriendId(target);
          if (parsed.pub_key_hex) setFriendPubKey(parsed.pub_key_hex);
        }
      } catch (err) {
        showNotification(`Invalid Hermes ID: ${err}`, 'error');
        return;
      }
    } else if (!target && peerInput.trim().endsWith('.onion')) {
      target = peerInput.trim().toLowerCase();
      setFriendId(target);
    }

    if (!target.endsWith('.onion')) {
      showNotification('Please enter a valid Tor .onion address or Hermes ID.', 'error');
      return;
    }
    if (target === onionAddress) {
      showNotification("That's your own address. Enter your peer's Hermes ID or onion address.", 'error');
      return;
    }
    if (!keys?.pub) {
      showNotification('Load or create an identity first before initiating a Tor handshake.', 'error');
      return;
    }
    if (connecting || awaitingApproval) return;

    setConnecting(true);
    try {
      const peerKeyHex = (friendPubKey || activeBundle?.pub_key_hex || '').trim();
      const commitmentHex = (activeBundle?.commitment_hex || '').trim();
      if (!peerKeyHex && !commitmentHex) {
        throw new Error("Peer's OpenPGP public key or canonical Hermes ID is required — Hermes never sends unencrypted handshakes.");
      }

      showNotification('Building Tor circuit to peer (may take up to 60s)...', 'info');

      // 1. Verify reachability over Tor
      await invoke('connect_peer_isolated', { targetOnion: target, contactId: target });

      // 2. Build canonically signed handshake payload (no cleartext fallback)
      const reqPayload = await buildSignedHandshakePayload({
        type: 'connect_request',
        text: 'Connection request from Hermes peer',
        recipientOnion: target,
        includeCreatorPass: true,
      });

      if (peerKeyHex) {
        const payloadBytes = await invoke('encrypt_message', {
          message: textBytes(reqPayload),
          pubKeyBytes: fromHex(peerKeyHex, "Peer's public key"),
        });
        await invoke('send_mesh_message_isolated', {
          targetOnion: target,
          contactId: target,
          payload: payloadBytes,
        });
      } else {
        await invoke('send_noise_connect_request', {
          targetOnion: target,
          expectedClientAuthHex: activeBundle?.client_auth_pub_key_hex || '',
          expectedCommitmentHex: commitmentHex,
          payload: textBytes(reqPayload),
        });
      }

      setAwaitingApproval(true);
      showNotification('Encrypted connection request sent! Waiting for peer to Accept...', 'info');
    } catch (e) {
      setConn(false);
      setAwaitingApproval(false);
      const errMsg = e?.message ?? String(e);
      if (errMsg.includes('Timed out') || errMsg.includes('Could not reach')) {
        showNotification('Could not reach peer over Tor. If your peer recently started the app, Tor takes 1–2 minutes to publish service descriptors. Please wait a moment and retry.', 'error');
      } else {
        showNotification(`Failed to connect: ${errMsg}`, 'error');
      }
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnect = async () => {
    if (conn && friendId) {
      try {
        await sendControlMessage('disconnect', 'Session ended by peer');
      } catch (e) {
        console.warn('Disconnect notification failed:', e);
      }
    }
    setConn(false);
    setAwaitingApproval(false);
    showNotification('Disconnected Tor circuit.', 'success');
  };

  const handleAcceptRequest = async (req) => {
    // 1. Remove from pendingRequests
    setPendingRequests(prev => prev.filter(r => r.id !== req.id));

    // 2. Set active peer
    if (req.senderOnion) {
      setFriendId(req.senderOnion);
    }
    if (req.senderHermesId) {
      setPeerInput(req.senderHermesId);
    } else if (req.senderOnion) {
      setPeerInput(req.senderOnion);
    }
    setFriendPubKey(req.senderPubKey);
    setConn(true);
    setAwaitingApproval(false);
    lastPeerActivityRef.current = Date.now();

    // 3. Auto-save to encrypted Phone Book store
    try {
      const contacts = getContactsSnapshot();
      const exists = contacts.some(c => 
        (req.senderPubKey && c.pubKeyHex?.toLowerCase() === req.senderPubKey.toLowerCase()) ||
        (req.senderOnion && c.onion?.toLowerCase() === req.senderOnion.toLowerCase())
      );
      if (!exists) {
        const aliasName = req.senderOnion 
          ? `Peer-${req.senderOnion.substring(0, 8)}` 
          : `Key-${req.senderPubKey.substring(0, 8)}`;
        const newContact = {
          id: Date.now().toString(),
          alias: aliasName,
          onion: req.senderOnion || '',
          hermesId: req.senderHermesId || '',
          pubKeyHex: req.senderPubKey,
          tags: ['contacts'],
          pinned: false,
          lastActive: Date.now(),
          addedAt: Date.now()
        };
        await saveContactsList([newContact, ...contacts]);
      }
    } catch (e) {
      console.error('Failed to auto-save accepted peer to Phone Book:', e);
    }

    const isConnReq = req.rawPayload?.type === 'connect_request';
    const reqTtl = typeof req.rawPayload?.ttl === 'number' && req.rawPayload.ttl > 0 ? req.rawPayload.ttl : undefined;
    setMessages(prev => [...prev, {
      id: Date.now() + Math.random(),
      text: isConnReq ? 'Connected via Hermes ID handshake.' : (req.rawPayload?.text || null),
      media: isConnReq ? null : (req.rawPayload?.media || null),
      type: 'received',
      time: new Date(req.timestamp || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      verified: req.verified,
      ttl: reqTtl,
      burnAt: reqTtl ? Date.now() + (reqTtl * 1000) : undefined,
    }]);

    showNotification('Connection accepted! Peer saved to encrypted Phone Book.', 'success');

    // 5. Send an encrypted canonically signed handshake reply ('connect_accepted') back to sender
    if (req.senderOnion && req.senderPubKey && keys?.pub) {
      try {
        const ackPayload = await buildSignedHandshakePayload({
          type: 'connect_accepted',
          text: 'Connection request accepted.',
          recipientOnion: req.senderOnion,
          includeCreatorPass: true,
        });
        const encBytes = await invoke('pack_authenticated_message', {
          payload: textBytes(ackPayload),
          recipientPubKeyBytes: fromHex(req.senderPubKey, "Peer's public key"),
        });
        await invoke('send_mesh_message_isolated', { 
          targetOnion: req.senderOnion, 
          contactId: req.senderOnion,
          payload: encBytes 
        });
      } catch (e) {
        console.warn('Could not send acceptance handshake back to peer:', e);
      }
    }
  };

  const handleDeclineRequest = async (req, block = false) => {
    setPendingRequests(prev => prev.filter(r => r.id !== req.id));

    // Send a canonically signed encrypted connect_declined frame back to the requester
    if (req.senderOnion && req.senderPubKey && keys?.pub) {
      try {
        const decPayload = await buildSignedHandshakePayload({
          type: 'connect_declined',
          text: 'Connection request was declined.',
          recipientOnion: req.senderOnion,
          includeCreatorPass: false,
        });
        const encBytes = await invoke('pack_authenticated_message', {
          payload: textBytes(decPayload),
          recipientPubKeyBytes: fromHex(req.senderPubKey, "Peer's public key"),
        });
        await invoke('send_mesh_message_isolated', { 
          targetOnion: req.senderOnion, 
          contactId: req.senderOnion,
          payload: encBytes 
        });
      } catch (e) {
        console.warn('Could not send decline handshake back to peer:', e);
      }
    }

    if (block) {
      try {
        const blocked = getBlockedPeersSnapshot();
        const newBlocked = [
          ...blocked,
          {
            id: Date.now().toString(),
            pubKeyHex: req.senderPubKey?.toLowerCase() || '',
            onion: req.senderOnion?.toLowerCase() || '',
            blockedAt: Date.now()
          }
        ];
        await saveBlockedPeersList(newBlocked);
        setBlockedPeers(newBlocked);
        showNotification('Peer blocked. Future messages will be silently discarded.', 'error');
      } catch (e) {
        console.error('Failed to update blocked peers:', e);
      }
    } else {
      showNotification('Connection request declined.', 'info');
    }
  };

  const handleUnblock = async (peerToUnblock) => {
    const updated = blockedPeers.filter(b => 
      !(b.pubKeyHex && peerToUnblock.pubKeyHex && b.pubKeyHex.toLowerCase() === peerToUnblock.pubKeyHex.toLowerCase()) &&
      !(b.onion && peerToUnblock.onion && b.onion.toLowerCase() === peerToUnblock.onion.toLowerCase())
    );
    try {
      await saveBlockedPeersList(updated);
    } catch (e) {
      console.error('Failed to update blocked peers storage:', e);
    }
    setBlockedPeers(updated);
    showNotification('Peer unblocked.', 'success');
  };

  const handleBurnMessage = useCallback((msgId) => {
    setVaporizingIds(prev => new Set(prev).add(msgId));
    setTimeout(() => {
      setMessages(prev => prev.filter(m => m.id !== msgId));
      setVaporizingIds(prev => {
        const next = new Set(prev);
        next.delete(msgId);
        return next;
      });
    }, 380);
  }, []);

  const handleSetTtl = (seconds) => {
    setDisappearingTtl(seconds);
    setShowTtlMenu(false);
    const label = DISAPPEARING_PRESETS.find(p => p.seconds === seconds)?.label || `${seconds}s`;
    showNotification(seconds === 0 ? 'Disappearing messages disabled.' : `Disappearing messages set to ${label}.`, 'info');
    setMessages(prev => [...prev, {
      id: 'sys-' + Date.now() + Math.random(),
      type: 'system',
      text: seconds === 0 
        ? 'Disappearing messages turned off.' 
        : `Disappearing messages set to ${label}. New messages will incinerate upon expiry.`,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    }]);
  };

  // Pack `content` with Aura authenticated envelope (recipient binding, timestamp, nonce, signature), encrypt and send via isolated stream.
  // Fail-closed: never falls back to legacy unauthenticated payloads.
  const sendSigned = useCallback(async (field, content) => {
    if (!keys?.pub) {
      throw new Error('Create or load an identity first — messages must be signed.');
    }
    if (!friendPubKey.trim()) {
      throw new Error("Enter your peer's public key to open an encrypted channel. Hermes never sends plaintext.");
    }
    const payloadStr = JSON.stringify({ 
      [field]: content, 
      senderOnion: onionAddress || null,
      timestamp: Date.now(),
      ttl: disappearingTtl > 0 ? disappearingTtl : undefined
    });
    const ciphertext = await invoke('pack_authenticated_message', {
      payload: textBytes(payloadStr),
      recipientPubKeyBytes: fromHex(friendPubKey, "Peer's public key"),
    });
    try {
      await invoke('send_mesh_message_isolated', { targetOnion: friendId, contactId: friendId, payload: ciphertext });
      return { queued: false };
    } catch (err) {
      const msg = err?.message ?? String(err);
      if (msg.includes('QUEUED_OFFLINE:')) {
        return { queued: true };
      }
      throw err;
    }
  }, [keys?.pub, friendPubKey, onionAddress, disappearingTtl, friendId]);

  const addSent = useCallback((fields) => setMessages(prev => [...prev, {
    id: Date.now() + Math.random(),
    type: 'sent',
    time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    verified: true,
    ...fields,
  }]), []);

  const handleBrowseFile = async () => {
    try {
      const selected = await invoke('pick_file');
      if (selected) {
        setTransferPath(selected);
      }
    } catch (err) {
      showNotification(`File selection failed: ${err}`, 'error');
    }
  };

  const handleSendFileTransfer = async (e) => {
    if (e) e.preventDefault();
    if (!transferPath.trim()) {
      showNotification('Please enter a valid file path to send.', 'error');
      return;
    }
    if (!friendId) {
      showNotification('Please connect to or specify a peer onion address.', 'error');
      return;
    }
    if (!keys?.pub) {
      showNotification('No active identity loaded to sign the transfer manifest.', 'error');
      return;
    }

    setIsTransferring(true);
    showNotification(`Initiating ${transferMode.toUpperCase()} transfer over ${transferCircuits} circuits...`, 'info');

    try {
      const stats = await invoke('send_file_transfer', {
        filePath: transferPath.trim(),
        targetOnion: friendId.trim(),
        mode: transferMode,
        circuits: parseInt(transferCircuits, 10),
      });

      setIsTransferring(false);
      setShowTransferModal(false);

      const durationSec = (stats.elapsed_ms / 1000).toFixed(1);
      const speedKb = (stats.bytes_per_sec / 1024).toFixed(0);
      const sizeMb = (stats.total_bytes / (1024 * 1024)).toFixed(2);
      const filename = transferPath.replace(/\\/g, '/').split('/').pop() || 'file';

      setMessages(prev => [...prev, {
        id: Date.now() + Math.random(),
        text: `📁 File sent successfully: ${filename} (${sizeMb} MB via ${stats.mode} mode over ${stats.total_chunks} chunks in ${durationSec}s · ${speedKb} KB/s)`,
        type: 'sent',
        time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        verified: true,
      }]);

      showNotification(`Transfer complete: ${filename} (${sizeMb} MB) in ${durationSec}s`, 'success');
      setTransferPath('');
    } catch (err) {
      setIsTransferring(false);
      showNotification(`File transfer failed: ${err}`, 'error');
    }
  };

  const handleSendMessage = useCallback(async (textToSend) => {
    if (!textToSend || !conn || sending) return;
    setSending(true);
    try {
      const delivery = await sendSigned('text', textToSend);
      addSent({ 
        text: delivery?.queued ? `${textToSend} [Queued in Encrypted Offline Vault]` : textToSend,
        ttl: disappearingTtl > 0 ? disappearingTtl : undefined,
        burnAt: disappearingTtl > 0 ? Date.now() + (disappearingTtl * 1000) : undefined
      });
      if (delivery?.queued) {
        showNotification('Peer offline — message encrypted and queued for Tor background retry.', 'info');
      }
    } catch (err) {
      showNotification('Failed to send message: ' + (err?.message ?? err), 'error');
    } finally {
      setSending(false);
    }
  }, [conn, sending, sendSigned, addSent, disappearingTtl, showNotification]);

  const handlePaste = useCallback(async (e) => {
    const item = Array.from(e.clipboardData?.items || []).find(i => i.type.startsWith('image/'));
    if (!item) return;
    e.preventDefault();
    if (!conn) {
      showNotification('Connect to a peer first to send media.', 'error');
      return;
    }
    const blob = item.getAsFile();
    if (!blob) return;
    if (blob.size > MAX_IMAGE_BYTES) {
      showNotification(`Image is ${(blob.size / 1048576).toFixed(1)} MB; the limit is ${MAX_IMAGE_BYTES / 1048576} MB.`, 'error');
      return;
    }

    const mimeSubtype = (blob.type || 'image/png').split('/')[1]?.toLowerCase() || 'png';
    if (!['png', 'jpeg', 'jpg', 'gif', 'webp'].includes(mimeSubtype)) {
      showNotification('Only PNG, JPEG, GIF and WebP images can be sent.', 'error');
      return;
    }

    // Enforce MAX_CHAT_MESSAGE_BYTES (256 KiB): route images > 140 KB via CTP chunked file transfer
    if (blob.size > MAX_INLINE_IMAGE_RAW_BYTES) {
      if (!friendId || !keys?.pub) {
        showNotification('Peer Tor address and loaded identity are required for CTP media transfer.', 'error');
        return;
      }
      setSending(true);
      try {
        const rawArr = new Uint8Array(await blob.arrayBuffer());
        const [stats, filename] = await invoke('send_clipboard_media_transfer', {
          bytes: Array.from(rawArr),
          ext: mimeSubtype === 'jpeg' ? 'jpg' : mimeSubtype,
          targetOnion: friendId,
          mode: transferMode,
          circuits: transferMode === 'standard' ? 1 : (parseInt(transferCircuits, 10) || 2),
        });
        const sizeKb = Math.max(1, Math.round((stats?.total_bytes || blob.size) / 1024));
        addSent({
          text: `Sent large image via encrypted CTP (${filename}, ${sizeKb} KB · ${stats?.mode || transferMode})`,
          ttl: disappearingTtl > 0 ? disappearingTtl : undefined,
          burnAt: disappearingTtl > 0 ? Date.now() + (disappearingTtl * 1000) : undefined,
        });
      } catch (err) {
        showNotification('Failed to transfer large image: ' + (err?.message ?? err), 'error');
      } finally {
        setSending(false);
      }
      return;
    }

    const reader = new FileReader();
    reader.onload = async (event) => {
      const base64data = event.target.result;
      if (!SAFE_IMAGE.test(base64data)) {
        showNotification('Only PNG, JPEG, GIF and WebP images can be sent.', 'error');
        return;
      }
      setSending(true);
      try {
        await sendSigned('media', base64data);
        addSent({ 
          media: base64data,
          ttl: disappearingTtl > 0 ? disappearingTtl : undefined,
          burnAt: disappearingTtl > 0 ? Date.now() + (disappearingTtl * 1000) : undefined
        });
      } catch (err) {
        showNotification('Failed to send image: ' + (err?.message ?? err), 'error');
      } finally {
        setSending(false);
      }
    };
    reader.readAsDataURL(blob);
  }, [conn, showNotification, disappearingTtl, sendSigned, addSent, friendId, keys?.pub, transferMode, transferCircuits]);

  return (
    <div className="chat-layout" style={{ minHeight: '560px', display: 'flex', flexDirection: 'column', borderRadius: '12px', overflow: 'hidden', border: '1px solid var(--panel-border)' }}>
      
      {/* Top Header: our address, then the peer connect row. Each is full width so a
          56-character v3 onion address always fits (it wraps inside its box). */}
      <div style={{ padding: '1rem 1.25rem', background: 'var(--inset-strong)', borderBottom: '1px solid var(--panel-border)', display: 'flex', flexDirection: 'column', gap: '1rem' }}>

        {/* Your Shielded Hermes ID (Default) */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', minWidth: 0 }}>
          <div style={{ fontSize: '11px', color: 'var(--success)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: '5px', fontWeight: 600 }}>
              <ShieldCheck size={14} color="var(--success)"/> Your Shielded Hermes ID (Stealth & Anti-Snoop):
            </span>
            <button
              onClick={() => setShowAdvancedConnection(prev => !prev)}
              style={{
                background: 'transparent',
                border: 'none',
                color: 'var(--text-secondary)',
                fontSize: '11px',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
                padding: '2px 4px'
              }}
              title="Toggle raw Tor .onion address and PGP public key"
            >
              <ChevronDown size={13} style={{ transform: showAdvancedConnection ? 'rotate(180deg)' : 'none', transition: 'transform 0.2s ease' }} />
              {showAdvancedConnection ? 'Hide Advanced Details' : 'Advanced Connection Details'}
            </button>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', background: 'var(--surface-2)', padding: '8px 8px 8px 12px', borderRadius: '6px', border: '1px solid var(--panel-border)', minWidth: 0 }}>
            <div title={hermesId || myId} style={{ flex: 1, minWidth: 0, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', fontSize: '12px', lineHeight: 1.5, wordBreak: 'break-all', overflowWrap: 'anywhere' }}>
              {hermesId || (onionAddress ? (keys?.pub ? 'Generating Hermes ID...' : 'Load identity to generate Hermes ID') : myId)}
            </div>
            <ClickSpark sparkColor="var(--accent)" sparkCount={10}>
              <button 
                onClick={copyHermesId} 
                disabled={!onionAddress || !keys?.pub} 
                title={onionAddress && keys?.pub ? "Copy unified Hermes ID (shields metadata & binds PGP key)" : "Requires active Tor node and PGP key"} 
                style={{ flex: 'none', background: 'var(--accent)', border: 'none', color: 'var(--on-accent)', padding: '6px 14px', borderRadius: '5px', display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', fontWeight: 600, cursor: 'pointer' }}
              >
                {copiedHermes ? <Check size={13} color="var(--on-accent)"/> : <Share2 size={13}/>}
                {copiedHermes ? 'Copied Hermes ID' : 'Copy Hermes ID'}
              </button>
            </ClickSpark>
          </div>

          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '6px', marginTop: '3px' }}>
            <Info size={12} color="var(--accent)" style={{ flexShrink: 0 }} />
            <span>Newly started onion services require 1–2 minutes for Tor to publish descriptors before incoming connections can succeed.</span>
          </div>

          {/* Advanced / Raw Onion & PGP Key Dropdown Drawer */}
          {showAdvancedConnection && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', background: 'var(--surface-1)', padding: '10px 12px', borderRadius: '6px', border: '1px dashed var(--panel-border)', marginTop: '2px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0, flex: '1 1 240px' }}>
                  <span style={{ fontSize: '10px', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.5px', fontWeight: 600 }}>Raw Tor .onion Address:</span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: 'var(--text-primary)', wordBreak: 'break-all' }}>{onionAddress || 'Not available'}</span>
                </div>
                <ClickSpark sparkColor="var(--success)" sparkCount={8}>
                  <button onClick={() => copyToClipboard(onionAddress)} disabled={!onionAddress} style={{ flex: 'none', background: 'var(--tint-strong)', border: 'none', color: 'var(--text-primary)', padding: '5px 10px', borderRadius: '4px', fontSize: '11px', display: 'flex', alignItems: 'center', gap: '5px', cursor: 'pointer' }}>
                    {copied ? <Check size={12} color="var(--success)"/> : <Copy size={12}/>} {copied ? 'Copied' : 'Copy Onion'}
                  </button>
                </ClickSpark>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0, flex: '1 1 240px' }}>
                  <span style={{ fontSize: '10px', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.5px', fontWeight: 600 }}>PGP Public Key (Hex):</span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: 'var(--text-primary)', wordBreak: 'break-all' }}>{keys?.pub ? `${keys.pub.slice(0, 32)}...${keys.pub.slice(-16)}` : 'No identity loaded'}</span>
                </div>
                <ClickSpark sparkColor="var(--accent)" sparkCount={8}>
                  <button onClick={onCopyPublicKey} disabled={!keys?.pub} style={{ flex: 'none', background: 'var(--tint-strong)', border: 'none', color: 'var(--text-primary)', padding: '5px 10px', borderRadius: '4px', fontSize: '11px', display: 'flex', alignItems: 'center', gap: '5px', cursor: 'pointer' }}>
                    <Key size={12}/> Copy Public Key
                  </button>
                </ClickSpark>
              </div>

              <div style={{ fontSize: '10px', color: 'var(--text-secondary)', lineHeight: 1.4, borderTop: '1px solid var(--panel-border)', paddingTop: '6px' }}>
                🛡️ <b>Why Hermes ID is default:</b> The Hermes ID bundles your onion service and client authorization key together. This prevents Tor HSDir directory relays from harvesting metadata or tracking your online uptime, and prevents onion-substitution attacks.
              </div>
            </div>
          )}
        </div>

        {/* Connect to Friend */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', minWidth: 0 }}>
          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
              <Link2 size={13} color="var(--accent)"/> Connect to Peer via Hermes ID or Tor Onion Link:
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              {blockedPeers.length > 0 && (
                <ClickSpark sparkColor="var(--error)" sparkCount={8}>
                  <button
                    onClick={() => setShowBlockedModal(true)}
                    title="View and manage blocked peers"
                    style={{
                      background: 'var(--error-wash)',
                      border: '1px solid var(--error-line)',
                      color: 'var(--error)',
                      fontSize: '11px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px',
                      cursor: 'pointer',
                      padding: '2px 8px',
                      borderRadius: '4px'
                    }}
                  >
                    <Ban size={12} /> Blocked ({blockedPeers.length})
                  </button>
                </ClickSpark>
              )}
              <ClickSpark sparkColor="var(--accent)" sparkCount={6}>
                <button
                  onClick={() => setShowPhoneBook(true)}
                  title="Open Phone Book / Contacts"
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: 'var(--accent-ink)',
                    fontSize: '11px',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    cursor: 'pointer',
                    padding: '2px 6px',
                    borderRadius: '4px'
                  }}
                >
                  <BookUser size={13} /> Phone Book
                </button>
              </ClickSpark>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <input
              value={peerInput}
              onChange={e => handlePeerInput(e.target.value)}
              placeholder="Paste Peer's Hermes ID (hermes:…) or Tor address (.onion)"
              disabled={conn || connecting || awaitingApproval}
              spellCheck={false}
              style={{ flex: (showAdvancedConnection || (peerInput && !peerInput.startsWith('hermes:') && !peerInput.startsWith('hermes://'))) ? '2 1 280px' : '1 1 360px', minWidth: 0, background: 'var(--surface-2)', border: '1px solid var(--panel-border)', color: 'var(--text-primary)', padding: '8px 10px', borderRadius: '6px', fontSize: '12px', fontFamily: 'var(--font-mono)' }}
            />
            {(showAdvancedConnection || (peerInput && !peerInput.startsWith('hermes:') && !peerInput.startsWith('hermes://'))) && (
              <input
                value={friendPubKey}
                onChange={e => setFriendPubKey(e.target.value)}
                placeholder="Peer's PGP public key (hex)"
                disabled={conn || connecting || awaitingApproval}
                spellCheck={false}
                style={{ flex: '1 1 200px', minWidth: 0, background: 'var(--surface-2)', border: '1px solid var(--panel-border)', color: 'var(--text-primary)', padding: '8px 10px', borderRadius: '6px', fontSize: '12px', fontFamily: 'var(--font-mono)' }}
              />
            )}
            {conn || awaitingApproval ? (
              <ClickSpark sparkColor="var(--error)" sparkCount={8}>
                <button onClick={handleDisconnect} style={{ flex: 'none', padding: '8px 16px', background: 'var(--error)', color: 'var(--on-accent)', border: 'none', borderRadius: '6px', fontSize: '12px', display: 'flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
                  <WifiOff size={13}/> {awaitingApproval ? 'Cancel Request' : 'Disconnect'}
                </button>
              </ClickSpark>
            ) : (
              <ClickSpark sparkColor="var(--accent)" sparkCount={10}>
                <button onClick={connectToFriend} disabled={!torOnline || connecting} title={torOnline ? 'Send a connection request to the peer over Tor' : 'Wait until Tor is online'} style={{ flex: 'none', padding: '8px 16px', background: 'var(--accent)', color: 'var(--on-accent)', border: 'none', borderRadius: '6px', fontSize: '12px', display: 'flex', alignItems: 'center', gap: '6px', opacity: (!torOnline || connecting) ? 0.6 : 1, cursor: (!torOnline || connecting) ? 'not-allowed' : 'pointer' }}>
                  {connecting ? <><Clock size={13} /> Connecting...</> : <><Wifi size={13}/> Connect</>}
                </button>
              </ClickSpark>
            )}
          </div>
        </div>
      </div>

      {/* Main Chat Thread Pane */}
      <div className="thread-pane" style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
        
        <div className="thread-header" style={{ background: 'var(--inset)', padding: '0.75rem 1.25rem', borderBottom: '1px solid var(--panel-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Lock size={15} color={conn ? "var(--success)" : "var(--text-secondary)"}/>
            <span style={{ fontSize: '14px', fontWeight: 600 }}>
              {conn ? `Tor Circuit: ${friendId.substring(0, 16)}...` : 'Decentralized Tor Mesh'}
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <span style={{ fontSize: '11px', fontFamily: 'monospace', padding: '3px 8px', borderRadius: '4px', background: conn ? 'var(--success-wash)' : (connectionStatus.includes('Error') ? 'var(--error-wash)' : 'var(--tint)'), color: conn ? 'var(--success)' : (connectionStatus.includes('Error') ? 'var(--error)' : 'var(--text-secondary)'), border: `1px solid ${conn ? 'var(--success-line)' : (connectionStatus.includes('Error') ? 'var(--error-line)' : 'var(--panel-border)')}`}}>
              ● {connectionStatus}
            </span>
            {connectionStatus.includes('Error') && (
              <button 
                onClick={onRetryTor}
                style={{ background: 'var(--tint)', border: '1px solid var(--panel-border)', color: 'var(--text-primary)', padding: '3px 8px', borderRadius: '4px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '4px', fontSize: '11px' }}
                title={torError || 'Retry Tor connection'}
              >
                <RefreshCw size={11} /> Retry
              </button>
            )}
            <div className="disappearing-ttl-selector">
              <ClickSpark sparkColor="#ff5a5f" sparkCount={6}>
                <button
                  type="button"
                  className={`btn-ttl-trigger ${disappearingTtl > 0 ? 'active' : ''}`}
                  onClick={() => setShowTtlMenu(v => !v)}
                  title="Configure Disappearing Messages (Self-Destruct TTL)"
                >
                  <Flame size={12} color={disappearingTtl > 0 ? "#ff5a5f" : "var(--text-secondary)"} />
                  <span>{disappearingTtl > 0 ? `Burn: ${DISAPPEARING_PRESETS.find(p => p.seconds === disappearingTtl)?.label || `${disappearingTtl}s`}` : 'Burn: Off'}</span>
                </button>
              </ClickSpark>
              {showTtlMenu && (
                <div className="ttl-dropdown-menu">
                  <div style={{ padding: '4px 8px', fontSize: '10px', color: 'var(--text-secondary)', borderBottom: '1px solid var(--panel-border)', marginBottom: '4px' }}>
                    Auto-Delete Lifespan
                  </div>
                  {DISAPPEARING_PRESETS.map(preset => (
                    <button
                      key={preset.seconds}
                      type="button"
                      className={`ttl-dropdown-item ${disappearingTtl === preset.seconds ? 'selected' : ''}`}
                      onClick={() => handleSetTtl(preset.seconds)}
                    >
                      <span>{preset.label}</span>
                      {disappearingTtl === preset.seconds && <Check size={12} />}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <span style={{ fontSize: '11px', color: keys?.pub ? 'var(--success)' : 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <Key size={12}/> {keys?.pub ? 'PGP Signing Active' : 'Unsigned Mode'}
            </span>
          </div>
        </div>

        {/* Incoming File Transfer Approval Requests */}
        {pendingFileTransfers.length > 0 && (
          <div className="pending-requests-container">
            {pendingFileTransfers.map(req => {
              const sizeStr = req.file_len >= 1024 * 1024
                ? `${(req.file_len / (1024 * 1024)).toFixed(2)} MB`
                : `${Math.max(1, Math.round((req.file_len || 0) / 1024))} KB`;
              return (
                <div key={req.transfer_id} className="connection-request-card">
                  <div className="req-header">
                    <div className="req-title">
                      <ShieldAlert size={16} className="req-icon" />
                      <span>Incoming Encrypted File Transfer</span>
                    </div>
                    <span className="req-badge">PGP Verified · {req.mode || 'STANDARD'}</span>
                  </div>
                  <div className="req-details">
                    <div className="req-row">
                      <span className="req-label">From:</span>
                      <span className="req-val">{req.senderLabel}</span>
                    </div>
                    <div className="req-row">
                      <span className="req-label">File:</span>
                      <span className="req-val mono">{req.filename} ({sizeStr})</span>
                    </div>
                  </div>
                  <div className="req-actions">
                    <button
                      className="btn-req-accept"
                      onClick={() => handleRespondFileTransfer(req, true)}
                      title="Verify and save incoming file to Downloads directory"
                    >
                      <Check size={14} /> Accept File
                    </button>
                    <button
                      className="btn-req-decline"
                      onClick={() => handleRespondFileTransfer(req, false)}
                      title="Decline and abort transfer before disk allocation"
                    >
                      <X size={14} /> Decline
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Incoming Connection Requests Banner */}
        {pendingRequests.length > 0 && (
          <div className="pending-requests-container">
            {pendingRequests.map(req => (
              <div key={req.id} className="connection-request-card">
                <div className="req-header">
                  <div className="req-title">
                    <ShieldAlert size={16} className="req-icon" />
                    <span>Incoming Connection Request</span>
                  </div>
                  <span className="req-badge">
                    {req.verified ? 'PGP Verified' : 'Unverified'}
                  </span>
                </div>
                <div className="req-details">
                  <div className="req-row">
                    <span className="req-label">Peer Onion:</span>
                    <span className="req-val mono">{req.senderOnion || 'Hidden / Direct circuit'}</span>
                  </div>
                  <div className="req-row">
                    <span className="req-label">PGP Fingerprint:</span>
                    <span className="req-val mono">{req.senderPubKey ? `${req.senderPubKey.slice(0, 20)}...${req.senderPubKey.slice(-8)}` : 'Unknown'}</span>
                  </div>
                  {req.preview && (
                    <div className="req-preview">
                      <span className="req-preview-label">Intro Message:</span>
                      <p className="req-preview-text">"{req.preview}"</p>
                    </div>
                  )}
                </div>
                <div className="req-actions">
                  <ClickSpark sparkColor="var(--accent)" sparkCount={12} sparkRadius={36}>
                    <button 
                      className="btn-req-accept" 
                      onClick={() => handleAcceptRequest(req)}
                      title="Accept request, add to Phone Book, and establish encrypted circuit"
                    >
                      <Check size={14} /> Accept & Connect
                    </button>
                  </ClickSpark>
                  <button 
                    className="btn-req-decline" 
                    onClick={() => handleDeclineRequest(req, false)}
                    title="Decline this request and dismiss message"
                  >
                    <X size={14} /> Decline
                  </button>
                  <button 
                    className="btn-req-block" 
                    onClick={() => handleDeclineRequest(req, true)}
                    title="Decline and block this peer from contacting you again"
                  >
                    <Ban size={14} /> Decline & Block
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Active CTP Transfer Banner */}
        {activeTransfer && !activeTransfer.is_complete && (
          <div className="ctp-transfer-banner">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Zap size={14} color="var(--accent)" className="zap-anim" />
                <strong style={{ fontSize: '12px' }}>
                  Transmitting via {activeTransfer.mode} Mode
                </strong>
                <span className="ctp-circuit-badge">
                  ● {activeTransfer.circuit_count} {activeTransfer.circuit_count === 1 ? 'Circuit' : 'Circuits Active'}
                </span>
              </div>
              <span style={{ fontSize: '12px', fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--accent)' }}>
                {activeTransfer.percent.toFixed(1)}%
              </span>
            </div>

            <div className="ctp-progress-track">
              <div 
                className="ctp-progress-bar-fill animated-stripes" 
                style={{ width: `${Math.min(100, Math.max(0, activeTransfer.percent))}%` }} 
              />
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', color: 'var(--text-secondary)', marginTop: '4px' }}>
              <span>
                {(activeTransfer.bytes_transferred / (1024 * 1024)).toFixed(2)} MB / {(activeTransfer.total_bytes / (1024 * 1024)).toFixed(2)} MB
              </span>
              <span>
                Chunk {activeTransfer.current_chunk} of {activeTransfer.total_chunks}
              </span>
            </div>
          </div>
        )}

        <div className="message-area" style={{ flex: 1, overflowY: 'auto', padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.75rem', minHeight: '260px', maxHeight: '340px' }}>
          {messages.length === 0 ? (
            <div style={{ margin: 'auto', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '13px', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.5rem' }}>
              <Globe size={32} opacity={0.3}/>
              <p>{torOnline ? 'Your onion service is running.' : 'Waiting for the Tor connection...'}</p>
              <p style={{ fontSize: '11px', opacity: 0.7 }}>Swap onion addresses and public keys with your peer, then Connect.</p>
            </div>
          ) : (
            messages.map(msg => (
              <ChatMessageItem
                key={msg.id}
                msg={msg}
                isVaporizing={vaporizingIds.has(msg.id)}
                onBurn={handleBurnMessage}
              />
            ))
          )}
          <div ref={messagesEndRef} />
        </div>

        {/* Active Transfer Progress Banner */}
        {activeTransfer && !showTransferModal && (
          <div style={{
            margin: '8px 16px',
            padding: '10px 14px',
            background: 'var(--surface-2)',
            border: '1px solid var(--accent)',
            borderRadius: '8px',
            boxShadow: '0 4px 12px rgba(0,0,0,0.15)',
            display: 'flex',
            flexDirection: 'column',
            gap: '6px'
          }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px' }}>
              <span style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: 'var(--accent)' }}>
                <Zap size={14} /> {activeTransfer.current_chunk === activeTransfer.total_chunks ? 'Finalizing Transfer...' : 'Active File Transfer'} ({activeTransfer.mode?.toUpperCase()})
              </span>
              <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{activeTransfer.percent.toFixed(1)}%</span>
            </div>
            <div className="ctp-progress-track" style={{ height: '6px', borderRadius: '3px', background: 'var(--tint-strong)', overflow: 'hidden' }}>
              <div className="ctp-progress-bar-fill animated-stripes" style={{ width: `${activeTransfer.percent}%`, height: '100%', background: 'var(--accent)', transition: 'width 0.15s ease' }} />
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '10px', color: 'var(--text-secondary)' }}>
              <span>Chunk {activeTransfer.current_chunk} / {activeTransfer.total_chunks}</span>
              <span>{(activeTransfer.bytes_transferred / (1024 * 1024)).toFixed(2)} MB / {(activeTransfer.total_bytes / (1024 * 1024)).toFixed(2)} MB</span>
            </div>
          </div>
        )}

        <ChatInputBar
          conn={conn}
          sending={sending}
          onSendMessage={handleSendMessage}
          onPasteMedia={handlePaste}
          onOpenTransferModal={() => setShowTransferModal(true)}
        />

      </div>

      <PhoneBook
        isOpen={showPhoneBook}
        onClose={() => setShowPhoneBook(false)}
        onSelectContact={(c) => {
          setPeerInput(c.hermesId || c.onion);
          setFriendId(c.onion);
          if (c.pubKeyHex) setFriendPubKey(c.pubKeyHex);
          setShowPhoneBook(false);
          showNotification(`Loaded contact '${c.alias}'`, 'success');
        }}
        showNotification={showNotification}
      />

      {/* CTP File Transfer Modal */}
      {showTransferModal && (
        <div className="ctp-modal-overlay" onClick={() => !isTransferring && setShowTransferModal(false)}>
          <div className="ctp-modal" onClick={e => e.stopPropagation()}>
            <div className="ctp-modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600 }}>
                <Zap size={16} color="var(--accent)" />
                <span>Peer-to-Peer File Transfer (CTP)</span>
              </div>
              <button 
                onClick={() => !isTransferring && setShowTransferModal(false)}
                disabled={isTransferring}
                style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: isTransferring ? 'not-allowed' : 'pointer', padding: '4px' }}
              >
                <X size={16} />
              </button>
            </div>

            <div className="ctp-modal-body">
              {/* Destination */}
              <div className="input-group">
                <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)' }}>Target Peer (.onion)</label>
                <input
                  type="text"
                  value={friendId}
                  readOnly
                  disabled
                  style={{ background: 'var(--inset)', border: '1px solid var(--panel-border)', color: 'var(--text-primary)', padding: '8px 10px', borderRadius: '6px', fontSize: '12px', fontFamily: 'var(--font-mono)' }}
                />
              </div>

              {/* File Path */}
              <div className="input-group">
                <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)' }}>File Path (Absolute or relative to Home)</label>
                <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                  <input
                    type="text"
                    value={transferPath}
                    onChange={e => setTransferPath(e.target.value)}
                    placeholder="e.g. document.pdf or C:\Users\Secret\archive.tar.gz"
                    disabled={isTransferring}
                    style={{ flex: 1, background: 'var(--surface-2)', border: '1px solid var(--panel-border)', color: 'var(--text-primary)', padding: '9px 12px', borderRadius: '6px', fontSize: '13px' }}
                  />
                  <button
                    type="button"
                    onClick={handleBrowseFile}
                    disabled={isTransferring}
                    title="Browse native file picker..."
                    style={{
                      background: 'var(--tint-strong)',
                      border: '1px solid var(--panel-border)',
                      color: 'var(--text-primary)',
                      padding: '9px 14px',
                      borderRadius: '6px',
                      cursor: isTransferring ? 'not-allowed' : 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      fontSize: '12px',
                      fontWeight: 600,
                      whiteSpace: 'nowrap'
                    }}
                  >
                    <FolderOpen size={14} /> Browse...
                  </button>
                </div>
              </div>

              {/* Transfer Mode Radio Selector */}
              <div>
                <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', display: 'block', marginBottom: '6px' }}>
                  Transfer Protocol Mode
                </label>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '8px' }}>
                  {[
                    { id: 'standard', name: 'Standard', desc: '1 Circuit · 0% Overhead' },
                    { id: 'turbo', name: 'Turbo', desc: '2-3 Circuits · Parallel Chunks' },
                    { id: 'fountain', name: 'Fountain', desc: '2-4 Circuits · Rateless Symbols' },
                  ].map(m => {
                    const sel = transferMode === m.id;
                    return (
                      <button
                        key={m.id}
                        type="button"
                        disabled={isTransferring}
                        onClick={() => {
                          setTransferMode(m.id);
                          if (m.id === 'standard') setTransferCircuits('1');
                          else if (m.id === 'turbo' && (parseInt(transferCircuits, 10) < 2 || parseInt(transferCircuits, 10) > 3)) setTransferCircuits('2');
                          else if (m.id === 'fountain' && parseInt(transferCircuits, 10) < 2) setTransferCircuits('3');
                        }}
                        style={{
                          padding: '8px 10px',
                          textAlign: 'left',
                          background: sel ? 'var(--accent-wash)' : 'var(--inset)',
                          border: `1px solid ${sel ? 'var(--accent)' : 'var(--panel-border)'}`,
                          borderRadius: '6px',
                          cursor: isTransferring ? 'not-allowed' : 'pointer',
                        }}
                      >
                        <div style={{ fontWeight: 600, fontSize: '12px', color: 'var(--text-primary)' }}>{m.name}</div>
                        <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>{m.desc}</div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Fountain Mode Overhead Warning Callout */}
              {transferMode === 'fountain' && (
                <div style={{ background: 'rgba(255, 170, 0, 0.08)', border: '1px solid rgba(255, 170, 0, 0.35)', borderRadius: '6px', padding: '10px 12px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#ffaa00', fontWeight: 600, fontSize: '12px', marginBottom: '2px' }}>
                    <AlertTriangle size={14} />
                    <span>Fountain Mode Network Overhead (~5% Surplus)</span>
                  </div>
                  <p style={{ fontSize: '11px', color: 'var(--text-secondary)', lineHeight: 1.4, margin: 0 }}>
                    Transmits proactive RaptorQ repair symbols. Consumes ~5% additional bandwidth, but provides instant recovery if any circuit drops and eliminates tail latency.
                  </p>
                </div>
              )}

              {/* Circuits Selector */}
              <div>
                <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', display: 'block', marginBottom: '6px' }}>
                  Parallel Circuits: <strong style={{ color: 'var(--accent)' }}>{transferMode === 'standard' ? '1 (Fixed)' : `${transferCircuits} Circuits`}</strong>
                </label>
                <div style={{ display: 'flex', gap: '6px' }}>
                  {[1, 2, 3, 4].map(num => {
                    const disabled = isTransferring || (transferMode === 'standard' && num !== 1) || (transferMode === 'turbo' && (num < 2 || num > 3));
                    const sel = (transferMode === 'standard' ? 1 : parseInt(transferCircuits, 10)) === num;
                    return (
                      <button
                        key={num}
                        type="button"
                        disabled={disabled}
                        onClick={() => setTransferCircuits(String(num))}
                        style={{
                          flex: 1,
                          padding: '6px',
                          borderRadius: '4px',
                          border: `1px solid ${sel ? 'var(--accent)' : 'var(--panel-border)'}`,
                          background: sel ? 'var(--accent)' : 'var(--surface-2)',
                          color: sel ? 'var(--on-accent)' : (disabled ? 'var(--text-disabled)' : 'var(--text-primary)'),
                          cursor: disabled ? 'not-allowed' : 'pointer',
                          fontSize: '11px',
                          fontWeight: 600,
                          opacity: disabled ? 0.3 : 1,
                        }}
                      >
                        {num}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Live progress if transferring */}
              {isTransferring && activeTransfer && (
                <div style={{ background: 'var(--inset)', padding: '10px 12px', borderRadius: '6px', border: '1px solid var(--accent)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', marginBottom: '4px' }}>
                    <span>Transferring...</span>
                    <strong>{activeTransfer.percent.toFixed(1)}%</strong>
                  </div>
                  <div className="ctp-progress-track">
                    <div className="ctp-progress-bar-fill animated-stripes" style={{ width: `${activeTransfer.percent}%` }} />
                  </div>
                </div>
              )}

              {/* Modal Actions */}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '8px' }}>
                <button
                  type="button"
                  onClick={() => setShowTransferModal(false)}
                  disabled={isTransferring}
                  style={{ background: 'transparent', border: '1px solid var(--panel-border)', color: 'var(--text-secondary)', padding: '8px 14px', borderRadius: '6px', fontSize: '12px', cursor: isTransferring ? 'not-allowed' : 'pointer' }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleSendFileTransfer}
                  disabled={isTransferring || !transferPath.trim()}
                  style={{ background: 'var(--accent)', color: 'var(--on-accent)', border: 'none', padding: '8px 18px', borderRadius: '6px', fontSize: '12px', fontWeight: 600, cursor: (isTransferring || !transferPath.trim()) ? 'not-allowed' : 'pointer', display: 'flex', alignItems: 'center', gap: '6px' }}
                >
                  {isTransferring ? 'Transferring...' : <><UploadCloud size={15}/> Start Transfer</>}
                </button>
              </div>

            </div>
          </div>
        </div>
      )}

      {/* Blocked Peers Management Modal */}
      {showBlockedModal && (
        <div className="blocked-modal-overlay" onClick={() => setShowBlockedModal(false)}>
          <div className="blocked-modal" onClick={e => e.stopPropagation()}>
            <div className="blocked-modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600 }}>
                <Ban size={16} color="var(--error)" />
                <span>Blocked Peers ({blockedPeers.length})</span>
              </div>
              <button 
                onClick={() => setShowBlockedModal(false)}
                style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', padding: '4px' }}
              >
                <X size={16} />
              </button>
            </div>
            <div className="blocked-modal-body">
              {blockedPeers.length === 0 ? (
                <div style={{ padding: '24px', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '13px' }}>
                  No peers currently blocked.
                </div>
              ) : (
                blockedPeers.map(b => (
                  <div key={b.id || b.pubKeyHex || b.onion} className="blocked-item">
                    <div className="blocked-item-info">
                      <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, fontSize: '12px', color: 'var(--text-primary)' }}>
                        {b.onion || (b.pubKeyHex ? `Key: ${b.pubKeyHex.slice(0, 16)}...` : 'Unknown')}
                      </span>
                      <span style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>
                        Blocked {b.blockedAt ? new Date(b.blockedAt).toLocaleDateString() : 'recently'}
                      </span>
                    </div>
                    <button 
                      className="btn-unblock" 
                      onClick={() => handleUnblock(b)}
                    >
                      Unblock
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default React.memo(SecureChat);
