import { useState, useEffect, useRef, useCallback } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { Key, Database, MessageSquare, Shield, CheckCircle, AlertCircle, Activity, Globe, Lock, Unlock, Cpu, Server, Network, Save, FolderLock, FileText, Terminal, Copy, RefreshCw, Settings as SettingsIcon } from 'lucide-react';
import SecureChat from './components/SecureChat';
import SystemLogs from './components/SystemLogs';
import Settings from './components/Settings';
import TextCryptography from './components/TextCryptography';
import NodeStatusDrawer from './components/NodeStatusDrawer';
import AppLockModal from './components/AppLockModal';
import ActivationModal from './components/ActivationModal';
import { applyTheme, loadTheme } from './themes';
import { PREF_KEYS, readPref, writePref, torStartOptions, getSavedAdminOnionUrl } from './prefs';
import { toHex, fromHex } from './hex';
import { clearContactsMemory, loadEncryptedContactsState } from './contactsStore';

const SecureFramebufferText = ({ text, style = {} }) => {
  const canvasRef = useRef(null);
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !text) return;
    const ctx = canvas.getContext('2d', { alpha: true });
    let frameId;
    let flip = false;
    ctx.font = '14px monospace';
    const metrics = ctx.measureText(text);
    canvas.width = metrics.width + 10;
    canvas.height = 20;

    let fillStyle = getComputedStyle(canvas).getPropertyValue('--accent-ink').trim() || '#38d6ac';
    let lastColorCheck = performance.now();

    const render = (now) => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      if (flip) {
        if (now - lastColorCheck > 3000) {
          fillStyle = getComputedStyle(canvas).getPropertyValue('--accent-ink').trim() || '#38d6ac';
          lastColorCheck = now;
        }
        ctx.fillStyle = fillStyle;
        ctx.font = '14px monospace';
        ctx.fillText(text, 0, 14);
      }
      flip = !flip;
      frameId = requestAnimationFrame(render);
    };

    frameId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(frameId);
  }, [text]);

  return <canvas ref={canvasRef} style={{ ...style, opacity: 0.8 }} />;
};

// Audit logs can be copied to the clipboard or exported as a JSON file, so they
// must never carry secrets. Scrub any secret currently held in memory, plus any
// long hex run (key, signature or ciphertext material), before a log is stored.
const HEX_BLOB = /[0-9a-f]{16,}/gi;
const redactSecrets = (text, secrets) => {
  let out = String(text ?? '');
  for (const secret of secrets) {
    if (secret) out = out.split(secret).join('[REDACTED]');
  }
  return out.replace(HEX_BLOB, '[REDACTED]');
};

function App() {
  const [activeTab, setActiveTab] = useState('identity');
  const [notification, setNotification] = useState(null);
  const [keepAlive, setKeepAlive] = useState(() => readPref(PREF_KEYS.keepAlive, 'true') === 'true');
  const handleSetKeepAlive = useCallback((val) => {
    setKeepAlive(val);
    writePref(PREF_KEYS.keepAlive, String(val));
  }, []);
  const [theme, setTheme] = useState(loadTheme);

  useEffect(() => { applyTheme(theme); }, [theme]);
  
  const [passphrase, setPassphrase] = useState('');
  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [vaultPath, setVaultPath] = useState('my_vault.vault');
  const [vaultLocation, setVaultLocation] = useState('');
  const [userId, setUserId] = useState('');
  const [keys, setKeys] = useState(null);
  
  const [inFile, setInFile] = useState('');
  const [outFile, setOutFile] = useState('');
  const [isEphemeral, setIsEphemeral] = useState(false);
  const [isAppLocked, setIsAppLocked] = useState(false);
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);
  const [licenseStatus, setLicenseStatus] = useState(null);
  const [isLicenseModalOpen, setIsLicenseModalOpen] = useState(false);
  const [otaOffer, setOtaOffer] = useState(null);
  const [otaDownloading, setOtaDownloading] = useState(false);

  // System Audit Logs State
  const [logs, setLogs] = useState([
    {
      id: 1,
      timestamp: new Date().toLocaleTimeString(),
      level: 'SUCCESS',
      category: 'SECURITY',
      message: 'Aura Cryptographic Engine v1.0.0 attached to process',
      details: 'ZeroizeOnDrop hooks active'
    },
    {
      id: 2,
      timestamp: new Date().toLocaleTimeString(),
      level: 'SUCCESS',
      category: 'SECURITY',
      message: 'Memory Guard engaged',
      details: 'XOR Pad Masking & Process Anti-Debugger active'
    },
    {
      id: 3,
      timestamp: new Date().toLocaleTimeString(),
      level: 'INFO',
      category: 'VAULT',
      message: 'Vault persistence module ready',
      details: 'Argon2id KDF + XChaCha20-Poly1305'
    },
    {
      id: 4,
      timestamp: new Date().toLocaleTimeString(),
      level: 'INFO',
      category: 'NETWORK',
      message: 'Embedded Arti Tor client starting',
      details: 'Downloading the network consensus'
    }
  ]);

  // Mirror only non-secret public key + temporary form input into secretsRef for log scrubbing.
  const secretsRef = useRef([]);
  secretsRef.current = [passphrase, vaultPassphrase, keys?.pub];

  const addLog = useCallback((level, category, message, details = '') => {
    setLogs(prev => {
      const nextLog = {
        id: Date.now() + Math.random(),
        timestamp: new Date().toLocaleTimeString(),
        level,
        category,
        message: redactSecrets(message, secretsRef.current),
        details: redactSecrets(details, secretsRef.current)
      };
      if (prev.length >= 500) {
        return [...prev.slice(prev.length - 450), nextLog];
      }
      return [...prev, nextLog];
    });
  }, []);

  // Tor node state. `tor` is the live status from the backend (null until the node exists);
  // `torPhase` tracks our start_tor_node call: 'starting' | 'online' | 'error'.
  const [tor, setTor] = useState(null);
  const [torPhase, setTorPhase] = useState('starting');
  const [torError, setTorError] = useState('');
  const [onionAddress, setOnionAddress] = useState('');
  const [torElapsed, setTorElapsed] = useState(0);
  const torStartedAt = useRef(0);
  const torAttempt = useRef(0);

  const torPhaseRef = useRef(torPhase);
  torPhaseRef.current = torPhase;

  // Poll the node: bootstrap progress, consensus size, onion-service state. No network traffic.
  useEffect(() => {
    let lastTeleStr = '';
    const fetchTelemetry = async () => {
      try {
        const tele = await invoke('get_telemetry');
        const teleStr = JSON.stringify(tele);
        if (teleStr !== lastTeleStr) {
          lastTeleStr = teleStr;
          setTor(tele);
        }
        if (torPhaseRef.current !== 'online') {
          setTorElapsed(prev => {
            const next = Math.round((Date.now() - torStartedAt.current) / 1000);
            return prev !== next ? next : prev;
          });
        }
      } catch (err) {
        console.error('Telemetry error:', err);
      }
    };
    fetchTelemetry();
    const pinger = setInterval(fetchTelemetry, 2000);
    return () => { clearInterval(pinger); };
  }, []);

  // Memoized so its identity is stable: otherwise every render produces a new
  // showNotification, which cascades into initializeTorNode changing and the
  // mount effect re-calling start_tor_node in a loop (repeated Tor bootstraps).
  const showNotification = useCallback((msg, type = 'success') => {
    setNotification({ msg, type });
    setTimeout(() => setNotification(null), 3500);
    invoke('log_terminal', { level: type, tag: 'hermes::ui', message: msg }).catch(() => {});
    addLog(type === 'error' ? 'ERROR' : type === 'warn' ? 'WARN' : 'INFO', 'UI', msg);
  }, [addLog]);

  // Connection milestones and problems reported by the Tor engine go to the System Logs.
  useEffect(() => {
    let cancelled = false;
    const unlistens = [];
    const subscribe = (event, handler) => listen(event, handler)
      .then(fn => { if (cancelled) fn(); else unlistens.push(fn); });
    subscribe('tor-log', (event) => {
      const { level, message } = event.payload || {};
      addLog(level || 'INFO', 'NETWORK', message || '');
    });
    // Warnings from the Tor client itself (forwarded by the log plugin; 4 = warn, 5 = error).
    // Arti can repeat one warning many times a second, so each message shows at most once a minute.
    const lastShown = new Map();
    subscribe('log://log', (event) => {
      const { level, message } = event.payload || {};
      if (!(level >= 4) || !message) return;
      const now = Date.now();
      if (now - (lastShown.get(message) ?? 0) < 60_000) return;
      lastShown.set(message, now);
      addLog(level >= 5 ? 'ERROR' : 'WARN', 'NETWORK', `Tor: ${message}`);
    });
    subscribe('ota-offer-available', (event) => {
      const offer = event.payload;
      if (offer && offer.build_id) {
        setOtaOffer(offer);
        addLog('INFO', 'SECURITY', `Targeted OTA Build offered: ${offer.label} (v${offer.version})`);
      }
    });
    subscribe('license-revoked', (event) => {
      const payload = event.payload;
      setLicenseStatus(payload || { is_licensed: false });
      setIsLicenseModalOpen(true);
      showNotification('License has been revoked by Creator. Node locked into Activation Gate.', 'warn');
      addLog('WARN', 'SECURITY', 'License revoked by Creator. Node locked into Activation Gate.');
    });
    subscribe('license-status-changed', (event) => {
      const payload = event.payload;
      if (payload) {
        setLicenseStatus(payload);
        if (!payload.is_licensed) {
          setIsLicenseModalOpen(true);
        } else {
          setIsLicenseModalOpen(false);
        }
      }
    });
    subscribe('tor-onion-ready', (event) => {
      const addr = event.payload;
      if (addr && typeof addr === 'string') {
        setOnionAddress(addr);
        setTorPhase('online');
        addLog('SUCCESS', 'NETWORK', 'Onion service launched after activation; peers can reach you once published', addr);
        showNotification('License activated! Your onion address is now online.', 'success');
      }
    });
    subscribe('admin-broadcast', (event) => {
      const msg = event.payload;
      if (msg && typeof msg === 'string') {
        showNotification(`Creator Broadcast: ${msg}`, 'info');
        addLog('INFO', 'SECURITY', 'Creator Admin Broadcast', msg);
      }
    });
    subscribe('offline-queue-flushed', (event) => {
      const count = Number(event.payload || 0);
      if (count > 0) {
        showNotification(`Delivered ${count} queued encrypted offline ${count === 1 ? 'message' : 'messages'} over Tor.`, 'success');
        addLog('SUCCESS', 'NETWORK', `Flushed ${count} offline queued message(s) over Tor`);
      }
    });
    return () => { cancelled = true; unlistens.forEach(fn => fn()); };
  }, [addLog, showNotification]);

  // Check if master lock is configured on startup and engage lock screen
  useEffect(() => {
    invoke('get_lock_status')
      .then(res => {
        if (res?.is_configured) {
          setIsAppLocked(true);
        }
      })
      .catch(console.error);

    const savedDownloadDir = readPref(PREF_KEYS.downloadDir, '').trim();
    if (savedDownloadDir) {
      invoke('recv_file_transfer', { saveDir: savedDownloadDir }).catch(err => {
        console.warn('Could not restore saved download directory:', err);
      });
    }
  }, []);

  const engagePanicLock = useCallback((notifyLock = false) => {
    setIsAppLocked(true);
    setKeys(null);
    setIsEphemeral(false);
    setPassphrase('');
    setVaultPassphrase('');
    setVaultLocation('');
    clearContactsMemory();
    invoke('lock_node_session').catch(() => {});
    if (notifyLock) {
      showNotification('Node Panic Locked! Active keys wiped from RAM.', 'info');
    }
  }, [showNotification]);

  // Panic Lock keyboard shortcut: Ctrl+L or Cmd+L
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        engagePanicLock(true);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [engagePanicLock]);

  useEffect(() => {
    if (isAppLocked) {
      clearContactsMemory();
    }
  }, [isAppLocked]);

  // Start Tor (or re-apply changed bridge settings). Safe to call again, even while connecting:
  // the backend keeps one node, and a newer call replaces an older one that is still waiting.
  // `nextMethod`: the user asked to reconnect, so if Tor is still stuck, try another way in.
  const startTor = useCallback(async (nextMethod = false) => {
    const attempt = ++torAttempt.current;
    torStartedAt.current = Date.now();
    setTorElapsed(0);
    setTorPhase('starting');
    setTorError('');
    try {
      const address = await invoke('start_tor_node', { ...torStartOptions(), nextMethod: nextMethod === true });
      if (attempt !== torAttempt.current) return;
      if (address === 'UNLICENSED_ADMIN_ONLY') {
        setOnionAddress('');
        setTorPhase('online');
        addLog('INFO', 'NETWORK', 'Tor circuits active (unactivated mode: Creator Admin .onion reachable)', '');
        showNotification('Tor connected for Creator Admin activation.', 'info');
      } else {
        setOnionAddress(address);
        setTorPhase('online');
        addLog('SUCCESS', 'NETWORK', 'Onion service launched; peers can reach you once it is published', address);
        showNotification('Connected to Tor. Your onion address is ready.', 'success');
      }
      // Dispatch presence beacon over Tor now that circuits are active
      invoke('send_presence_beacon', { adminUrl: getSavedAdminOnionUrl() }).catch(() => {});
    } catch (e) {
      if (attempt !== torAttempt.current) return; // replaced by a newer attempt
      const msg = e?.message ?? String(e);
      setTorPhase('error');
      setTorError(msg);
      addLog('ERROR', 'NETWORK', 'Could not connect to Tor', msg);
      showNotification('Tor connection failed: ' + msg, 'error');
    }
  }, [addLog, showNotification]);

  // For Retry / Reconnect / Apply buttons: if Tor is still stuck, move on to another way in.
  const reconnectTor = useCallback(() => startTor(true), [startTor]);

  // Verify license on launch before booting Tor network.
  const torStarted = useRef(false);
  const beaconTimer = useRef(null);

  useEffect(() => {
    // Dispatch presence beacon over Tor only (never localhost/clearnet)
    const sendBeacon = () => {
      invoke('send_presence_beacon', { adminUrl: getSavedAdminOnionUrl() }).catch(() => {});
    };
    sendBeacon();
    if (!beaconTimer.current) {
      beaconTimer.current = setInterval(sendBeacon, 60000);
    }

    invoke('get_license_status')
      .then(status => {
        setLicenseStatus(status);
        if (!status?.is_licensed) {
          setIsLicenseModalOpen(true);
        } else {
          setIsLicenseModalOpen(false);
        }
        if (!torStarted.current) {
          torStarted.current = true;
          startTor();
        }
      })
      .catch(err => {
        console.error('License check error:', err);
        setIsLicenseModalOpen(true);
        if (!torStarted.current) {
          torStarted.current = true;
          startTor();
        }
      });

    return () => {
      if (beaconTimer.current) clearInterval(beaconTimer.current);
    };
  }, [startTor]);

  const handleApplyOta = async () => {
    if (!otaOffer) return;
    setOtaDownloading(true);
    try {
      showNotification('Downloading & verifying signed OTA binary over Tor...', 'info');
      const res = await invoke('download_and_stage_ota', {
        streamUrl: otaOffer.stream_url,
        sha256: otaOffer.sha256
      });
      showNotification(res, 'success');
      addLog('SUCCESS', 'SECURITY', 'OTA Update verified and staged for launcher', res);
      setOtaOffer(null);
    } catch (e) {
      showNotification(`OTA Update failed: ${e}`, 'error');
      addLog('ERROR', 'SECURITY', 'OTA Update failed verification', e.toString());
    } finally {
      setOtaDownloading(false);
    }
  };

  const copyPublicKey = useCallback(async () => {
    if (!keys?.pub) return;
    try {
      await navigator.clipboard.writeText(keys.pub);
      showNotification('Public key copied. Send it to your peer along with your onion address.', 'success');
    } catch (e) {
      showNotification('Could not copy: ' + e, 'error');
    }
  }, [keys?.pub, showNotification]);

  const handleCreateIdentity = async () => {
    try {
      if (!passphrase) throw new Error("Please enter a Master Passphrase to secure your identity.");
      const algo = readPref(PREF_KEYS.algo, 'ecc');
      if (algo === 'rsa') showNotification('Generating an RSA-4096 key; this can take a while on slower machines...', 'success');
      const pubBytes = await invoke('create_identity', { passphrase, userId: userId.trim() || 'Anonymous', algo });
      setPassphrase('');
      setKeys({ pub: toHex(pubBytes) });
      setIsEphemeral(false);
      showNotification('Permanent node identity created cleanly in Rust masked memory!');
      addLog('SUCCESS', 'CRYPTO', 'Permanent OpenPGP Node Identity generated (MaskedMemory)', `Alias: ${userId || 'Anonymous'}`);
      addLog('INFO', 'SECURITY', 'Private key sealed in Rust XOR-masked memory and protected by OpenPGP S2K');
    } catch (e) { 
      showNotification(e.toString(), 'error');
      addLog('ERROR', 'CRYPTO', 'Failed to generate permanent identity', e.toString());
    }
  };

  const handleTempChat = async () => {
    try {
      const pubBytes = await invoke('start_temporary_chat');
      setPassphrase('');
      setVaultPassphrase('');
      setKeys({ pub: toHex(pubBytes) });
      setIsEphemeral(true);
      showNotification('Temporary ephemeral session keys generated (RAM-Only in Rust MaskedMemory)');
      addLog('INFO', 'CRYPTO', 'Temporary ephemeral keypair generated (MaskedMemory-Only, Zero Disk Footprint)');
    } catch (e) { 
      showNotification(e.toString(), 'error'); 
      addLog('ERROR', 'CRYPTO', 'Failed to generate ephemeral keys', e.toString());
    }
  };

  const handleSaveVault = async () => {
    try {
      if (isEphemeral) {
        throw new Error("Ephemeral session keys exist strictly in volatile RAM. Saving to disk vault is prohibited to prevent forensic leaks.");
      }
      if (!keys?.pub) throw new Error("No active cryptographic identity to save. Generate or create an identity first.");
      if (!vaultPassphrase) throw new Error("Vault Passphrase is required to encrypt the vault.");
      const targetPath = vaultPath.trim() || 'my_vault.vault';
      const savedTo = await invoke('save_vault', { passphrase: vaultPassphrase, path: targetPath });
      setVaultPassphrase('');
      setVaultLocation(savedTo);
      showNotification(`Vault encrypted and saved to ${savedTo}`, 'success');
      addLog('SUCCESS', 'VAULT', 'Identity keypair encrypted with Argon2/XChaCha20 and saved to disk', savedTo);
    } catch(e) {
      showNotification(e.toString(), 'error');
      addLog('ERROR', 'VAULT', 'Failed to save identity to vault', e.toString());
    }
  };

  const handleLoadVault = async () => {
    try {
      if (!vaultPassphrase) throw new Error("Vault Passphrase is required to decrypt the vault.");
      const targetPath = vaultPath.trim() || 'my_vault.vault';
      const [pub, loadedFrom] = await invoke('load_vault', { passphrase: vaultPassphrase, path: targetPath });
      setVaultPassphrase('');
      setKeys({ pub: toHex(pub) });
      setIsEphemeral(false);
      setVaultLocation(loadedFrom);
      showNotification(`Vault decrypted and loaded into Rust MaskedMemory from ${loadedFrom}`, 'success');
      addLog('SUCCESS', 'VAULT', 'Vault decrypted & identity sealed in Rust MaskedMemory', loadedFrom);
    } catch(e) {
      showNotification(e.toString(), 'error');
      addLog('ERROR', 'VAULT', 'Failed to decrypt vault file', e.toString());
    }
  };


  const handleEncryptFile = async () => {
    try {
      if (!keys?.pub) throw new Error("No public key active. Create or load an identity first.");
      if (!inFile.trim() || !outFile.trim()) throw new Error("Please specify both Input and Output file paths.");
      const written = await invoke('encrypt_file', { inPath: inFile.trim(), outPath: outFile.trim(), pubKeyBytes: fromHex(keys.pub) });
      showNotification(`File encrypted successfully to ${written}`, 'success');
      addLog('SUCCESS', 'VAULT', 'File encrypted via Sequoia OpenPGP stream', `In: ${inFile.trim()} -> Out: ${written}`);
    } catch (e) { 
      showNotification(e.toString(), 'error'); 
      addLog('ERROR', 'VAULT', 'File encryption failed', e.toString());
    }
  };

  const handleDecryptFile = async () => {
    try {
      if (!keys?.pub) throw new Error("No identity active. Create or load an identity first.");
      if (!inFile.trim() || !outFile.trim()) throw new Error("Please specify both Input and Output file paths.");
      const written = await invoke('decrypt_file', { inPath: inFile.trim(), outPath: outFile.trim() });
      showNotification(`File decrypted successfully to ${written}`, 'success');
      addLog('SUCCESS', 'VAULT', 'File decrypted successfully', `Out: ${written}`);
    } catch (e) { 
      showNotification(e.toString(), 'error'); 
      addLog('ERROR', 'VAULT', 'File decryption failed', e.toString());
    }
  };

  // Connected, but the latest circuit check failed: the directory is there, traffic isn't moving.
  const torDegraded = torPhase === 'online' && !!tor && !tor.ready;
  const torOnline = torPhase === 'online' && !torDegraded;
  const elapsed = torElapsed >= 60 ? `${Math.floor(torElapsed / 60)}m ${torElapsed % 60}s` : `${torElapsed}s`;
  const torLabel = torOnline
    ? `Online · onion ${(tor?.onion || 'starting').toLowerCase()}`
    : torDegraded
      ? 'Connected, but circuits failing'
      : torPhase === 'error'
        ? 'Offline (connection failed)'
        : tor
          ? `${tor.blocked ? 'Stuck at' : 'Connecting'} ${tor.percent}% · ${elapsed}`
          : 'Starting Tor...';
  // What Arti is doing right now, e.g. "directory is fetching a consensus", or why it is stuck.
  const torDetail = torOnline ? '' : torPhase === 'error' ? torError : (tor?.blocked || tor?.summary?.replace(/^\d+%: /, '') || '');
  const torColor = torOnline ? 'var(--success)' : torPhase === 'error' ? 'var(--error)' : torDegraded ? 'var(--warn)' : 'var(--text-secondary)';

  return (
    <div className="container">
      {/* Sidebar Navigation */}
      <div className="sidebar">
        <div style={{display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem'}}>
          <Shield size={32} color="var(--accent)" />
          <h1 className="logo-text" style={{fontSize: '2rem', margin: 0}}>Hermes</h1>
        </div>
        <p style={{fontSize: '0.8rem', opacity: 0.6, marginBottom: '2rem'}}>Aura Privacy Engine</p>
        
        <button className={`nav-btn ${activeTab === 'identity' ? 'active' : ''}`} onClick={() => setActiveTab('identity')}>
          <Key size={18} /> Identity & Crypto
        </button>
        <button className={`nav-btn ${activeTab === 'files' ? 'active' : ''}`} onClick={() => setActiveTab('files')}>
          <Database size={18} /> Secure Vault
        </button>
        <button className={`nav-btn ${activeTab === 'messaging' ? 'active' : ''}`} onClick={() => setActiveTab('messaging')}>
          <MessageSquare size={18} /> P2P Network
        </button>
        <button className={`nav-btn ${activeTab === 'logs' ? 'active' : ''}`} onClick={() => setActiveTab('logs')}>
          <Terminal size={18} /> System Logs
        </button>
        <button className={`nav-btn ${activeTab === 'settings' ? 'active' : ''}`} onClick={() => setActiveTab('settings')}>
          <SettingsIcon size={18} /> Settings
        </button>
        <button className="nav-btn" onClick={() => engagePanicLock(true)} title="Panic Lock Node (Ctrl+L)" style={{ color: 'var(--warn, #f59e0b)' }}>
          <Lock size={18} /> Lock Node
        </button>

        <div style={{ margin: '1rem 0', display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '0.5rem', background: 'var(--inset)', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Chat Keep-Alive</span>
          <label style={{ display: 'flex', alignItems: 'center', cursor: 'pointer' }}>
            <input 
              type="checkbox" 
              checked={keepAlive} 
              onChange={e => handleSetKeepAlive(e.target.checked)} 
              style={{ accentColor: 'var(--accent)', width: '16px', height: '16px' }}
            />
          </label>
        </div>

        <div 
          onClick={() => setIsDrawerOpen(true)}
          title="Click to view Tor 3-Hop Circuit Visualizer & Security Telemetry"
          style={{ 
            marginTop: 'auto', 
            padding: '1rem', 
            background: 'var(--inset-strong)', 
            borderRadius: '8px', 
            border: '1px solid var(--panel-border)', 
            display: 'flex', 
            flexDirection: 'column', 
            gap: '0.5rem',
            cursor: 'pointer',
            transition: 'border-color 0.2s'
          }}
          onMouseEnter={e => e.currentTarget.style.borderColor = 'var(--accent)'}
          onMouseLeave={e => e.currentTarget.style.borderColor = 'var(--panel-border)'}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
              <Server size={14}/> SYSTEM STATUS
            </span>
            <button
              title="Run in Headless Node Mode: hide the window and keep routing. Click the Dock icon to bring it back."
              onClick={async (e) => {
                e.stopPropagation();
                try {
                  await invoke('toggle_headless', { hide: true });
                  addLog('INFO', 'NETWORK', 'Window hidden: node running headless in the background');
                } catch (err) {
                  showNotification('Headless mode failed: ' + err, 'error');
                }
              }}
              style={{ background: 'transparent', border: '1px solid var(--accent)', color: 'var(--accent-ink)', fontSize: '0.65rem', padding: '2px 8px', borderRadius: '4px' }}>
              Run Node
            </button>
          </div>
          <p style={{ fontSize: '0.85rem', color: torColor, fontFamily: 'monospace' }} title={tor?.summary || torError}>● {torLabel}</p>
          <p style={{ fontSize: '0.85rem', color: 'var(--text-primary)', fontFamily: 'monospace' }}>Route: {tor?.via ?? '--'}</p>
          <p style={{ fontSize: '0.85rem', color: 'var(--text-primary)', fontFamily: 'monospace' }}>Relays: {tor?.relays ? tor.relays.toLocaleString() : '--'}</p>
          <p style={{ fontSize: '0.85rem', color: 'var(--text-primary)', fontFamily: 'monospace' }}>Peer RTT: {tor?.peer_rtt_ms ? `${tor.peer_rtt_ms}ms` : '--'}</p>
          {torDetail && (
            <p style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', lineHeight: 1.4, overflowWrap: 'anywhere' }}>{torDetail}</p>
          )}
          {(torPhase === 'error' || tor?.blocked) && (
            <button onClick={(e) => { e.stopPropagation(); reconnectTor(); }} style={{ background: 'transparent', border: '1px solid var(--accent)', color: 'var(--accent-ink)', fontSize: '0.75rem', padding: '4px 8px', borderRadius: '4px' }}>
              <RefreshCw size={12}/> {torPhase === 'error' ? 'Retry Tor' : 'Reconnect'}
            </button>
          )}
          <div style={{ marginTop: '2px', fontSize: '0.7rem', color: 'var(--accent)', display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: '4px' }}>
            <span>Telemetry Drawer ↗</span>
          </div>
        </div>
      </div>

      {/* Main Content Area */}
      <div className="main-content">
        
        {/* Network Telemetry Dashboard */}
        <div className="network-dashboard">
          <h3><Activity size={18}/> Live Network Telemetry</h3>
          <div className="telemetry-grid">
            <div className="telemetry-box">
              <span className="telemetry-label"><Globe size={14}/> Tor Anonymity</span>
              <span className="telemetry-value" style={{color: torColor}}>
                {torOnline ? 'Connected (Hidden Service)' : torDegraded ? 'Circuits Failing' : torPhase === 'error' ? 'Not Connected' : 'Connecting...'}
              </span>
              <span className="telemetry-subtext" title={onionAddress || tor?.summary}>{onionAddress || tor?.blocked || tor?.summary || 'Awaiting circuit'}</span>
            </div>
            <div className="telemetry-box">
              <span className="telemetry-label"><Network size={14}/> Tor Consensus</span>
              <span className="telemetry-value">{tor?.relays ? `${tor.relays.toLocaleString()} relays` : (tor ? `Downloading ${tor.percent}%` : 'Waiting')}</span>
              <span className="telemetry-subtext">Route: {tor?.via ?? '--'}</span>
            </div>
            <div className="telemetry-box">
              <span className="telemetry-label"><Cpu size={14}/> Memory Guard</span>
              <span className="telemetry-value" style={{color: 'var(--success)'}}>Active (Process XOR)</span>
              <span className="telemetry-subtext">ZeroizeOnDrop Enabled</span>
            </div>
          </div>
        </div>

        {otaOffer && (
          <div style={{
            background: 'linear-gradient(90deg, rgba(45, 226, 182, 0.15), rgba(0, 255, 163, 0.05))',
            border: '1px solid var(--accent)',
            borderRadius: '8px',
            padding: '12px 16px',
            marginBottom: '1rem',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            fontSize: '0.85rem'
          }}>
            <div>
              <strong style={{ color: 'var(--accent-ink)' }}>🚀 Targeted Update Available: {otaOffer.label} (v{otaOffer.version})</strong>
              <div style={{ color: 'var(--text-secondary)', fontSize: '0.75rem', marginTop: '2px' }}>{otaOffer.release_notes}</div>
            </div>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <button
                disabled={otaDownloading}
                onClick={handleApplyOta}
                style={{ padding: '6px 14px', fontSize: '0.8rem', background: 'var(--accent)', color: '#04110d', border: 'none', borderRadius: '4px', cursor: 'pointer', fontWeight: 600 }}
              >
                {otaDownloading ? 'Downloading & Verifying...' : 'Download & Stage Update'}
              </button>
              <button
                onClick={() => setOtaOffer(null)}
                style={{ background: 'transparent', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', fontSize: '0.8rem', padding: '4px 8px' }}
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* Dynamic Panels */}
        <div className="glass-panel content-panel" key={activeTab}
          style={{ display: (activeTab === 'identity' || activeTab === 'files') ? 'block' : 'none' }}>
          {activeTab === 'identity' && (
            <div>
              <h2>Identity Generation & Keyring</h2>
              <p className="subtitle" style={{marginBottom: '1rem'}}>Create a permanent node identity or an ephemeral keypair mapped to your Tor hidden service.</p>
              
              <div className="input-group">
                <label>User ID (Alias)</label>
                <input value={userId} onChange={e => setUserId(e.target.value)} placeholder="0xAnonymous" />
              </div>
              <div className="input-group">
                <label>Master Passphrase</label>
                <input type="password" value={passphrase} onChange={e => setPassphrase(e.target.value)} placeholder="Hardware-backed ChaCha20 / Argon2 encryption" />
              </div>
              
              <div style={{ display: 'flex', gap: '1rem', marginTop: '1.5rem', flexWrap: 'wrap' }}>
                <button onClick={handleCreateIdentity} style={{ flex: 1, minWidth: '200px' }}>
                  <Key size={16} /> Create Permanent Node Identity
                </button>
                <button onClick={handleTempChat} style={{ flex: 1, minWidth: '200px', background: 'transparent', color: 'var(--text-primary)', border: '1px solid var(--accent)'}}>
                  Generate Ephemeral Keys
                </button>
              </div>

              <TextCryptography 
                keys={keys} 
                showNotification={showNotification} 
                addLog={addLog} 
              />
              {keys && (
                <div className="result-box">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                    <p style={{color: 'var(--success)', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem'}}>
                      <Lock size={14}/> Cryptographic Identity Status:
                    </p>
                    {isEphemeral && (
                      <span style={{ fontSize: '0.7rem', padding: '2px 8px', borderRadius: '4px', background: 'var(--warn-wash)', color: 'var(--warn)', border: '1px solid var(--warn-line)', fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                        <Lock size={12} /> RAM-Only Ephemeral Keypair (Volatile)
                      </span>
                    )}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                    <span><strong>Public:</strong> {keys.pub.substring(0, 32)}...</span>
                    <button onClick={copyPublicKey} style={{ padding: '2px 10px', fontSize: '0.75rem', background: 'var(--tint-strong)', color: 'var(--text-primary)', border: '1px solid var(--panel-border)' }}>
                      <Copy size={12}/> Copy Public Key
                    </button>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginTop: '0.25rem' }}>
                    <strong>Private:</strong> <SecureFramebufferText text="SEALED IN RUST MASKED MEMORY (NON-EXPORTABLE)" />
                    <span style={{fontSize: '0.7rem', color: 'var(--accent)'}}>[ZERO UI CUSTODY]</span>
                  </div>
                </div>
              )}
            </div>
          )}

          <div style={{ display: activeTab === 'files' ? 'flex' : 'none', flexDirection: 'column', gap: '2rem' }}>
              {/* Module 1: Authenticated Key & Identity Vault */}
              <div>
                <h2 style={{ display: 'flex', alignItems: 'center', gap: '8px' }}><Lock size={20} color="var(--accent)" /> Secure Vault Command Center</h2>
                <p className="subtitle" style={{marginBottom: '1rem'}}>Manage in-memory cryptographic identities and local encrypted KDBX vaults (Argon2 + XChaCha20Poly1305).</p>
                
                {isEphemeral && (
                  <div style={{ padding: '0.75rem 1rem', background: 'var(--warn-wash)', border: '1px solid var(--warn-line)', borderRadius: '8px', color: 'var(--warn)', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1.25rem' }}>
                    <AlertCircle size={16} style={{ flexShrink: 0 }} />
                    <span><strong>Forensic Protection Active:</strong> Ephemeral session keys exist strictly in volatile RAM to guarantee forward secrecy and zero disk residue. Saving them to disk vault is prohibited.</span>
                  </div>
                )}

                <div style={{ background: 'var(--inset)', padding: '1rem', borderRadius: '8px', border: '1px solid var(--panel-border)', marginBottom: '1.25rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
                    <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <Lock size={14}/> Active Keyring Status:
                    </span>
                    <span style={{ 
                      fontSize: '0.85rem', 
                      fontFamily: 'monospace', 
                      padding: '2px 8px', 
                      borderRadius: '4px',
                      background: keys?.pub ? (isEphemeral ? 'var(--warn-wash)' : 'var(--success-wash)') : 'var(--error-wash)',
                      color: keys?.pub ? (isEphemeral ? 'var(--warn)' : 'var(--success)') : 'var(--error)',
                      border: `1px solid ${keys?.pub ? (isEphemeral ? 'var(--warn-line)' : 'var(--success-line)') : 'var(--error-line)'}`
                    }}>
                      {keys?.pub ? (isEphemeral ? '● EPHEMERAL IN-RAM' : '● IDENTITY SEALED IN RUST RAM') : '○ NO ACTIVE IDENTITY'}
                    </span>
                  </div>
                  {keys?.pub && (
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', fontFamily: 'monospace' }}>
                      Pubkey: {keys.pub.substring(0, 24)}... (Armor Verified)
                    </div>
                  )}
                </div>

                <div className="input-group">
                  <label>Vault Passphrase</label>
                  <input 
                    type="password" 
                    value={vaultPassphrase} 
                    onChange={e => setVaultPassphrase(e.target.value)} 
                    placeholder="Master Passphrase for Argon2 derivation" 
                  />
                </div>

                <div className="input-group">
                  <label>Vault File Path (.vault)</label>
                  <input 
                    value={vaultPath} 
                    onChange={e => setVaultPath(e.target.value)} 
                    placeholder="C:\Users\Secret\my_vault.vault" 
                  />
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                    {vaultLocation ? `Last used: ${vaultLocation}` : "A bare file name is kept in Hermes' app data folder; use a full path to store it elsewhere."}
                  </span>
                </div>

                <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
                  <button 
                    onClick={handleSaveVault} 
                    disabled={isEphemeral || !keys?.pub}
                    title={isEphemeral ? "Ephemeral keys cannot be saved to disk" : "Save identity keys to encrypted AVLT v2 vault"}
                    style={{ 
                      background: isEphemeral ? 'var(--tint-strong)' : 'var(--accent)', 
                      color: isEphemeral ? 'var(--text-secondary)' : 'var(--on-accent)',
                      opacity: isEphemeral ? 0.6 : 1,
                      cursor: isEphemeral ? 'not-allowed' : 'pointer',
                      flex: 1, 
                      minWidth: '180px' 
                    }}
                  >
                    <Save size={16} /> Save Identity to Vault
                  </button>
                  <button onClick={handleLoadVault} style={{ background: 'var(--accent)', flex: 1, minWidth: '180px' }}>
                    <FolderLock size={16} /> Load / Unlock Vault
                  </button>
                </div>
              </div>

              {/* Module 2: Authenticated File Armor */}
              <div style={{ borderTop: '1px solid var(--panel-border)', paddingTop: '1.5rem' }}>
                <h3 style={{ fontSize: '1.25rem', marginBottom: '0.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <FileText size={20} color="var(--accent)"/> Authenticated File Armor
                </h3>
                <p className="subtitle" style={{marginBottom: '1rem'}}>Encrypt files to your public key and decrypt them with your private key (Sequoia OpenPGP, AES-256).</p>
                
                <div className="input-group">
                  <label>Input File Path</label>
                  <input value={inFile} onChange={e => setInFile(e.target.value)} placeholder="C:\Users\Secret\document.pdf (relative paths start in your home folder)" />
                </div>
                <div className="input-group">
                  <label>Output File Path</label>
                  <input value={outFile} onChange={e => setOutFile(e.target.value)} placeholder="C:\Users\Secret\document.pdf.gpg" />
                </div>
                <div style={{ display: 'flex', gap: '1rem', marginTop: '1.25rem', flexWrap: 'wrap' }}>
                  <button onClick={handleEncryptFile} style={{ flex: 1, minWidth: '160px' }}>
                    <Lock size={16} /> Encrypt File
                  </button>
                  <button onClick={handleDecryptFile} style={{ background: 'transparent', color: 'var(--text-primary)', border: '1px solid var(--accent)', flex: 1, minWidth: '160px' }}>
                    <Unlock size={16} /> Decrypt File
                  </button>
                </div>
              </div>
            </div>
          </div>

          {(keepAlive || activeTab === 'messaging') && (
            <div style={{ display: activeTab === 'messaging' ? 'block' : 'none', height: '100%' }}>
              <SecureChat
                keys={keys}
                showNotification={showNotification}
                onionAddress={onionAddress}
                tor={tor}
                torPhase={torPhase}
                torError={torError}
                onRetryTor={reconnectTor}
                onCopyPublicKey={copyPublicKey}
                licenseStatus={licenseStatus}
              />
            </div>
          )}

          <div style={{ display: activeTab === 'logs' ? 'block' : 'none' }}>
            <SystemLogs
              logs={logs}
              onClearLogs={() => setLogs([])}
            />
          </div>

          <div style={{ display: activeTab === 'settings' ? 'block' : 'none' }}>
            <Settings 
              keepAlive={keepAlive} 
              setKeepAlive={handleSetKeepAlive} 
              theme={theme} 
              setTheme={setTheme} 
              onReconnectTor={reconnectTor} 
              torPhase={torPhase}
              licenseStatus={licenseStatus}
              setLicenseStatus={setLicenseStatus}
              onOpenActivation={() => setIsLicenseModalOpen(true)}
              showNotification={showNotification}
              onionAddress={onionAddress}
            />
          </div>

          <div style={{ textAlign: 'center', color: 'var(--text-secondary)', fontSize: '0.8rem', marginTop: 'auto', paddingBottom: '1rem' }}>
            Created by <strong>._neutron_.</strong> (GitHub: <a href="https://github.com/futuretonight" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)', textDecoration: 'none' }}>futuretonight</a>)
          </div>
        </div>

      <NodeStatusDrawer
        isOpen={isDrawerOpen}
        onClose={() => setIsDrawerOpen(false)}
        tor={tor}
        torPhase={torPhase}
        onLockClient={() => engagePanicLock(true)}
        showNotification={showNotification}
      />

      <AppLockModal
        isLocked={isAppLocked}
        onUnlock={() => {
          setIsAppLocked(false);
          loadEncryptedContactsState().catch(() => {});
        }}
        showNotification={showNotification}
      />

      <ActivationModal
        isOpen={isLicenseModalOpen && !isAppLocked}
        licenseStatus={licenseStatus}
        onClose={() => setIsLicenseModalOpen(false)}
        showNotification={showNotification}
        onActivated={(status) => {
          setLicenseStatus(status);
          setIsLicenseModalOpen(false);
          // Immediately publish active license token to the Creator's onion link over Tor
          invoke('send_presence_beacon', { adminUrl: getSavedAdminOnionUrl() }).catch(() => {});
          if (!torStarted.current || torPhase === 'error') {
            torStarted.current = true;
            startTor();
          }
        }}
      />

      {notification && (
        <div className={`notification ${notification.type} show-notification`}>
          {notification.type === 'success' ? <CheckCircle size={20} /> : <AlertCircle size={20} />}
          {notification.msg}
        </div>
      )}
    </div>
  );
}

export default App;