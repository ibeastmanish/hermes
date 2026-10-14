import React, { useState } from 'react';
import { 
  Zap, 
  MessageSquare, 
  UserPlus, 
  Image as ImageIcon, 
  Lock, 
  Radio, 
  CheckCircle, 
  X, 
  ShieldAlert, 
  RefreshCw 
} from 'lucide-react';
import { 
  triggerSimIncomingMessage, 
  triggerSimConnectionRequest, 
  triggerSimBootstrapStep, 
  simState 
} from '../mockTauri';
import './SimControlPanel.css';

const SAMPLE_MESSAGES = [
  "Cipher sequence verified: 4096-bit RSA keys authenticated via Tor hidden service.",
  "Payload padded to 16 KB discrete quantum bucket to prevent guard traffic analysis.",
  "Decentralized mesh rendezvous point confirmed. E2EE channel active.",
  "Secure handshake acknowledged. PGP signature valid and unforgeable."
];

export default function SimControlPanel({ onTriggerLock, showNotification }) {
  const [isOpen, setIsOpen] = useState(true);
  const [torPercent, setTorPercent] = useState(100);

  const handleSendSimMessage = async () => {
    const text = SAMPLE_MESSAGES[Math.floor(Math.random() * SAMPLE_MESSAGES.length)];
    await triggerSimIncomingMessage({ text, isUnknown: false });
    if (showNotification) showNotification('Simulated incoming message received.', 'info');
  };

  const handleSendSimConnectionReq = async () => {
    await triggerSimConnectionRequest();
    if (showNotification) showNotification('Simulated incoming connection request triggered.', 'info');
  };

  const handleSendSimImage = async () => {
    // 1x1 green dot PNG base64 for test
    const testImg = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkWPjfDwAExwHCb0eCPAAAAABJRU5ErkJggg==';
    await triggerSimIncomingMessage({ media: testImg, isUnknown: false });
    if (showNotification) showNotification('Simulated media attachment received.', 'info');
  };

  const handleTorSlider = async (e) => {
    const val = parseInt(e.target.value, 10);
    setTorPercent(val);
    await triggerSimBootstrapStep(val);
  };

  return (
    <div className="sim-panel-dock">
      {isOpen ? (
        <div className="sim-card">
          <div className="sim-card-header">
            <div className="sim-title">
              <Zap size={14} />
              <span>Sim Control Panel</span>
            </div>
            <button className="sim-close-btn" onClick={() => setIsOpen(false)} title="Minimize Dock">
              <X size={14} />
            </button>
          </div>

          <div className="sim-card-body">
            <div className="sim-section">
              <div className="sim-section-label">Simulate Tor Events</div>
              <div className="sim-actions-grid">
                <button className="sim-action-btn" onClick={handleSendSimMessage} title="Simulate incoming encrypted message">
                  <MessageSquare size={13} color="var(--accent)" />
                  <span>Incoming Msg</span>
                </button>
                <button className="sim-action-btn" onClick={handleSendSimConnectionReq} title="Simulate incoming connection request from unknown peer">
                  <UserPlus size={13} color="var(--accent)" />
                  <span>Connect Req</span>
                </button>
                <button className="sim-action-btn" onClick={handleSendSimImage} title="Simulate incoming image">
                  <ImageIcon size={13} color="var(--accent)" />
                  <span>Send Image</span>
                </button>
                <button className="sim-action-btn" onClick={() => onTriggerLock && onTriggerLock(true)} title="Simulate app lock screen">
                  <Lock size={13} color="var(--accent)" />
                  <span>Lock Screen</span>
                </button>
              </div>
            </div>

            <div className="sim-section">
              <div className="sim-section-label">Tor Bootstrap ({torPercent}%)</div>
              <div className="sim-slider-wrap">
                <input 
                  type="range" 
                  min="0" 
                  max="100" 
                  value={torPercent} 
                  onChange={handleTorSlider} 
                  className="sim-slider" 
                />
                <span className="sim-badge-val">{torPercent}%</span>
              </div>
            </div>

            <div className="sim-section">
              <div className="sim-section-label">Quick Actions</div>
              <div className="sim-actions-grid">
                <button 
                  className="sim-action-btn full-width" 
                  onClick={() => {
                    localStorage.removeItem('hermes_blocked_peers');
                    if (showNotification) showNotification('Blocked peers cleared from simulator.', 'success');
                  }}
                >
                  <RefreshCw size={12} />
                  <span>Clear Blocked Peers</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <button className="sim-toggle-btn" onClick={() => setIsOpen(true)}>
          <Zap size={14} />
          <span>Sim Controls</span>
        </button>
      )}
    </div>
  );
}
