import React, { useState } from 'react';
import { X, Shield, Cpu, RefreshCw, Lock, Radio, Server, CheckCircle2, ArrowUpRight, ArrowDownLeft, Activity } from 'lucide-react';
import CircuitVisualizer from './CircuitVisualizer';
import ClickSpark from './ClickSpark';
import { invoke } from '@tauri-apps/api/core';
import './Glassmorphism.css';

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

export default function NodeStatusDrawer({ isOpen, onClose, tor, torPhase, onLockClient, showNotification }) {
  const [rebuilding, setRebuilding] = useState(false);

  if (!isOpen) return null;

  const handleFreshStart = async () => {
    setRebuilding(true);
    try {
      showNotification('Rebuilding Tor circuits from clean consensus state...', 'info');
      await invoke('fresh_start_tor');
      showNotification('Circuits rebuild initiated successfully.', 'success');
    } catch (e) {
      showNotification(`Failed to rebuild circuits: ${e}`, 'error');
    } finally {
      setRebuilding(false);
    }
  };

  const torReady = torPhase === 'online' && !!tor?.ready;

  return (
    <div className="glass-modal-overlay" onClick={onClose}>
      <div className="glass-modal-window" onClick={e => e.stopPropagation()}>
        
        {/* Drawer Header */}
        <div className="glass-modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Server size={18} color="var(--accent-ink, #38d6ac)" />
            <span style={{ fontSize: '15px', fontWeight: 600, letterSpacing: '-0.01em', color: 'var(--text-primary)' }}>
              Hermes Node Status & Network Telemetry
            </span>
          </div>
          <button
            onClick={onClose}
            style={{
              background: 'transparent',
              border: 'none',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
              padding: '6px',
              borderRadius: '6px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              transition: 'all 0.15s ease'
            }}
            title="Close telemetry inspector"
          >
            <X size={18} />
          </button>
        </div>

        {/* Drawer Body */}
        <div style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          
          {/* Section 1: Live 3-Hop Circuit Visualizer */}
          <CircuitVisualizer
            circuitHops={tor?.circuit_hops}
            torReady={torReady}
            via={tor?.via}
          />

          {/* Section 2: Session Data Transfer & Tor Bandwidth */}
          <div className="glass-card-section">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', fontWeight: 600 }}>
                <Activity size={15} color="var(--accent-ink, #38d6ac)" />
                <span>Session Data Transfer & Tor Bandwidth</span>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                Total: {formatBytes((tor?.bytes_sent || 0) + (tor?.bytes_recv || 0))}
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '0.75rem' }}>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '5px', fontSize: '10px', color: 'var(--text-secondary)' }}>
                  <ArrowUpRight size={13} color="var(--accent-ink, #38d6ac)" />
                  <span>UPLOADED (SENT)</span>
                </div>
                <div style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                  {formatBytes(tor?.bytes_sent || 0)}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Over 3-hop Tor stream
                </div>
              </div>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '5px', fontSize: '10px', color: 'var(--success, #2fb27f)' }}>
                  <ArrowDownLeft size={13} color="var(--success, #2fb27f)" />
                  <span>DOWNLOADED (RECV)</span>
                </div>
                <div style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                  {formatBytes(tor?.bytes_recv || 0)}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  From hidden service stream
                </div>
              </div>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>PEER LATENCY (RTT)</div>
                <div style={{ fontSize: '16px', fontWeight: 700, color: 'var(--success, #2fb27f)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                  {tor?.peer_rtt_ms ? `${tor.peer_rtt_ms} ms` : 'Standby'}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Rendezvous ping round-trip
                </div>
              </div>
            </div>
          </div>

          {/* Section 3: Process Memory Guard & Anti-Forensics */}
          <div className="glass-card-section">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', fontWeight: 600 }}>
              <Cpu size={15} color="var(--accent-ink, #38d6ac)" />
              <span>Process Memory Guard & Anti-Forensics</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.75rem' }}>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--success, #2fb27f)', fontWeight: 600 }}>
                  <CheckCircle2 size={13} /> MaskedMemory XOR Pad
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '3px', lineHeight: 1.4 }}>
                  Sensitive keys randomized in RAM to prevent memory dump extraction.
                </div>
              </div>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--success, #2fb27f)', fontWeight: 600 }}>
                  <CheckCircle2 size={13} /> ZeroizeOnDrop Active
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '3px', lineHeight: 1.4 }}>
                  Cryptographic buffers wiped with zeros immediately upon deallocation.
                </div>
              </div>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--success, #2fb27f)', fontWeight: 600 }}>
                  <CheckCircle2 size={13} /> Process Anti-Debugger
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '3px', lineHeight: 1.4 }}>
                  Remote debugger detection armed (terminates immediately on tracer).
                </div>
              </div>
            </div>
          </div>

          {/* Section 4: Tor Network Telemetry */}
          <div className="glass-card-section">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', fontWeight: 600 }}>
              <Radio size={15} color="var(--accent-ink, #38d6ac)" />
              <span>Tor Network & Transport Telemetry</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '0.75rem' }}>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>CONSENSUS RELAYS</div>
                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                  {tor?.relays ? `${tor.relays.toLocaleString()} verified` : 'Downloading...'}
                </div>
              </div>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>TRANSPORT</div>
                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--accent-ink, #38d6ac)', marginTop: '4px' }}>
                  {tor?.via || 'Direct'}
                </div>
              </div>
              <div className="glass-chip" style={{ cursor: 'default' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>ONION STATUS</div>
                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--success, #2fb27f)', marginTop: '4px' }}>
                  {tor?.onion || 'Starting'}
                </div>
              </div>
            </div>
          </div>

          {/* Section 5: Quick Actions */}
          <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
            <ClickSpark sparkColor="var(--accent-ink, #38d6ac)" sparkCount={10} style={{ flex: 1 }}>
              <button
                onClick={handleFreshStart}
                disabled={rebuilding}
                style={{
                  width: '100%',
                  padding: '11px 18px',
                  background: 'rgba(255, 255, 255, 0.05)',
                  color: 'var(--text-primary)',
                  border: '1px solid rgba(255, 255, 255, 0.12)',
                  borderRadius: '8px',
                  fontSize: '13px',
                  fontWeight: 500,
                  cursor: rebuilding ? 'not-allowed' : 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '8px',
                  transition: 'all 0.2s ease',
                  boxShadow: 'inset 0 1px 0 rgba(255, 255, 255, 0.1)'
                }}
              >
                <RefreshCw size={14} className={rebuilding ? 'spin' : ''} />
                <span>{rebuilding ? 'Rebuilding Circuits...' : 'Fresh Start (Rebuild Circuits)'}</span>
              </button>
            </ClickSpark>
            
            <ClickSpark sparkColor="#ff5a5f" sparkCount={10}>
              <button
                onClick={() => {
                  onClose();
                  onLockClient();
                }}
                style={{
                  padding: '11px 18px',
                  background: 'rgba(239, 68, 68, 0.15)',
                  color: '#ff5a5f',
                  border: '1px solid rgba(239, 68, 68, 0.35)',
                  borderRadius: '8px',
                  fontSize: '13px',
                  fontWeight: 500,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '7px',
                  transition: 'all 0.2s ease',
                  boxShadow: 'inset 0 1px 0 rgba(255, 255, 255, 0.1)'
                }}
              >
                <Lock size={14} />
                <span>Lock Client Now</span>
              </button>
            </ClickSpark>
          </div>

        </div>
      </div>
    </div>
  );
}
