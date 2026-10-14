import React, { useState } from 'react';
import { X, Shield, Cpu, RefreshCw, Lock, Radio, Server, CheckCircle2, ArrowUpRight, ArrowDownLeft, Activity } from 'lucide-react';
import CircuitVisualizer from './CircuitVisualizer';
import { invoke } from '@tauri-apps/api/core';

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
    <div style={{
      position: 'fixed',
      inset: 0,
      backgroundColor: 'rgba(0, 0, 0, 0.7)',
      backdropFilter: 'blur(4px)',
      zIndex: 1000,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      animation: 'fadeIn 0.2s ease-out'
    }}>
      <div style={{
        background: 'var(--surface-1)',
        border: '1px solid var(--panel-border)',
        borderRadius: '12px',
        width: '90%',
        maxWidth: '720px',
        maxHeight: '85vh',
        overflowY: 'auto',
        boxShadow: '0 20px 40px rgba(0, 0, 0, 0.5)',
        display: 'flex',
        flexDirection: 'column'
      }}>
        {/* Drawer Header */}
        <div style={{
          padding: '1.25rem 1.5rem',
          borderBottom: '1px solid var(--panel-border)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          background: 'var(--inset)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Server size={18} color="var(--accent)" />
            <span style={{ fontSize: '16px', fontWeight: 600 }}>Hermes Node Status & Network Telemetry</span>
          </div>
          <button
            onClick={onClose}
            style={{
              background: 'transparent',
              border: 'none',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
              padding: '4px'
            }}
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
          <div style={{
            background: 'var(--surface-2)',
            borderRadius: '8px',
            padding: '1.25rem',
            border: '1px solid var(--panel-border)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.75rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '13px', fontWeight: 600 }}>
                <Activity size={15} color="var(--accent)" />
                <span>Session Data Transfer & Tor Bandwidth</span>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                Total: {formatBytes((tor?.bytes_sent || 0) + (tor?.bytes_recv || 0))}
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '0.75rem' }}>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px', color: 'var(--text-secondary)' }}>
                  <ArrowUpRight size={12} color="var(--accent)" />
                  <span>UPLOADED (SENT)</span>
                </div>
                <div style={{ fontSize: '15px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '3px' }}>
                  {formatBytes(tor?.bytes_sent || 0)}
                </div>
                <div style={{ fontSize: '9px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Over 3-hop Tor stream
                </div>
              </div>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px', color: 'var(--success)' }}>
                  <ArrowDownLeft size={12} color="var(--success)" />
                  <span>DOWNLOADED (RECV)</span>
                </div>
                <div style={{ fontSize: '15px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '3px' }}>
                  {formatBytes(tor?.bytes_recv || 0)}
                </div>
                <div style={{ fontSize: '9px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  From hidden service stream
                </div>
              </div>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>PEER LATENCY (RTT)</div>
                <div style={{ fontSize: '15px', fontWeight: 600, color: 'var(--success)', marginTop: '3px' }}>
                  {tor?.peer_rtt_ms ? `${tor.peer_rtt_ms} ms` : 'Standby'}
                </div>
                <div style={{ fontSize: '9px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Rendezvous ping round-trip
                </div>
              </div>
            </div>
          </div>

          {/* Section 3: Kernel Memory Armor & Anti-Forensics */}
          <div style={{
            background: 'var(--surface-2)',
            borderRadius: '8px',
            padding: '1.25rem',
            border: '1px solid var(--panel-border)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.75rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '13px', fontWeight: 600 }}>
              <Cpu size={15} color="var(--accent)" />
              <span>Kernel Memory Armor & Anti-Forensics</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.75rem' }}>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--success)' }}>
                  <CheckCircle2 size={13} /> MaskedMemory XOR Pad
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Sensitive keys randomized in RAM to prevent memory dump extraction.
                </div>
              </div>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--success)' }}>
                  <CheckCircle2 size={13} /> ZeroizeOnDrop Active
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Cryptographic buffers wiped with zeros immediately upon deallocation.
                </div>
              </div>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--success)' }}>
                  <CheckCircle2 size={13} /> Process Anti-Debugger
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Remote debugger detection armed (exits on attached tracer).
                </div>
              </div>
            </div>
          </div>

          {/* Section 4: Tor Network Telemetry */}
          <div style={{
            background: 'var(--surface-2)',
            borderRadius: '8px',
            padding: '1.25rem',
            border: '1px solid var(--panel-border)',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.75rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '13px', fontWeight: 600 }}>
              <Radio size={15} color="var(--accent)" />
              <span>Tor Network & Transport Telemetry</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '0.75rem' }}>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>CONSENSUS RELAYS</div>
                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '2px' }}>
                  {tor?.relays ? `${tor.relays.toLocaleString()} verified` : 'Downloading...'}
                </div>
              </div>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>TRANSPORT</div>
                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--accent)', marginTop: '2px' }}>
                  {tor?.via || 'Direct'}
                </div>
              </div>
              <div style={{ background: 'var(--inset)', padding: '10px', borderRadius: '6px', border: '1px solid var(--panel-border)' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>ONION STATUS</div>
                <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--success)', marginTop: '2px' }}>
                  {tor?.onion || 'Starting'}
                </div>
              </div>
            </div>
          </div>

          {/* Section 5: Quick Actions */}
          <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
            <button
              onClick={handleFreshStart}
              disabled={rebuilding}
              style={{
                flex: 1,
                padding: '10px 16px',
                background: 'var(--tint-strong)',
                color: 'var(--text-primary)',
                border: '1px solid var(--panel-border)',
                borderRadius: '6px',
                fontSize: '13px',
                cursor: rebuilding ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '8px'
              }}
            >
              <RefreshCw size={14} className={rebuilding ? 'spin' : ''} />
              <span>{rebuilding ? 'Rebuilding Circuits...' : 'Fresh Start (Rebuild Circuits)'}</span>
            </button>
            <button
              onClick={() => {
                onClose();
                onLockClient();
              }}
              style={{
                padding: '10px 16px',
                background: 'var(--error-wash)',
                color: 'var(--error)',
                border: '1px solid var(--error-line)',
                borderRadius: '6px',
                fontSize: '13px',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '6px'
              }}
            >
              <Lock size={14} />
              <span>Lock Client Now</span>
            </button>
          </div>

        </div>
      </div>
    </div>
  );
}
