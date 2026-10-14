import React, { useState } from 'react';
import { Shield, ArrowRight, Globe, Copy, Check, Activity, Lock, Cpu, Info, CheckCircle2, Laptop, Server } from 'lucide-react';
import './Glassmorphism.css';

export default function CircuitVisualizer({ circuitHops, torReady, via }) {
  const [selectedHop, setSelectedHop] = useState(null);
  const [copiedFp, setCopiedFp] = useState(false);

  // If no hops are currently resolved, show waiting state
  if (!circuitHops || circuitHops.length === 0) {
    return (
      <div className="glass-card-section" style={{ textAlign: 'center', color: 'var(--text-secondary)', padding: '2rem' }}>
        <Globe size={32} style={{ opacity: 0.4, margin: '0 auto 0.5rem auto' }} />
        <p style={{ fontSize: '13px', margin: 0 }}>
          {torReady ? 'Resolving active circuit path from consensus...' : 'Waiting for Tor to build circuit hops...'}
        </p>
      </div>
    );
  }

  const handleCopy = (text) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedFp(true);
    setTimeout(() => setCopiedFp(false), 2000);
  };

  const localNode = {
    role: 'LocalClient',
    nickname: 'Local Hermes Node',
    country_name: 'Local Host',
    country_code: 'LOCAL',
    protocol: 'MaskedMemory + ZeroizeOnDrop',
    flags: ['Local', 'Anti-Forensics', 'Air-Gapped RAM'],
    description: 'Your local workstation. Sensitive private keys and buffers are memory-masked with XOR pads.'
  };

  const peerNode = {
    role: 'PeerOnion',
    nickname: 'Destination Peer',
    country_name: 'Tor Hidden Service',
    country_code: 'TOR',
    protocol: 'End-to-End E2EE Payload',
    flags: ['Onion v3', 'E2EE', 'Zero-Knowledge RP'],
    description: 'Remote Hermes onion service. Meets at the Rendezvous Point over a reciprocal 3-hop circuit (6 hops total).'
  };

  const isSelected = (hop) => {
    if (!selectedHop) return false;
    if (hop.role === 'LocalClient' && selectedHop.role === 'LocalClient') return true;
    if (hop.role === 'PeerOnion' && selectedHop.role === 'PeerOnion') return true;
    return selectedHop.hop_index === hop.hop_index && selectedHop.fingerprint === hop.fingerprint;
  };

  const toggleSelect = (hop) => {
    if (isSelected(hop)) {
      setSelectedHop(null);
    } else {
      setSelectedHop(hop);
    }
  };

  return (
    <div className="glass-card-section">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', fontWeight: 600 }}>
          <Shield size={16} color="var(--accent-ink, #38d6ac)" />
          <span>Live 3-Hop Tor Circuit</span>
        </div>
        <div style={{ fontSize: '11px', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '5px' }}>
          <Activity size={12} color="var(--success, #2fb27f)" />
          <span>Select any hop to inspect telemetry</span>
        </div>
      </div>

      {/* Visual Circuit Path Cards */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '0.6rem',
        position: 'relative'
      }}>
        {/* Hop 0: Your Client */}
        <div
          onClick={() => toggleSelect(localNode)}
          className={`glass-chip ${isSelected(localNode) ? 'selected' : ''}`}
          style={{
            flex: '1 1 110px',
            textAlign: 'center',
          }}
          title="Click to inspect Local Node telemetry"
        >
          <div style={{ display: 'flex', justifyContent: 'center', minHeight: '22px', alignItems: 'center' }}>
            <Laptop size={18} color="var(--accent-ink, #38d6ac)" />
          </div>
          <div style={{ fontSize: '11px', fontWeight: 600, marginTop: '4px' }}>Your Node</div>
          <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>Local Client</div>
        </div>

        <ArrowRight size={14} color="var(--accent-ink, #38d6ac)" style={{ opacity: 0.5 }} />

        {/* Dynamic Hops (Hop 1, 2, 3) */}
        {circuitHops.map((hop, idx) => {
          const isBridge = hop.role === 'Bridge';
          const selected = isSelected(hop);

          return (
            <React.Fragment key={hop.hop_index || idx}>
              <div
                onClick={() => toggleSelect(hop)}
                className={`glass-chip ${selected ? 'selected' : ''}`}
                style={{
                  flex: '1 1 125px',
                  textAlign: 'center',
                }}
                title={`Click to inspect Hop #${hop.hop_index} lifecycle`}
              >
                <div style={{ display: 'flex', justifyContent: 'center', minHeight: '22px', alignItems: 'center' }}>
                  {isBridge ? (
                    <Globe size={18} color="var(--accent-ink, #38d6ac)" />
                  ) : (
                    <span className="country-code-badge">{hop.country_code || 'TOR'}</span>
                  )}
                </div>
                <div style={{
                  fontSize: '11px',
                  fontWeight: 600,
                  marginTop: '4px',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap'
                }}>
                  {hop.nickname || (isBridge ? 'Bridge' : `Hop #${hop.hop_index}`)}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--accent-ink, #38d6ac)', textTransform: 'uppercase', fontWeight: 600 }}>
                  {hop.role === 'RendezvousPoint' ? 'Rendezvous' : hop.role}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>
                  {hop.country_name}
                </div>
                {hop.rtt_ms && (
                  <div style={{ fontSize: '9px', color: 'var(--success, #2fb27f)', marginTop: '2px', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '3px' }}>
                    <Activity size={9} />
                    <span>{hop.rtt_ms}ms</span>
                  </div>
                )}
              </div>
              {idx < circuitHops.length - 1 && (
                <ArrowRight size={14} color="var(--accent-ink, #38d6ac)" style={{ opacity: 0.5 }} />
              )}
            </React.Fragment>
          );
        })}

        <ArrowRight size={14} color="var(--accent-ink, #38d6ac)" style={{ opacity: 0.5 }} />

        {/* Destination: Onion Service */}
        <div
          onClick={() => toggleSelect(peerNode)}
          className={`glass-chip ${isSelected(peerNode) ? 'selected' : ''}`}
          style={{
            flex: '1 1 110px',
            textAlign: 'center',
          }}
          title="Click to inspect Destination Peer details"
        >
          <div style={{ display: 'flex', justifyContent: 'center', minHeight: '22px', alignItems: 'center' }}>
            <Globe size={18} color="var(--accent-ink, #38d6ac)" />
          </div>
          <div style={{ fontSize: '11px', fontWeight: 600, marginTop: '4px' }}>Peer Onion</div>
          <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>End-to-End E2EE</div>
        </div>
      </div>

      {/* Selected Hop Lifecycle Telemetry Inspector */}
      {selectedHop && (
        <div className="glass-chip" style={{
          padding: '14px 16px',
          display: 'flex',
          flexDirection: 'column',
          gap: '10px',
          cursor: 'default'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              {selectedHop.role === 'LocalClient' ? (
                <Laptop size={20} color="var(--accent-ink, #38d6ac)" />
              ) : (
                <span className="country-code-badge">{selectedHop.country_code || 'TOR'}</span>
              )}
              <div>
                <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>
                  {selectedHop.nickname || selectedHop.role}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--accent-ink, #38d6ac)', textTransform: 'uppercase', fontWeight: 600 }}>
                  {selectedHop.role === 'RendezvousPoint' ? 'Hop #3 • Rendezvous Point' : selectedHop.hop_index ? `Hop #${selectedHop.hop_index} • ${selectedHop.role} Relay` : selectedHop.role}
                </div>
              </div>
            </div>
            {selectedHop.rtt_ms && (
              <div style={{
                fontSize: '11px',
                padding: '3px 8px',
                borderRadius: '5px',
                background: 'rgba(47, 178, 127, 0.15)',
                border: '1px solid rgba(47, 178, 127, 0.3)',
                color: 'var(--success, #2fb27f)',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
                fontWeight: 600
              }}>
                <Activity size={11} />
                <span>{selectedHop.rtt_ms} ms RTT</span>
              </div>
            )}
          </div>

          {/* Details Grid */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
            <div style={{ background: 'rgba(255, 255, 255, 0.03)', padding: '8px 10px', borderRadius: '6px', border: '1px solid rgba(255, 255, 255, 0.06)' }}>
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>LOCATION & JURISDICTION</div>
              <div style={{ fontSize: '12px', fontWeight: 500, color: 'var(--text-primary)', marginTop: '2px' }}>
                {selectedHop.country_name} ({selectedHop.country_code})
              </div>
            </div>

            <div style={{ background: 'rgba(255, 255, 255, 0.03)', padding: '8px 10px', borderRadius: '6px', border: '1px solid rgba(255, 255, 255, 0.06)' }}>
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>HANDSHAKE / PROTOCOL</div>
              <div style={{ fontSize: '12px', fontWeight: 500, color: 'var(--accent-ink, #38d6ac)', marginTop: '2px' }}>
                {selectedHop.protocol || 'ntor-v3 (Curve25519)'}
              </div>
            </div>

            {selectedHop.version && (
              <div style={{ background: 'rgba(255, 255, 255, 0.03)', padding: '8px 10px', borderRadius: '6px', border: '1px solid rgba(255, 255, 255, 0.06)' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>SOFTWARE VERSION</div>
                <div style={{ fontSize: '12px', fontWeight: 500, color: 'var(--text-primary)', marginTop: '2px' }}>
                  {selectedHop.version}
                </div>
              </div>
            )}
          </div>

          {/* Consensus Flags */}
          {selectedHop.flags && selectedHop.flags.length > 0 && (
            <div>
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginBottom: '5px' }}>
                DIRECTORY CONSENSUS FLAGS
              </div>
              <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                {selectedHop.flags.map((flag, i) => (
                  <span
                    key={i}
                    style={{
                      fontSize: '10px',
                      padding: '2px 8px',
                      borderRadius: '4px',
                      background: 'rgba(255, 255, 255, 0.05)',
                      border: '1px solid rgba(255, 255, 255, 0.08)',
                      color: 'var(--text-primary)',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}
                  >
                    <CheckCircle2 size={10} color="var(--accent-ink, #38d6ac)" />
                    <span>{flag}</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Fingerprint / Identity */}
          {selectedHop.fingerprint && (
            <div>
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginBottom: '4px' }}>
                RELAY RSA FINGERPRINT
              </div>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                background: 'rgba(255, 255, 255, 0.03)',
                padding: '6px 10px',
                borderRadius: '6px',
                border: '1px solid rgba(255, 255, 255, 0.06)'
              }}>
                <span style={{ fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', letterSpacing: '0.5px' }}>
                  {selectedHop.fingerprint}
                </span>
                <button
                  onClick={() => handleCopy(selectedHop.fingerprint)}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: 'var(--text-secondary)',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    fontSize: '11px',
                    padding: '2px 6px',
                    borderRadius: '4px'
                  }}
                  title="Copy relay fingerprint"
                >
                  {copiedFp ? <Check size={12} color="var(--success, #2fb27f)" /> : <Copy size={12} />}
                  <span>{copiedFp ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          )}

          {/* Description */}
          {selectedHop.description && (
            <div style={{ fontSize: '11px', color: 'var(--text-secondary)', lineHeight: 1.4, marginTop: '2px' }}>
              {selectedHop.description}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
