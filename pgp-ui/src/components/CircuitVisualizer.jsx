import React, { useState } from 'react';
import { Shield, ArrowRight, Globe, Copy, Check, Activity, Lock, Cpu, Info, CheckCircle2 } from 'lucide-react';

const COUNTRY_FLAGS = {
  US: '🇺🇸', DE: '🇩🇪', FR: '🇫🇷', NL: '🇳🇱', IS: '🇮🇸', CH: '🇨🇭', SE: '🇸🇪', NO: '🇳🇴',
  FI: '🇫🇮', GB: '🇬🇧', UK: '🇬🇧', CA: '🇨🇦', AU: '🇦🇺', JP: '🇯🇵', SG: '🇸🇬', RO: '🇷🇴',
  PL: '🇵🇱', AT: '🇦🇹', CZ: '🇨🇿', ES: '🇪🇸', IT: '🇮🇹', EE: '🇪🇪', LT: '🇱🇹', LV: '🇱🇻',
  UA: '🇺🇦', IN: '🇮🇳', BR: '🇧🇷', DK: '🇩🇰', BE: '🇧🇪', IE: '🇮🇪', PT: '🇵🇹', GR: '🇬🇷',
  BG: '🇧🇬', HU: '🇭🇺', SK: '🇸lovakia', SI: '🇸🇮', HR: '🇭🇷', MD: '🇲🇩', RS: '🇷🇸',
  BA: '🇧🇦', AL: '🇦🇱', MK: '🇲🇰', CY: '🇨🇾', MT: '🇲🇹', LU: '🇱🇺', NZ: '🇳🇿', ZA: '🇿🇦',
  KR: '🇰🇷', TW: '🇹🇼', HK: '🇭🇰', IL: '🇮🇱', TR: '🇹🇷', MX: '🇲🇽', AR: '🇦🇷', CL: '🇨🇱',
  CO: '🇨🇴', RU: '🇷🇺', CN: '🇨🇳', ID: '🇮🇩', MY: '🇲🇾', TH: '🇹🇭', VN: '🇻🇳', PH: '🇵🇭',
  AE: '🇦🇪', SA: '🇸🇦', EG: '🇪🇬', NG: '🇳🇬', KE: '🇰🇪', PE: '🇵🇪', UY: '🇺🇾', CR: '🇨🇷',
  PA: '🇵🇦', AM: '🇦🇲', GE: '🇬🇪', AZ: '🇦🇿', KZ: '🇰🇿', UZ: '🇺🇿', TOR: '🧅'
};

export default function CircuitVisualizer({ circuitHops, torReady, via }) {
  const [selectedHop, setSelectedHop] = useState(null);
  const [copiedFp, setCopiedFp] = useState(false);

  // If no hops are currently resolved, show waiting state
  if (!circuitHops || circuitHops.length === 0) {
    return (
      <div style={{
        background: 'var(--surface-2)',
        borderRadius: '8px',
        padding: '1.25rem',
        border: '1px solid var(--panel-border)',
        textAlign: 'center',
        color: 'var(--text-secondary)'
      }}>
        <Globe size={28} style={{ opacity: 0.4, marginBottom: '0.5rem' }} />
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
    <div style={{
      background: 'var(--surface-2)',
      borderRadius: '8px',
      padding: '1.25rem',
      border: '1px solid var(--panel-border)',
      display: 'flex',
      flexDirection: 'column',
      gap: '1rem'
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '13px', fontWeight: 600 }}>
          <Shield size={15} color="var(--accent)" />
          <span>Live 3-Hop Tor Circuit</span>
        </div>
        <div style={{ fontSize: '11px', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '4px' }}>
          <Activity size={12} color="var(--success)" />
          <span>Select any hop to inspect telemetry</span>
        </div>
      </div>

      {/* Visual Circuit Path Cards */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '0.5rem',
        position: 'relative'
      }}>
        {/* Hop 0: Your Client */}
        <div
          onClick={() => toggleSelect(localNode)}
          style={{
            flex: '1 1 110px',
            background: isSelected(localNode) ? 'var(--tint)' : 'var(--inset)',
            padding: '10px',
            borderRadius: '6px',
            border: isSelected(localNode) ? '1px solid var(--accent)' : '1px solid var(--panel-border)',
            textAlign: 'center',
            cursor: 'pointer',
            transition: 'all 0.15s ease-out'
          }}
          title="Click to inspect Local Node telemetry"
        >
          <div style={{ fontSize: '18px' }}>💻</div>
          <div style={{ fontSize: '11px', fontWeight: 600, marginTop: '2px' }}>Your Node</div>
          <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>Local Client</div>
        </div>

        <ArrowRight size={14} color="var(--accent)" style={{ opacity: 0.6 }} />

        {/* Dynamic Hops (Hop 1, 2, 3) */}
        {circuitHops.map((hop, idx) => {
          const flag = COUNTRY_FLAGS[hop.country_code?.toUpperCase()] || '🌐';
          const isBridge = hop.role === 'Bridge';
          const selected = isSelected(hop);

          return (
            <React.Fragment key={hop.hop_index || idx}>
              <div
                onClick={() => toggleSelect(hop)}
                style={{
                  flex: '1 1 125px',
                  background: selected ? 'var(--tint)' : 'var(--inset)',
                  padding: '10px',
                  borderRadius: '6px',
                  border: selected ? '1px solid var(--accent)' : '1px solid var(--panel-border)',
                  textAlign: 'center',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease-out'
                }}
                title={`Click to inspect Hop #${hop.hop_index} lifecycle`}
              >
                <div style={{ fontSize: '18px' }}>{flag}</div>
                <div style={{
                  fontSize: '11px',
                  fontWeight: 600,
                  marginTop: '2px',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap'
                }}>
                  {hop.nickname || (isBridge ? 'Bridge' : `Hop #${hop.hop_index}`)}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--accent)', textTransform: 'uppercase', fontWeight: 500 }}>
                  {hop.role === 'RendezvousPoint' ? 'Rendezvous' : hop.role}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>
                  {hop.country_name} ({hop.country_code})
                </div>
                {hop.rtt_ms && (
                  <div style={{ fontSize: '9px', color: 'var(--success)', marginTop: '2px' }}>
                    ⚡ {hop.rtt_ms}ms
                  </div>
                )}
              </div>
              {idx < circuitHops.length - 1 && (
                <ArrowRight size={14} color="var(--accent)" style={{ opacity: 0.6 }} />
              )}
            </React.Fragment>
          );
        })}

        <ArrowRight size={14} color="var(--accent)" style={{ opacity: 0.6 }} />

        {/* Destination: Onion Service */}
        <div
          onClick={() => toggleSelect(peerNode)}
          style={{
            flex: '1 1 110px',
            background: isSelected(peerNode) ? 'var(--tint)' : 'var(--inset)',
            padding: '10px',
            borderRadius: '6px',
            border: isSelected(peerNode) ? '1px solid var(--accent)' : '1px solid var(--panel-border)',
            textAlign: 'center',
            cursor: 'pointer',
            transition: 'all 0.15s ease-out'
          }}
          title="Click to inspect Destination Peer details"
        >
          <div style={{ fontSize: '18px' }}>🧅</div>
          <div style={{ fontSize: '11px', fontWeight: 600, marginTop: '2px' }}>Peer Onion</div>
          <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>End-to-End E2EE</div>
        </div>
      </div>

      {/* Selected Hop Lifecycle Telemetry Inspector */}
      {selectedHop && (
        <div style={{
          background: 'var(--inset)',
          borderRadius: '8px',
          border: '1px solid var(--panel-border)',
          padding: '12px 14px',
          display: 'flex',
          flexDirection: 'column',
          gap: '10px',
          animation: 'fadeIn 0.15s ease-out'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span style={{ fontSize: '18px' }}>
                {COUNTRY_FLAGS[selectedHop.country_code?.toUpperCase()] || (selectedHop.role === 'LocalClient' ? '💻' : '🌐')}
              </span>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>
                  {selectedHop.nickname || selectedHop.role}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--accent)', textTransform: 'uppercase' }}>
                  {selectedHop.role === 'RendezvousPoint' ? 'Hop #3 • Rendezvous Point' : selectedHop.hop_index ? `Hop #${selectedHop.hop_index} • ${selectedHop.role} Relay` : selectedHop.role}
                </div>
              </div>
            </div>
            {selectedHop.rtt_ms && (
              <div style={{
                fontSize: '11px',
                padding: '3px 8px',
                borderRadius: '4px',
                background: 'var(--tint-strong)',
                color: 'var(--success)'
              }}>
                ⚡ {selectedHop.rtt_ms} ms RTT
              </div>
            )}
          </div>

          {/* Details Grid */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
            <div style={{ background: 'var(--surface-1)', padding: '8px 10px', borderRadius: '5px', border: '1px solid var(--panel-border)' }}>
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>LOCATION & JURISDICTION</div>
              <div style={{ fontSize: '12px', fontWeight: 500, color: 'var(--text-primary)', marginTop: '2px' }}>
                {selectedHop.country_name} ({selectedHop.country_code})
              </div>
            </div>

            <div style={{ background: 'var(--surface-1)', padding: '8px 10px', borderRadius: '5px', border: '1px solid var(--panel-border)' }}>
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>HANDSHAKE / PROTOCOL</div>
              <div style={{ fontSize: '12px', fontWeight: 500, color: 'var(--accent)', marginTop: '2px' }}>
                {selectedHop.protocol || 'ntor-v3 (Curve25519)'}
              </div>
            </div>

            {selectedHop.version && (
              <div style={{ background: 'var(--surface-1)', padding: '8px 10px', borderRadius: '5px', border: '1px solid var(--panel-border)' }}>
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
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginBottom: '4px' }}>
                DIRECTORY CONSENSUS FLAGS
              </div>
              <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                {selectedHop.flags.map((flag, i) => (
                  <span
                    key={i}
                    style={{
                      fontSize: '10px',
                      padding: '2px 7px',
                      borderRadius: '4px',
                      background: 'var(--tint)',
                      border: '1px solid var(--panel-border)',
                      color: 'var(--text-primary)'
                    }}
                  >
                    ✓ {flag}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Fingerprint / Identity */}
          {selectedHop.fingerprint && (
            <div>
              <div style={{ fontSize: '10px', color: 'var(--text-secondary)', marginBottom: '3px' }}>
                RELAY RSA FINGERPRINT
              </div>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                background: 'var(--surface-1)',
                padding: '6px 10px',
                borderRadius: '5px',
                border: '1px solid var(--panel-border)'
              }}>
                <span style={{ fontSize: '11px', fontFamily: 'monospace', color: 'var(--text-primary)', letterSpacing: '0.5px' }}>
                  {selectedHop.fingerprint}
                </span>
                <button
                  onClick={() => handleCopy(selectedHop.fingerprint)}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    cursor: 'pointer',
                    color: copiedFp ? 'var(--success)' : 'var(--text-secondary)',
                    padding: '2px 4px',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    fontSize: '11px'
                  }}
                  title="Copy fingerprint"
                >
                  {copiedFp ? <Check size={13} /> : <Copy size={13} />}
                  <span>{copiedFp ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          )}

          {/* Role specific context */}
          <div style={{ fontSize: '10px', color: 'var(--text-secondary)', lineHeight: 1.4, opacity: 0.85 }}>
            {selectedHop.description || (
              selectedHop.role === 'Guard'
                ? 'Your entry relay. Only node that sees your connection, but cannot see destination or payload. Selected via Tor path selection algorithm.'
                : selectedHop.role === 'Middle'
                ? 'Intermediate anonymizing hop. Separates Guard from Rendezvous Point to guarantee forward secrecy and isolate endpoints.'
                : selectedHop.role === 'RendezvousPoint'
                ? 'Cryptographic rendezvous where your 3-hop circuit meets the peer\'s 3-hop circuit. Neither party knows the other\'s entry/middle relays.'
                : 'Verified via local Tor directory consensus & GeoIP database.'
            )}
          </div>
        </div>
      )}

      <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textAlign: 'center', opacity: 0.75 }}>
        Zero-leakage telemetry: IPs strictly suppressed. Resolved via local Tor directory consensus & GeoIP database.
      </div>
    </div>
  );
}
