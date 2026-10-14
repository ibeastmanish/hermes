import React, { useState } from 'react';
import { Shield, Server, ArrowRight, Eye, EyeOff, Globe } from 'lucide-react';

const COUNTRY_FLAGS = {
  US: '🇺🇸', DE: '🇩🇪', FR: '🇫🇷', NL: '🇳🇱', IS: '🇮🇸', CH: '🇨🇭', SE: '🇸🇪', NO: '🇳🇴',
  FI: '🇫🇮', GB: '🇬🇧', UK: '🇬🇧', CA: '🇨🇦', AU: '🇦🇺', JP: '🇯🇵', SG: '🇸🇬', RO: '🇷🇴',
  PL: '🇵🇱', AT: '🇦🇹', CZ: '🇨🇿', ES: '🇪🇸', IT: '🇮🇹', EE: '🇪🇪', LT: '🇱🇹', LV: '🇱🇻',
  UA: '🇺🇦', IN: '🇮🇳', BR: '🇧🇷', TOR: '🧅'
};

export default function CircuitVisualizer({ circuitHops, torReady, via }) {
  const [showIps, setShowIps] = useState(false);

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
        <button
          onClick={() => setShowIps(!showIps)}
          style={{
            background: 'transparent',
            border: 'none',
            color: 'var(--text-secondary)',
            cursor: 'pointer',
            fontSize: '11px',
            display: 'flex',
            alignItems: 'center',
            gap: '4px'
          }}
          title={showIps ? 'Hide IP prefixes for privacy' : 'Show IP prefixes'}
        >
          {showIps ? <EyeOff size={13} /> : <Eye size={13} />}
          <span>{showIps ? 'Hide IPs' : 'Reveal IPs'}</span>
        </button>
      </div>

      {/* Visual Circuit Path */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '0.5rem',
        position: 'relative'
      }}>
        {/* Hop 0: Your Client */}
        <div style={{
          flex: '1 1 120px',
          background: 'var(--inset)',
          padding: '10px',
          borderRadius: '6px',
          border: '1px solid var(--panel-border)',
          textAlign: 'center'
        }}>
          <div style={{ fontSize: '16px' }}>💻</div>
          <div style={{ fontSize: '11px', fontWeight: 600, marginTop: '2px' }}>Your Node</div>
          <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>Local Client</div>
        </div>

        <ArrowRight size={14} color="var(--accent)" style={{ opacity: 0.6 }} />

        {/* Dynamic Hops (Hop 1, 2, 3) */}
        {circuitHops.map((hop, idx) => {
          const flag = COUNTRY_FLAGS[hop.country_code?.toUpperCase()] || '🌐';
          const isBridge = hop.role === 'Bridge';

          return (
            <React.Fragment key={hop.hop_index || idx}>
              <div style={{
                flex: '1 1 140px',
                background: 'var(--inset)',
                padding: '10px',
                borderRadius: '6px',
                border: '1px solid var(--panel-border)',
                textAlign: 'center'
              }}>
                <div style={{ fontSize: '16px' }}>{flag}</div>
                <div style={{ fontSize: '11px', fontWeight: 600, marginTop: '2px', wordBreak: 'break-word' }}>
                  {hop.nickname || (isBridge ? 'Bridge' : `Hop #${hop.hop_index}`)}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--accent)', textTransform: 'uppercase' }}>
                  {hop.role === 'RendezvousPoint' ? 'Rendezvous' : hop.role}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>
                  {hop.country_name} ({hop.country_code})
                </div>
                {showIps && hop.ip_redacted && (
                  <div style={{ fontSize: '9px', fontFamily: 'monospace', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    {hop.ip_redacted}
                  </div>
                )}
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
        <div style={{
          flex: '1 1 120px',
          background: 'var(--inset)',
          padding: '10px',
          borderRadius: '6px',
          border: '1px solid var(--panel-border)',
          textAlign: 'center'
        }}>
          <div style={{ fontSize: '16px' }}>🧅</div>
          <div style={{ fontSize: '11px', fontWeight: 600, marginTop: '2px' }}>Peer Onion</div>
          <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>End-to-End E2EE</div>
        </div>
      </div>

      <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textAlign: 'center', opacity: 0.8 }}>
        Verified via local Tor directory consensus & GeoIP database (zero remote requests).
      </div>
    </div>
  );
}
