import React, { useState } from 'react'

export default function Hero() {
  const [copied, setCopied] = useState(false)
  const canonicalId = "hermes:aljgxtqk-xaxoyczz-qjsje5uv-kve7fbnd-p7gf6yjd-mgtrdzie-lemuqwgm-ibelgpka-oqcupc56-2vda7khg-3ko3we7p-hsx3nxiw-2ejfzkyr-xezpyyff-6dhlx4fm-ud2hpuag-4m2acnoj-u6lcuegq-7sw7opz3-whvq-77bd4eb2"

  const handleCopy = () => {
    navigator.clipboard.writeText(canonicalId)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <section id="overview" className="hero">
      <div className="hero-copy">
        
        {/* Eyebrow Pill */}
        <div className="eyebrow-pill">
          <span className="pulse-dot"></span>
          SOVEREIGN PRIVACY ENGINE • PURE-RUST TOR v3 ARTI CORE
        </div>

        {/* Main Title */}
        <h1>
          SOVEREIGN TOR v3<br />
          <span className="gradient">PRIVACY ENGINE.</span>
        </h1>

        {/* Tagline */}
        <p className="tagline">Serverless • Zero Metadata • Cell-Aligned P2P Communications</p>

        {/* Description */}
        <p className="desc">
          Hermes pairs discrete 514-byte cell-aligned traffic quantization, 4-cell rateless fountain file streaming, and Layer-2 descriptor encryption into an un-harvestable peer-to-peer privacy architecture. Zero centralized servers. Zero accounts. Zero metadata.
        </p>

        {/* Action Buttons */}
        <div className="actions">
          <a className="btn primary" href="#flaws-and-fixes">
            EXPLORE THE FIXES ↗
          </a>
          <a className="btn ghost" href="#protocol-lab">
            INTERACTIVE PROTOCOL LAB ↓
          </a>
        </div>

        {/* Live Node Banner with Copyable Hermes ID */}
        <div style={{
          background: 'rgba(6, 12, 29, 0.85)',
          border: '1px solid rgba(0, 210, 255, 0.28)',
          borderRadius: '20px',
          padding: '24px',
          marginBottom: '36px',
          backdropFilter: 'blur(16px)',
          boxShadow: '0 15px 45px rgba(0, 0, 0, 0.6), 0 0 30px rgba(0, 180, 255, 0.12)'
        }}>
          <div style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: '14px',
            flexWrap: 'wrap',
            gap: '10px'
          }}>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: '10px',
              fontFamily: "'DM Mono', monospace",
              fontSize: '11px',
              color: 'var(--c)',
              textTransform: 'uppercase',
              letterSpacing: '0.12em',
              fontWeight: 700
            }}>
              <span style={{
                width: '8px',
                height: '8px',
                borderRadius: '50%',
                background: 'var(--c)',
                boxShadow: '0 0 10px var(--c)'
              }}></span>
              NODE TELEMETRY: 100% BOOTSTRAPPED • RESTRICTED DISCOVERY ACTIVE
            </div>

            <button
              onClick={handleCopy}
              style={{
                fontFamily: "'DM Mono', monospace",
                fontSize: '11px',
                padding: '6px 14px',
                borderRadius: '999px',
                background: copied ? 'rgba(16, 185, 129, 0.2)' : 'rgba(0, 210, 255, 0.1)',
                border: copied ? '1px solid rgba(16, 185, 129, 0.5)' : '1px solid rgba(0, 210, 255, 0.3)',
                color: copied ? 'var(--c)' : 'var(--b)',
                cursor: 'pointer',
                transition: 'all 0.2s ease'
              }}
            >
              {copied ? 'COPIED TO CLIPBOARD ✓' : 'COPY HERMES ID'}
            </button>
          </div>

          <div style={{
            fontFamily: "'DM Mono', monospace",
            fontSize: '12px',
            color: '#e0f2fe',
            background: 'rgba(3, 6, 17, 0.85)',
            border: '1px solid rgba(255, 255, 255, 0.08)',
            padding: '16px',
            borderRadius: '14px',
            wordBreak: 'break-all',
            lineHeight: 1.6,
            userSelect: 'all'
          }}>
            {canonicalId}
          </div>

          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: '12px',
            marginTop: '16px',
            fontFamily: "'DM Mono', monospace",
            fontSize: '11px',
            color: 'var(--muted)'
          }}>
            <div>FORMAT VERSION: <strong style={{ color: '#fff' }}>0x02</strong></div>
            <div>ONION KEY: <strong style={{ color: 'var(--c)' }}>32B Ed25519</strong></div>
            <div>CLIENT-AUTH: <strong style={{ color: 'var(--b)' }}>32B X25519</strong></div>
            <div>ANTI-GRIND SAS: <strong style={{ color: '#fff' }}>77bd-4eb2-8c91</strong></div>
          </div>
        </div>

        {/* Hero Meta 4-Column Stat Bar */}
        <div className="hero-meta">
          <div className="stat">
            <strong>0%</strong>
            <span>HSDir Metadata Leaks</span>
          </div>
          <div className="stat">
            <strong>514B</strong>
            <span>Tor Link Cells</span>
          </div>
          <div className="stat">
            <strong>T=1960B</strong>
            <span>Fountain Slices</span>
          </div>
          <div className="stat">
            <strong>64 MiB</strong>
            <span>Argon2id Memory Hardness</span>
          </div>
        </div>

      </div>
    </section>
  )
}
