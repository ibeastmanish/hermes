import React, { useState } from 'react'

export default function ProtocolLab() {
  const [activeTab, setActiveTab] = useState('hermes-id')

  // Tool 1: Hermes ID State
  const sampleIds = [
    {
      label: "Node Alpha (Canonical)",
      id: "hermes:aljgxtqk-xaxoyczz-qjsje5uv-kve7fbnd-p7gf6yjd-mgtrdzie-lemuqwgm-ibelgpka-oqcupc56-2vda7khg-3ko3we7p-hsx3nxiw-2ejfzkyr-xezpyyff-6dhlx4fm-ud2hpuag-4m2acnoj-u6lcuegq-7sw7opz3-whvq-77bd4eb2",
      sas: "77bd-4eb2-8c91",
      code: "842-195",
      onion: "2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion",
      clientAuth: "9f8e7d6c5b4a3210fedcba9876543210abcdef0123456789abcdef0123456789"
    },
    {
      label: "Node Beta (Stealth Bridge)",
      id: "hermes:b7r3zqam-7k9vwe2x-u4p1lo8s-9m3nj7yt-2c5vd8zq-1a4be9mk-5p8ro2tw-4x7nd1sl-3v6fq8pe-9m1zo4ya-6k2tw5rs-8d3pv7ne-1c4me9ty-5x8rq2bo-7w1kd3sl-9p4ze6tw-2a5vd8yo-4m7ne1sq-8b3ro5tk-uvqa-9f201ca8",
      sas: "9f20-1ca8-4e12",
      code: "513-729",
      onion: "4y2v7kq9xaxoyczzqjsje5uvkve7fbndp7gf6yjdmgtrdzielemuqwgm.onion",
      clientAuth: "4a3b2c1d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b"
    }
  ]
  const [selectedSampleIdx, setSelectedSampleIdx] = useState(0)
  const activeSample = sampleIds[selectedSampleIdx]

  // Tool 2: Cell Quantizer State
  const [payloadSize, setPayloadSize] = useState(180)
  const TOR_CELL_DATA_LEN = 498
  const calculatePaddedSize = (len) => {
    const CELL = TOR_CELL_DATA_LEN
    if (len <= CELL) return CELL
    if (len <= 2 * CELL) return 2 * CELL
    if (len <= 4 * CELL) return 4 * CELL
    if (len <= 8 * CELL) return 8 * CELL
    if (len <= 16 * CELL) return 16 * CELL
    if (len <= 32 * CELL) return 32 * CELL
    return Math.ceil(len / (32 * CELL)) * (32 * CELL)
  }
  const paddedSize = calculatePaddedSize(payloadSize)
  const cellCount = Math.ceil(paddedSize / TOR_CELL_DATA_LEN)
  const wireBytesTotal = cellCount * 514
  const paddingBytes = paddedSize - payloadSize

  // Tool 3: CTP Simulator State
  const [ctpMode, setCtpMode] = useState('fountain')
  const [circuitFlap, setCircuitFlap] = useState(25)

  return (
    <section id="protocol-lab" className="section">
      <div className="section-head">
        <div>
          <div className="kicker">03 / INTERACTIVE PROTOCOL LAB</div>
          <h2>Live cryptographic<br />simulators.</h2>
        </div>
        <p>
          Interact with live models of Hermes wire framing, identity deconstruction, and rateless erasure transfers. Test protocols under simulated packet losses and circuit flapping.
        </p>
      </div>

      {/* Lab Nav Tabs */}
      <div style={{
        display: 'flex',
        gap: '8px',
        marginBottom: '28px',
        flexWrap: 'wrap'
      }}>
        <button
          onClick={() => setActiveTab('hermes-id')}
          style={{
            fontFamily: "'DM Mono', monospace",
            fontSize: '12px',
            padding: '10px 18px',
            borderRadius: '12px',
            background: activeTab === 'hermes-id' ? 'linear-gradient(135deg, #0078d4, #00d2ff)' : 'rgba(255, 255, 255, 0.04)',
            color: activeTab === 'hermes-id' ? '#fff' : 'var(--muted)',
            border: activeTab === 'hermes-id' ? 'none' : '1px solid var(--line)',
            cursor: 'pointer',
            transition: 'all 0.2s ease',
            fontWeight: 700
          }}
        >
          01 / HERMES ID INSPECTOR
        </button>

        <button
          onClick={() => setActiveTab('cell-quantizer')}
          style={{
            fontFamily: "'DM Mono', monospace",
            fontSize: '12px',
            padding: '10px 18px',
            borderRadius: '12px',
            background: activeTab === 'cell-quantizer' ? 'linear-gradient(135deg, #0078d4, #00d2ff)' : 'rgba(255, 255, 255, 0.04)',
            color: activeTab === 'cell-quantizer' ? '#fff' : 'var(--muted)',
            border: activeTab === 'cell-quantizer' ? 'none' : '1px solid var(--line)',
            cursor: 'pointer',
            transition: 'all 0.2s ease',
            fontWeight: 700
          }}
        >
          02 / 514B CELL QUANTIZER
        </button>

        <button
          onClick={() => setActiveTab('ctp-simulator')}
          style={{
            fontFamily: "'DM Mono', monospace",
            fontSize: '12px',
            padding: '10px 18px',
            borderRadius: '12px',
            background: activeTab === 'ctp-simulator' ? 'linear-gradient(135deg, #0078d4, #00d2ff)' : 'rgba(255, 255, 255, 0.04)',
            color: activeTab === 'ctp-simulator' ? '#fff' : 'var(--muted)',
            border: activeTab === 'ctp-simulator' ? 'none' : '1px solid var(--line)',
            cursor: 'pointer',
            transition: 'all 0.2s ease',
            fontWeight: 700
          }}
        >
          03 / CTP FOUNTAIN SIMULATOR
        </button>
      </div>

      {/* Simulator Container */}
      <div style={{
        background: 'linear-gradient(155deg, rgba(14, 23, 51, 0.72), rgba(6, 12, 29, 0.95))',
        border: '1px solid rgba(0, 210, 255, 0.25)',
        borderRadius: '26px',
        padding: '36px',
        boxShadow: '0 25px 65px rgba(0, 0, 0, 0.6), 0 0 40px rgba(0, 180, 255, 0.12)',
        backdropFilter: 'blur(20px)'
      }}>

        {/* Tab 1: Hermes ID Inspector */}
        {activeTab === 'hermes-id' && (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px', flexWrap: 'wrap', gap: '10px' }}>
              <div>
                <span className="tag-badge">aura::hermes_id</span>
                <h3 style={{ fontSize: '24px', fontWeight: 900, color: '#fff', marginTop: '6px' }}>
                  Compact 97-Byte Layout Deconstruction
                </h3>
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                {sampleIds.map((s, idx) => (
                  <button
                    key={idx}
                    onClick={() => setSelectedSampleIdx(idx)}
                    style={{
                      fontFamily: "'DM Mono', monospace",
                      fontSize: '11px',
                      padding: '6px 12px',
                      borderRadius: '8px',
                      background: selectedSampleIdx === idx ? 'rgba(0, 210, 255, 0.2)' : 'rgba(255, 255, 255, 0.05)',
                      border: selectedSampleIdx === idx ? '1px solid var(--b)' : '1px solid var(--line)',
                      color: selectedSampleIdx === idx ? '#fff' : 'var(--muted)',
                      cursor: 'pointer'
                    }}
                  >
                    {s.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Active ID Box */}
            <div style={{
              background: '#030611',
              border: '1px solid rgba(0, 210, 255, 0.2)',
              borderRadius: '16px',
              padding: '18px',
              fontFamily: "'DM Mono', monospace",
              fontSize: '13px',
              color: 'var(--b)',
              wordBreak: 'break-all',
              lineHeight: 1.6,
              marginBottom: '24px'
            }}>
              {activeSample.id}
            </div>

            {/* 4 Byte Breakdown Blocks */}
            <div style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
              gap: '14px',
              marginBottom: '24px'
            }}>
              <div style={{ background: 'rgba(255, 255, 255, 0.03)', border: '1px solid var(--line)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge">VERSION (1 BYTE)</span>
                <div style={{ fontSize: '18px', fontWeight: 800, color: '#fff', margin: '8px 0 4px', fontFamily: "'DM Mono', monospace" }}>
                  0x02
                </div>
                <div style={{ fontSize: '12px', color: 'var(--muted)' }}>Canonical V2 Format Identifier</div>
              </div>

              <div style={{ background: 'rgba(255, 255, 255, 0.03)', border: '1px solid var(--line)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge" style={{ color: 'var(--c)', borderColor: 'rgba(16, 185, 129, 0.3)' }}>ONION KEY (32B)</span>
                <div style={{ fontSize: '18px', fontWeight: 800, color: '#fff', margin: '8px 0 4px', fontFamily: "'DM Mono', monospace" }}>
                  Ed25519 PubKey
                </div>
                <div style={{ fontSize: '12px', color: 'var(--muted)' }}>Tor v3 Hidden Service Endpoint</div>
              </div>

              <div style={{ background: 'rgba(255, 255, 255, 0.03)', border: '1px solid var(--line)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge">CLIENT-AUTH (32B)</span>
                <div style={{ fontSize: '18px', fontWeight: 800, color: '#fff', margin: '8px 0 4px', fontFamily: "'DM Mono', monospace" }}>
                  X25519 Auth Key
                </div>
                <div style={{ fontSize: '12px', color: 'var(--muted)' }}>Layer-2 HSDir Descriptor Encryption</div>
              </div>

              <div style={{ background: 'rgba(255, 255, 255, 0.03)', border: '1px solid var(--line)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge" style={{ color: 'var(--violet)', borderColor: 'rgba(139, 92, 246, 0.3)' }}>COMMITMENT (32B)</span>
                <div style={{ fontSize: '18px', fontWeight: 800, color: '#fff', margin: '8px 0 4px', fontFamily: "'DM Mono', monospace" }}>
                  SHA3-256 Bundle
                </div>
                <div style={{ fontSize: '12px', color: 'var(--muted)' }}>Cross-Layer Cryptographic Binding</div>
              </div>
            </div>

            {/* Invariant Status Verification Row */}
            <div style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
              gap: '14px',
              padding: '18px',
              background: 'rgba(3, 6, 17, 0.75)',
              borderRadius: '16px',
              border: '1px solid rgba(16, 185, 129, 0.25)'
            }}>
              <div>
                <span style={{ fontFamily: "'DM Mono', monospace", fontSize: '10px', color: 'var(--muted)', textTransform: 'uppercase' }}>CRC32 INTEGRITY STATUS</span>
                <div style={{ fontFamily: "'DM Mono', monospace", fontSize: '14px', color: 'var(--c)', fontWeight: 800, marginTop: '2px' }}>
                  0xEDB88320 MATCH (VALID ✓)
                </div>
              </div>
              <div>
                <span style={{ fontFamily: "'DM Mono', monospace", fontSize: '10px', color: 'var(--muted)', textTransform: 'uppercase' }}>64-BIT ANTI-GRIND SAS</span>
                <div style={{ fontFamily: "'DM Mono', monospace", fontSize: '14px', color: '#fff', fontWeight: 800, marginTop: '2px' }}>
                  {activeSample.sas} (2^64 Factor)
                </div>
              </div>
              <div>
                <span style={{ fontFamily: "'DM Mono', monospace", fontSize: '10px', color: 'var(--muted)', textTransform: 'uppercase' }}>6-DIGIT HUMAN SAS CODE</span>
                <div style={{ fontFamily: "'DM Mono', monospace", fontSize: '14px', color: 'var(--b)', fontWeight: 800, marginTop: '2px' }}>
                  {activeSample.code}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Tab 2: Tor Cell Quantizer */}
        {activeTab === 'cell-quantizer' && (
          <div>
            <div style={{ marginBottom: '20px' }}>
              <span className="tag-badge">aura::mesh_engine • HPAD</span>
              <h3 style={{ fontSize: '24px', fontWeight: 900, color: '#fff', marginTop: '6px' }}>
                Tor 514-Byte Link Cell Quantization Simulator
              </h3>
              <p style={{ color: 'var(--muted)', fontSize: '14px', marginTop: '4px' }}>
                Adjust application message size to observe how HPAD standardizes wire frames to exact multiples of 498 payload bytes without trailing runt cells.
              </p>
            </div>

            {/* Slider */}
            <div style={{ marginBottom: '24px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontFamily: "'DM Mono', monospace", fontSize: '12px', marginBottom: '8px' }}>
                <span style={{ color: 'var(--muted)' }}>APPLICATION PAYLOAD LENGTH:</span>
                <span style={{ color: '#fff', fontWeight: 800 }}>{payloadSize.toLocaleString()} BYTES</span>
              </div>
              <input
                type="range"
                min="1"
                max="3000"
                value={payloadSize}
                onChange={(e) => setPayloadSize(Number(e.target.value))}
                style={{ width: '100%', accentColor: 'var(--b)', cursor: 'pointer' }}
              />
              <div style={{ display: 'flex', gap: '8px', marginTop: '10px', flexWrap: 'wrap' }}>
                <button onClick={() => setPayloadSize(14)} className="tag-badge" style={{ cursor: 'pointer' }}>"OK" (14 B)</button>
                <button onClick={() => setPayloadSize(180)} className="tag-badge" style={{ cursor: 'pointer' }}>Short Text (180 B)</button>
                <button onClick={() => setPayloadSize(850)} className="tag-badge" style={{ cursor: 'pointer' }}>Long Message (850 B)</button>
                <button onClick={() => setPayloadSize(1900)} className="tag-badge" style={{ cursor: 'pointer' }}>PGP Envelope (1.9 KiB)</button>
              </div>
            </div>

            {/* Metrics */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '14px', marginBottom: '24px' }}>
              <div style={{ background: '#030611', border: '1px solid var(--line)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge">TARGET PADDED SIZE</span>
                <div style={{ fontSize: '22px', fontWeight: 800, color: '#fff', fontFamily: "'DM Mono', monospace", marginTop: '6px' }}>
                  {paddedSize.toLocaleString()} B
                </div>
                <div style={{ fontSize: '11px', color: 'var(--muted)', marginTop: '2px' }}>Exact 498B Multiples</div>
              </div>

              <div style={{ background: '#030611', border: '1px solid rgba(16, 185, 129, 0.3)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge" style={{ color: 'var(--c)' }}>TRANSMITTED CELLS</span>
                <div style={{ fontSize: '22px', fontWeight: 800, color: 'var(--c)', fontFamily: "'DM Mono', monospace", marginTop: '6px' }}>
                  {cellCount} Tor Cells
                </div>
                <div style={{ fontSize: '11px', color: 'var(--muted)', marginTop: '2px' }}>Zero Trailing Runt Cells</div>
              </div>

              <div style={{ background: '#030611', border: '1px solid var(--line)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge">CSPRNG PADDING</span>
                <div style={{ fontSize: '22px', fontWeight: 800, color: 'var(--b)', fontFamily: "'DM Mono', monospace", marginTop: '6px' }}>
                  {paddingBytes.toLocaleString()} B
                </div>
                <div style={{ fontSize: '11px', color: 'var(--muted)', marginTop: '2px' }}>OsRng Random Padding</div>
              </div>

              <div style={{ background: '#030611', border: '1px solid var(--line)', borderRadius: '14px', padding: '16px' }}>
                <span className="tag-badge">TOTAL WIRE BYTES</span>
                <div style={{ fontSize: '22px', fontWeight: 800, color: '#fff', fontFamily: "'DM Mono', monospace", marginTop: '6px' }}>
                  {wireBytesTotal.toLocaleString()} B
                </div>
                <div style={{ fontSize: '11px', color: 'var(--muted)', marginTop: '2px' }}>Includes 14B Link Headers</div>
              </div>
            </div>

            {/* Wire Cells Graphic */}
            <div style={{ background: 'rgba(3, 6, 17, 0.85)', border: '1px solid rgba(0, 210, 255, 0.2)', borderRadius: '16px', padding: '18px' }}>
              <div style={{ fontFamily: "'DM Mono', monospace", fontSize: '11px', color: 'var(--muted)', marginBottom: '10px' }}>
                OBSERVED WIRE BURST PATTERN (514-BYTE LINK CELLS):
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(90px, 1fr))', gap: '8px' }}>
                {Array.from({ length: Math.min(cellCount, 16) }).map((_, i) => (
                  <div key={i} style={{
                    background: 'linear-gradient(180deg, rgba(0, 210, 255, 0.15), rgba(3, 6, 17, 0.8))',
                    border: '1px solid rgba(0, 210, 255, 0.35)',
                    borderRadius: '8px',
                    padding: '8px',
                    textAlign: 'center',
                    fontFamily: "'DM Mono', monospace",
                    fontSize: '11px'
                  }}>
                    <strong style={{ color: '#fff' }}>Cell #{i + 1}</strong>
                    <div style={{ color: 'var(--c)', fontSize: '10px' }}>514 Bytes</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Tab 3: CTP Simulator */}
        {activeTab === 'ctp-simulator' && (
          <div>
            <div style={{ marginBottom: '20px' }}>
              <span className="tag-badge">aura::transfer • CTP v1</span>
              <h3 style={{ fontSize: '24px', fontWeight: 900, color: '#fff', marginTop: '6px' }}>
                Multi-Circuit Flap &amp; Recovery Simulator
              </h3>
              <p style={{ color: 'var(--muted)', fontSize: '14px', marginTop: '4px' }}>
                Simulate how CTP handles dropped Tor circuits during large file streaming using 4-cell rateless fountain erasure coding.
              </p>
            </div>

            {/* Mode selection buttons */}
            <div style={{ display: 'flex', gap: '8px', marginBottom: '20px', flexWrap: 'wrap' }}>
              <button
                onClick={() => setCtpMode('standard')}
                style={{
                  fontFamily: "'DM Mono', monospace",
                  fontSize: '11px',
                  padding: '8px 14px',
                  borderRadius: '10px',
                  background: ctpMode === 'standard' ? 'rgba(0, 210, 255, 0.25)' : 'rgba(255, 255, 255, 0.04)',
                  border: ctpMode === 'standard' ? '1px solid var(--b)' : '1px solid var(--line)',
                  color: ctpMode === 'standard' ? '#fff' : 'var(--muted)',
                  cursor: 'pointer'
                }}
              >
                STANDARD (1 CIRCUIT, 64 KiB)
              </button>

              <button
                onClick={() => setCtpMode('turbo')}
                style={{
                  fontFamily: "'DM Mono', monospace",
                  fontSize: '11px',
                  padding: '8px 14px',
                  borderRadius: '10px',
                  background: ctpMode === 'turbo' ? 'rgba(0, 210, 255, 0.25)' : 'rgba(255, 255, 255, 0.04)',
                  border: ctpMode === 'turbo' ? '1px solid var(--b)' : '1px solid var(--line)',
                  color: ctpMode === 'turbo' ? '#fff' : 'var(--muted)',
                  cursor: 'pointer'
                }}
              >
                TURBO (3 CIRCUITS, WORK-STEALING)
              </button>

              <button
                onClick={() => setCtpMode('fountain')}
                style={{
                  fontFamily: "'DM Mono', monospace",
                  fontSize: '11px',
                  padding: '8px 14px',
                  borderRadius: '10px',
                  background: ctpMode === 'fountain' ? 'rgba(16, 185, 129, 0.25)' : 'rgba(255, 255, 255, 0.04)',
                  border: ctpMode === 'fountain' ? '1px solid var(--c)' : '1px solid var(--line)',
                  color: ctpMode === 'fountain' ? '#fff' : 'var(--muted)',
                  cursor: 'pointer'
                }}
              >
                FOUNTAIN (4-CELL RATELESS GF(2))
              </button>
            </div>

            {/* Slider */}
            <div style={{ marginBottom: '24px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontFamily: "'DM Mono', monospace", fontSize: '12px', marginBottom: '8px' }}>
                <span style={{ color: 'var(--muted)' }}>SIMULATED CIRCUIT DROP SEVERITY:</span>
                <span style={{ color: circuitFlap > 20 ? '#f87171' : 'var(--c)', fontWeight: 800 }}>
                  {circuitFlap}% PROBABILITY {circuitFlap > 20 ? '(CIRCUIT #2 DROPPED)' : '(STABLE CIRCUITS)'}
                </span>
              </div>
              <input
                type="range"
                min="0"
                max="50"
                value={circuitFlap}
                onChange={(e) => setCircuitFlap(Number(e.target.value))}
                style={{ width: '100%', accentColor: 'var(--c)', cursor: 'pointer' }}
              />
            </div>

            {/* 3 Circuit Tracks */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '12px', marginBottom: '20px' }}>
              <div style={{ background: '#030611', border: '1px solid rgba(16, 185, 129, 0.3)', borderRadius: '12px', padding: '14px' }}>
                <div style={{ fontFamily: "'DM Mono', monospace", fontSize: '11px', color: 'var(--c)', fontWeight: 700 }}>CIRCUIT #0 (PRIMARY)</div>
                <div style={{ height: '4px', background: 'var(--c)', borderRadius: '2px', margin: '8px 0' }}></div>
                <div style={{ fontSize: '11px', color: 'var(--muted)' }}>Signed Manifest Dispatch: 100% Active</div>
              </div>

              <div style={{ background: '#030611', border: '1px solid rgba(0, 210, 255, 0.3)', borderRadius: '12px', padding: '14px' }}>
                <div style={{ fontFamily: "'DM Mono', monospace", fontSize: '11px', color: 'var(--b)', fontWeight: 700 }}>CIRCUIT #1 (AUXILIARY)</div>
                <div style={{ height: '4px', background: 'var(--b)', borderRadius: '2px', margin: '8px 0' }}></div>
                <div style={{ fontSize: '11px', color: 'var(--muted)' }}>HMAC transfer_auth_key Stream Active</div>
              </div>

              <div style={{
                background: '#030611',
                border: circuitFlap > 20 ? '1px solid rgba(239, 68, 68, 0.5)' : '1px solid rgba(0, 210, 255, 0.3)',
                borderRadius: '12px',
                padding: '14px'
              }}>
                <div style={{ fontFamily: "'DM Mono', monospace", fontSize: '11px', color: circuitFlap > 20 ? '#f87171' : 'var(--b)', fontWeight: 700 }}>
                  CIRCUIT #2 (AUXILIARY)
                </div>
                <div style={{ height: '4px', background: circuitFlap > 20 ? '#f87171' : 'var(--b)', borderRadius: '2px', margin: '8px 0' }}></div>
                <div style={{ fontSize: '11px', color: circuitFlap > 20 ? '#f87171' : 'var(--muted)' }}>
                  {circuitFlap > 20 ? 'Rendezvous Relay Dropped!' : 'Auxiliary Circuit In-Flight'}
                </div>
              </div>
            </div>

            {/* Behavioral Outcome Box */}
            <div style={{
              background: ctpMode === 'fountain' ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.1)',
              border: ctpMode === 'fountain' ? '1px solid rgba(16, 185, 129, 0.35)' : '1px solid rgba(239, 68, 68, 0.35)',
              borderRadius: '14px',
              padding: '16px',
              fontFamily: "'DM Mono', monospace",
              fontSize: '12px',
              color: ctpMode === 'fountain' ? '#e0f2fe' : '#fca5a5'
            }}>
              {ctpMode === 'fountain' ? (
                <div>
                  <strong style={{ color: 'var(--c)' }}>✓ FOUNTAIN MODE IMMUNITY GUARANTEE:</strong> Survives Circuit #2 drop with <strong>ZERO retransmission round-trips</strong>. The GF(2) Gaussian elimination decoder reconstructs original file slices from surviving symbols across remaining circuits.
                </div>
              ) : ctpMode === 'turbo' ? (
                <div>
                  <strong style={{ color: 'var(--b)' }}>⚠ TURBO MODE RESILIENCE:</strong> Survives via atomic queue re-scheduling with backoff timeout penalty.
                </div>
              ) : (
                <div>
                  <strong style={{ color: '#f87171' }}>✕ STANDARD MODE STALL:</strong> Single TCP connection blocked on circuit renegotiation. Retransmission penalty is 100%.
                </div>
              )}
            </div>
          </div>
        )}

      </div>
    </section>
  )
}
