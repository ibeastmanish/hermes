import React, { useState } from 'react'

export default function FlawsAndFixesSection() {
  const [flippedCards, setFlippedCards] = useState({})

  const toggleFlip = (index) => {
    setFlippedCards(prev => ({
      ...prev,
      [index]: !prev[index]
    }))
  }

  const items = [
    {
      role: "IDENTITY & DIRECTORY PRIVACY",
      title: "HSDir Directory Scraping",
      flaw: "Standard Tor v3 services upload unencrypted descriptors to Tor HSDir directory relays in the DHT. Rogue relay operators harvest your .onion address, record your online/offline presence schedule, and probe introduction points for targeted DoS attacks.",
      summary: "Hermes uses Restricted Discovery (Layer-2 Descriptor Encryption). Introduction points are encrypted with an ephemeral X25519 key embedded in your 97-byte Hermes ID. Relays receive only unreadable ciphertext and see zero metadata.",
      badge: "aura::hermes_id",
      backKicker: "RESTRICTED DISCOVERY IMPLEMENTATION",
      backSpecs: [
        { label: "PAYLOAD SIZE", val: "97 Bytes" },
        { label: "AUTH KEY", val: "X25519" },
        { label: "CHECKSUM", val: "CRC32" },
        { label: "SAS FACTOR", val: "2^64 Work" }
      ],
      backCode: `// aura/src/hermes_id.rs
pub fn parse_hermes_id(uri: &str) -> Result<HermesIdentity> {
    // 1. Fail-fast CRC32 eliminates Tor connection timeouts
    let (payload, crc) = split_checksum(uri)?;
    validate_crc32(payload, crc)?;

    // 2. Extract X25519 Layer-2 client-auth key
    let raw = base32::decode(payload)?;
    let client_auth = &raw[33..65];
    configure_stealth_hidden_service(&raw[1..33], client_auth)
}`
    },
    {
      role: "TOR CONNECTION RESILIENCE",
      title: "tor-guardmgr Deadlocks",
      flaw: "When users connect via Pluggable Transports (WebTunnel, Snowflake, Obfs4) and experience mobile Wi-Fi flapping, upstream Arti's tor-guardmgr marks all primary guards unreachable and locks into an AllGuardsDown deadlock state. The app stalls permanently until manual restart.",
      summary: "We patched upstream tor-guardmgr with exponential retry jitter and automatic sample replenishment. When a bridge flaps, the engine automatically rotates to alternate bridges without stalling.",
      badge: "patches/tor-guardmgr",
      backKicker: "RESILIENT GUARD MANAGEMENT",
      backSpecs: [
        { label: "DEADLOCK", val: "Eliminated" },
        { label: "BACKOFF", val: "Exp Jitter" },
        { label: "STALE BRIDGES", val: "Auto-Pruned" },
        { label: "TRANSPORTS", val: "Lyrebird" }
      ],
      backCode: `// patches/tor-guardmgr/src/lib.rs
// Resilient guard retry and sample replenishment
if guards.all_primary_down() {
    log::warn!("Primary bridges unreachable. Replenishing sample...");
    guards.reset_unlisted_timers_with_jitter();
    guards.rotate_to_alternate_bridge();
    // Continues bootstrap state machine rather than stalling!
}`
    },
    {
      role: "WIRE PROTOCOL & COVER TRAFFIC",
      title: "Cell Size & Timing Profiling",
      flaw: "Tor transmits data in fixed 514-byte cells (498 bytes usable). Standard encrypted apps send variable-length payloads. An ISP observer easily distinguishes short replies (1 cell) from long documents (20 cells) and correlates conversational typing rhythms.",
      summary: "Hermes quantizes all messages into discrete 514-byte Tor link cell buckets with CSPRNG random padding (HPAD), and continuously transmits Poisson-distributed dummy frames (Murmur) so idle channels are indistinguishable from active chat.",
      badge: "aura::mesh_engine",
      backKicker: "514B CELL QUANTIZATION & MURMUR",
      backSpecs: [
        { label: "TOR CELL", val: "514 Bytes" },
        { label: "USABLE DATA", val: "498 Bytes" },
        { label: "PADDING", val: "CSPRNG (HPAD)" },
        { label: "COVER TRAFFIC", val: "μ = 45s" }
      ],
      backCode: `// aura/src/mesh_engine.rs
pub const TOR_CELL_DATA_LEN: usize = 498;

pub fn calculate_padded_size(payload_len: usize) -> usize {
    // Quantizes payload to exact Tor cell multiples:
    // 14B -> 498B (1 Cell), 850B -> 996B (2 Cells)
    const CELL: usize = TOR_CELL_DATA_LEN;
    if payload_len <= CELL { CELL }
    else { ((payload_len + CELL - 1) / CELL) * CELL }
}`
    },
    {
      role: "HIGH-THROUGHPUT FILE TRANSFER",
      title: "Tor Single-Stream Bottlenecks",
      flaw: "Tor enforces a 500-cell stream window (~249 KiB). Pumping large files over a single TCP stream causes socket buffer congestion awaiting RELAY_SENDME cells. If any intermediate circuit drops, TCP kills the connection with a 100% retransmission penalty.",
      summary: "The Concurrent Tor Transfer Protocol (CTP) streams files across 2 to 4 parallel circuits. In Fountain Mode, it uses 4-cell rateless erasure coding (T=1960B). The receiver reconstructs the file via GF(2) elimination—surviving circuit drops with zero retransmissions!",
      badge: "aura::transfer",
      backKicker: "CONCURRENT FOUNTAIN ENGINE",
      backSpecs: [
        { label: "SYMBOL SIZE", val: "T = 1960 B" },
        { label: "CELL MULTIPLE", val: "Exact 4 Cells" },
        { label: "DECODER", val: "GF(2) Gauss" },
        { label: "PARALLEL", val: "2–4 Circuits" }
      ],
      backCode: `// aura/src/transfer.rs
// 4-cell calibrated rateless fountain frame (1992 B on the wire)
pub const FOUNTAIN_SYMBOL_LEN: usize = 1960; 

impl FountainEngine {
    pub fn decode_symbols(&mut self, symbols: &[Symbol]) -> Result<Vec<u8>> {
        // GF(2) Gaussian elimination solves linear equations
        // Survives dropping 1 in 3 circuits with ZERO retransmissions!
    }
}`
    },
    {
      role: "ANTI-FORENSICS & LOCAL VAULT",
      title: "Cold-Boot RAM Dumps & Corruption",
      flaw: "Storing private keys as contiguous byte arrays in RAM leaves them vulnerable to cold-boot DRAM extraction and swap-file scraping. Moreover, power cuts during database writes frequently corrupt user private keys.",
      summary: "Hermes protects secrets in RAM via MaskedMemory XOR one-time-pad splitting (M = D ⊕ K) erased on drop, and commits local vaults via a 4-phase atomic commit pipeline with hardware fsync.",
      badge: "aura::vault & memory_guard",
      backKicker: "MASKEDMEMORY & ATOMIC COMMIT",
      backSpecs: [
        { label: "KDF", val: "Argon2id 64 MiB" },
        { label: "AEAD CIPHER", val: "XChaCha20" },
        { label: "RAM MASK", val: "M = D ⊕ K" },
        { label: "HARDWARE SYNC", val: "fsync Atomic" }
      ],
      backCode: `// aura/src/memory_guard.rs
pub struct MaskedMemory {
    masked: Vec<u8>,
    mask: Vec<u8>,
}
impl MaskedMemory {
    pub fn new(secret: &[u8]) -> Self {
        let mask = generate_csprng_pad(secret.len());
        let masked = secret.iter().zip(&mask).map(|(s, m)| s ^ m).collect();
        Self { masked, mask } // Plaintext reconstructed only in local stack!
    }
}`
    },
    {
      role: "CRYPTOGRAPHIC IDENTITY",
      title: "Surreptitious Forwarding Spoofing",
      flaw: "In naive sign-then-encrypt systems, Alice signs a message for Bob, but doesn't bind Bob's identity into the signature. Malicious recipient Bob can decrypt it and re-encrypt Alice's signed message to Charlie, claiming Alice said it to Charlie (Davis' Surreptitious Forwarding).",
      summary: "Hermes packs messages into a 60-byte binary envelope that explicitly embeds the recipient's OpenPGP fingerprint inside the signed data before encrypting. A forged forward is instantly detected and rejected.",
      badge: "aura::crypto",
      backKicker: "CONTEXT-BOUND ENVELOPE",
      backSpecs: [
        { label: "ENVELOPE", val: "60-Byte Header" },
        { label: "RECIPIENT BIND", val: "Fingerprint" },
        { label: "RATCHET", val: "Noise_XX" },
        { label: "SUITE", val: "Sequoia OpenPGP" }
      ],
      backCode: `// aura/src/crypto.rs
pub fn create_secure_envelope(
    recipient_fp: &[u8; 32],
    signer: &Signer,
    payload: &[u8]
) -> Result<Vec<u8>> {
    let mut envelope = Vec::new();
    envelope.extend_from_slice(recipient_fp); // Binds recipient identity!
    envelope.extend_from_slice(&current_unix_time().to_be_bytes());
    let signed = signer.sign(&envelope)?;
    encrypt_to_recipient(recipient_fp, &signed)
}`
    }
  ]

  return (
    <section id="flaws-and-fixes" className="section">
      <div className="section-head">
        <div>
          <div className="kicker">02 / THE ARCHITECTURAL FLAWS &amp; FIXES</div>
          <h2>Guided by rigorous<br />security engineering.</h2>
        </div>
        <p>
          Privacy systems break under real-world network observation and hardware inspection. Click ↻ on any card to flip the credential plate and inspect the verified production code fix in <code style={{ color: 'var(--c)', fontFamily: "'DM Mono', monospace" }}>aura</code>.
        </p>
      </div>

      <div className="team-grid">
        {items.map((item, idx) => {
          const isFlipped = !!flippedCards[idx]
          return (
            <article 
              key={idx} 
              className={`person ${isFlipped ? 'is-flipped' : ''}`}
            >
              <div className="person-flip-inner">
                
                {/* Front Side */}
                <div className="person-front">
                  <div>
                    <span className="role">{item.role}</span>
                    <h3 style={{ fontSize: '20px', fontWeight: 800, margin: '6px 0 14px', color: '#fff' }}>
                      {item.title}
                    </h3>

                    {/* Flaw */}
                    <div style={{
                      background: 'rgba(239, 68, 68, 0.08)',
                      border: '1px solid rgba(239, 68, 68, 0.25)',
                      borderRadius: '14px',
                      padding: '14px',
                      marginBottom: '14px'
                    }}>
                      <div style={{
                        fontFamily: "'DM Mono', monospace",
                        fontSize: '10.5px',
                        color: '#f87171',
                        fontWeight: 700,
                        textTransform: 'uppercase',
                        letterSpacing: '0.12em',
                        marginBottom: '6px'
                      }}>
                        ✕ THE STANDARD SYSTEM FLAW
                      </div>
                      <p style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: 1.6, margin: 0 }}>
                        {item.flaw}
                      </p>
                    </div>

                    {/* Quick Summary */}
                    <div style={{
                      background: 'rgba(16, 185, 129, 0.08)',
                      border: '1px solid rgba(16, 185, 129, 0.25)',
                      borderRadius: '14px',
                      padding: '14px'
                    }}>
                      <div style={{
                        fontFamily: "'DM Mono', monospace",
                        fontSize: '10.5px',
                        color: 'var(--c)',
                        fontWeight: 700,
                        textTransform: 'uppercase',
                        letterSpacing: '0.12em',
                        marginBottom: '6px'
                      }}>
                        ✓ THE HERMES FIX AT A GLANCE
                      </div>
                      <p style={{ fontSize: '13px', color: '#f8fafc', lineHeight: 1.6, margin: 0, fontWeight: 500 }}>
                        {item.summary}
                      </p>
                    </div>
                  </div>

                  {/* Footer Bar */}
                  <div style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    paddingTop: '16px',
                    borderTop: '1px solid var(--line)',
                    marginTop: '16px'
                  }}>
                    <span className="tag-badge">{item.badge}</span>
                    <button 
                      type="button" 
                      onClick={() => toggleFlip(idx)} 
                      className="card-flip-btn" 
                      title="Flip to inspect production code fix"
                    >
                      ↻
                    </button>
                  </div>
                </div>

                {/* Back Side (3D Flipped Credential Plate) */}
                <div className="person-back">
                  <div>
                    <div className="back-top-bar">
                      <span className="back-chip">⚡ AURA SPECIFICATION PLATE</span>
                      <button 
                        type="button" 
                        onClick={() => toggleFlip(idx)} 
                        className="card-flip-btn" 
                        title="Flip back to overview"
                      >
                        ↻
                      </button>
                    </div>

                    <div style={{ marginTop: '16px' }}>
                      <div style={{
                        fontFamily: "'DM Mono', monospace",
                        fontSize: '10px',
                        color: 'var(--b)',
                        textTransform: 'uppercase',
                        letterSpacing: '0.14em',
                        marginBottom: '4px'
                      }}>
                        {item.backKicker}
                      </div>
                      <h4 style={{ fontSize: '18px', fontWeight: 800, color: '#fff', margin: '0 0 10px' }}>
                        {item.title}
                      </h4>

                      {/* Specs Grid */}
                      <div className="back-specs-grid">
                        {item.backSpecs.map((s, sIdx) => (
                          <div key={sIdx} className="back-spec">
                            <strong>{s.val}</strong>
                            <span>{s.label}</span>
                          </div>
                        ))}
                      </div>

                      {/* Code Snippet */}
                      <div style={{
                        marginTop: '14px',
                        background: '#030611',
                        border: '1px solid rgba(0, 210, 255, 0.2)',
                        borderRadius: '12px',
                        padding: '12px',
                        fontFamily: "'DM Mono', monospace",
                        fontSize: '10.5px',
                        color: '#94a3b8',
                        overflowX: 'auto',
                        lineHeight: 1.55
                      }}>
                        <pre><code>{item.backCode}</code></pre>
                      </div>
                    </div>
                  </div>

                  {/* Back Footer */}
                  <div style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    paddingTop: '14px',
                    borderTop: '1px solid rgba(255, 255, 255, 0.08)',
                    marginTop: '14px'
                  }}>
                    <span className="tag-badge">SECURITY // HARDENED</span>
                    <span style={{
                      fontFamily: "'DM Mono', monospace",
                      fontSize: '11px',
                      color: 'var(--c)',
                      fontWeight: 700
                    }}>
                      VERIFIED INVARIANT ✓
                    </span>
                  </div>
                </div>

              </div>
            </article>
          )
        })}
      </div>
    </section>
  )
}
