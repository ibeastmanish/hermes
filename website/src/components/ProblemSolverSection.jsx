import React, { useState } from 'react'
import { AlertCircle, CheckCircle2, ShieldAlert, ShieldCheck, Code2, Cpu, KeyRound, Radio, Layers, Lock, ChevronDown, ChevronUp } from 'lucide-react'

export default function ProblemSolverSection() {
  const [activeTab, setActiveTab] = useState(0)
  const [showCode, setShowCode] = useState(true)

  const problems = [
    {
      id: "hsdir",
      tag: "Identity & Directory Privacy",
      icon: KeyRound,
      title: "HSDir Directory Scraping & Metadata Leaks",
      oneLiner: "Standard .onion addresses leak your online schedule to directory relays. Hermes uses Restricted Discovery to blind them.",
      theFlaw: {
        heading: "The Flaw in Standard .onion Addresses",
        description: "When an ordinary Tor v3 service publishes its descriptor, unencrypted introduction points are uploaded to Tor Hidden Service Directory (HSDir) relays in the DHT. Rogue relay operators passively harvest your address, log when you go online or offline, and probe introduction points to stage targeted DoS attacks.",
        impact: "Zero presence privacy; directory nodes know your address and activity schedule."
      },
      atAGlance: {
        heading: "The Hermes Solution at a Glance",
        description: "Hermes bundles a stealth X25519 client-auth key directly into a 97-byte compact Hermes ID. When publishing your service, your introduction points are encrypted at Layer-2. Rogue HSDir relays see only unintelligible ciphertext and cannot harvest any metadata.",
        impact: "100% blind to Tor directory relays; zero presence or uptime metadata leaked."
      },
      howWeFixedIt: {
        module: "aura::hermes_id",
        steps: [
          "97-Byte Compact Binary Layout: Packs Format Version (1B), Tor Ed25519 Public Key (32B), X25519 Client-Auth Key (32B), and SHA3-256 Bundle Commitment (32B).",
          "Layer-2 Descriptor Encryption: Instructs the embedded Arti client to publish with restricted discovery. HSDir directory relays receive only ciphertext encrypted to the client-auth key.",
          "Grind-Proof SAS Verification: Computes a 64-bit SAS token (2^64 work factor) and 6-digit human-friendly code, cryptographically binding the PGP identity, Noise key, and onion address.",
          "Fail-Fast CRC32 (0xEDB88320): Instant polynomial verification detects typos before any Tor circuits are built, eliminating connection timeouts."
        ],
        codeSnippet: `// aura/src/hermes_id.rs
pub fn parse_hermes_id(uri: &str) -> Result<HermesIdentity, Error> {
    // 1. Verify CRC32 checksum instantly to prevent circuit build timeouts
    let (payload_b32, crc_hex) = split_checksum(uri)?;
    validate_crc32(payload_b32, crc_hex)?;

    // 2. Decode 97-byte compact binary layout
    let raw = base32::decode(payload_b32)?;
    let client_auth_key = &raw[33..65]; // X25519 Layer-2 encryption key
    let onion_pubkey    = &raw[1..33];  // Tor Ed25519 public key
    
    // 3. Configure embedded Arti onion service with Restricted Discovery
    configure_stealth_hidden_service(onion_pubkey, client_auth_key)
}`
      }
    },
    {
      id: "guardmgr",
      tag: "Tor Connection Resilience",
      icon: Cpu,
      title: "Upstream tor-guardmgr Deadlocks & Flapping Stalls",
      oneLiner: "Tor clients freeze permanently when bridges flap. We patched tor-guardmgr with exponential jitter and stale bridge pruning.",
      theFlaw: {
        heading: "The Flaw in Standard Tor Client Implementations",
        description: "When users connect via Pluggable Transports (WebTunnel, Snowflake, Obfs4) and their mobile or Wi-Fi link flaps, upstream Arti's tor-guardmgr marks all primary guards unreachable and locks into an unrecoverable AllGuardsDown deadlock state. The app stalls indefinitely until the user manually kills the process.",
        impact: "Zero connection recovery; bridge users frequently freeze during network hiccups."
      },
      atAGlance: {
        heading: "The Hermes Solution at a Glance",
        description: "We authored custom upstream vendor patches in patches/tor-guardmgr. When bridge links flap, the state machine automatically triggers exponential jitter retries and sample replenishment, dynamically rotating to alternate bridges without stalling.",
        impact: "Autonomous recovery across Wi-Fi drops, bridge outages, and network transitions."
      },
      howWeFixedIt: {
        module: "patches/tor-guardmgr",
        steps: [
          "Eliminated AllGuardsDown Deadlock: Instead of permanently halting, unlisted_since timers are reset with randomized backoff, retrying alternate bridges automatically.",
          "Stale Bridge Pruning: When users switch bridge lines in settings, lingering obsolete entries in guards.json are proactively purged during create_node() before bootstrap begins.",
          "Borrow-Safe Guard Selection: Cloned inner configuration parameters (inner.params.clone()) before acquiring mutable borrows over active guard sets, fixing upstream borrow-checker conflicts."
        ],
        codeSnippet: `// patches/tor-guardmgr/src/lib.rs
// Resilient guard retry and sample replenishment
if guards.all_primary_down() {
    log::warn!("Primary bridges unreachable. Replenishing guard sample...");
    guards.reset_unlisted_timers_with_jitter();
    guards.rotate_to_alternate_bridge();
    // Continues bootstrap state machine rather than stalling!
}`
      }
    },
    {
      id: "traffic",
      tag: "Wire Protocol & Cover Traffic",
      icon: Layers,
      title: "Tor Link Cell Packet Profiling & Conversational Timing",
      oneLiner: "Encrypted chat still leaks packet size and typing timing. Hermes quantizes packets to 514B cells and adds Murmur Poisson cover traffic.",
      theFlaw: {
        heading: "The Flaw in Standard Encrypted Chat",
        description: "Tor transmits data across the internet in fixed 514-byte cells (498 bytes usable). Standard apps send variable-length encrypted blobs. An ISP observer watching your guard link easily distinguishes short replies (1 cell) from long documents (20 cells) and correlates conversational typing rhythms.",
        impact: "Adversaries profile message lengths and active chat sessions despite end-to-end encryption."
      },
      atAGlance: {
        heading: "The Hermes Solution at a Glance",
        description: "Hermes quantizes every frame into discrete 514-byte Tor link cell buckets with CSPRNG random padding (HPAD), and continuously transmits Poisson-distributed dummy frames (Murmur) so idle channels are indistinguishable from active chat.",
        impact: "Zero fractional Tor cell leaks; constant traffic flow defeats statistical timing analysis."
      },
      howWeFixedIt: {
        module: "aura::mesh_engine & aura::session",
        steps: [
          "HPAD Cell-Aligned Framing: Calculates exact multiples of 498 bytes (Bucket(n) in {498B, 996B, 1992B, ...}). Zero fractional trailing runt cells.",
          "Murmur Continuous Cover Traffic: Samples dummy frame intervals via inverse-CDF from a continuous truncated exponential distribution (mean μ = 45s over [15s, 90s]), eliminating artificial boundary spikes.",
          "Zero-Heap Stack Drain: Ingress semaphore capped at 128 permits with 5-second header deadlines; oversized or stalling frames drained on the stack without heap allocation."
        ],
        codeSnippet: `// aura/src/mesh_engine.rs
pub const TOR_CELL_DATA_LEN: usize = 498;

pub fn calculate_padded_size(payload_len: usize) -> usize {
    // Quantizes payload to exact Tor cell multiples:
    // 14B message -> 498B (1 Tor cell)
    // 850B message -> 996B (2 Tor cells)
    const CELL: usize = TOR_CELL_DATA_LEN;
    if payload_len <= CELL { CELL }
    else if payload_len <= 2 * CELL { 2 * CELL }
    else { ((payload_len + CELL - 1) / CELL) * CELL }
}`
      }
    },
    {
      id: "fountain",
      tag: "High-Throughput File Transfer",
      icon: Radio,
      title: "File Streaming Bottlenecks & Circuit Drops (CTP)",
      oneLiner: "Large file transfers over Tor usually crash on circuit renegotiation. CTP uses 4-cell Rateless Fountain Coding with zero retransmissions.",
      theFlaw: {
        heading: "The Flaw in Traditional File Streaming over Tor",
        description: "Tor enforces a 500-cell stream window (~249 KiB). Pumping large files over a single TCP stream causes socket buffer congestion awaiting RELAY_SENDME cells. If any intermediate circuit renegotiates or drops, TCP drops the entire connection with a 100% retransmission penalty.",
        impact: "Gigabyte-scale transfers over Tor frequently fail midway with zero recovery."
      },
      atAGlance: {
        heading: "The Hermes Solution at a Glance",
        description: "The Concurrent Tor Transfer Protocol (CTP) streams files across 2 to 4 parallel circuits. In Fountain Mode, it uses 4-cell rateless erasure coding (T=1960B). The receiver reconstructs the file via GF(2) elimination—even if an entire circuit drops, zero retransmissions are needed!",
        impact: "Immune to single-circuit drops; survives 33% symbol loss with zero round-trip penalties."
      },
      howWeFixedIt: {
        module: "aura::transfer",
        steps: [
          "Standard Mode (64 KiB Chunks): 132 Tor cells (<< 500 window) ensures smooth RELAY_SENDME window refills with 0% overhead.",
          "Turbo Mode (Work-Stealing): 2-3 parallel circuits draw from an atomic chunk queue into pre-allocated file sinks (2-3x speedup).",
          "Fountain Mode (Rateless Symbols): Calibrated to exactly 4 Tor cells (1960B symbol + 16B AEAD tag + 16B header = 1992B = 4 * 498B). GF(2) Gaussian elimination decoder absorbs circuit drops instantly."
        ],
        codeSnippet: `// aura/src/transfer.rs
// 4-cell calibrated rateless fountain frame
pub const FOUNTAIN_SYMBOL_LEN: usize = 1960; // 4 * 498 - 32B headers = 1960B

pub struct FountainEngine {
    // Rateless systematic + repair symbol generator
    pub fn decode_symbols(&mut self, symbols: &[Symbol]) -> Result<Vec<u8>> {
        // GF(2) Gaussian elimination solves linear equations
        // Survives dropping 1 in 3 circuits with ZERO retransmit round-trips!
    }
}`
      }
    },
    {
      id: "memory",
      tag: "Anti-Forensics & Local Vault",
      icon: Lock,
      title: "Cold-Boot RAM Key Theft & Database Corruption",
      oneLiner: "Keys in RAM are vulnerable to cold-boot dumps; crashes corrupt databases. Hermes uses MaskedMemory XOR pads and 4-phase atomic commits.",
      theFlaw: {
        heading: "The Flaw in Typical Local Key Storage",
        description: "Storing private keys as contiguous byte arrays in RAM leaves them vulnerable to cold-boot DRAM extraction, swap-file leakage, and forensic process inspection. Furthermore, power cuts during database writes frequently corrupt user private keys.",
        impact: "Private keys exposed in RAM dumps; database corruption on unexpected system shutdown."
      },
      atAGlance: {
        heading: "The Hermes Solution at a Glance",
        description: "Hermes protects secrets in RAM via MaskedMemory XOR one-time-pad splitting (M = D ⊕ K) erased on drop, and commits local vaults via a 4-phase atomic commit pipeline with hardware fsync.",
        impact: "RAM scrapers find only random XOR noise; zero file corruption across power loss."
      },
      howWeFixedIt: {
        module: "aura::vault & aura::memory_guard",
        steps: [
          "AVLT v2 Vault: Argon2id KDF (64 MiB RAM, 3 iterations, p=1) + XChaCha20-Poly1305 with 192-bit nonce and 60B header AAD binding.",
          "4-Phase Atomic Commit: Writes to .vault-tmp (mode 0o600), calls sync_all() (FlushFileBuffers/fsync) for hardware platters, then atomically renames.",
          "MaskedMemory XOR Pads: Plaintext secrets in RAM are immediately split into two random XOR buffers and only reconstructed in transient stack scopes.",
          "Active Anti-Debug: Checks Win32 IsDebuggerPresent / CheckRemoteDebuggerPresent to terminate if memory analyzers attach."
        ],
        codeSnippet: `// aura/src/memory_guard.rs
pub struct MaskedMemory {
    masked: Vec<u8>,
    mask: Vec<u8>,
}
impl MaskedMemory {
    pub fn new(secret: &[u8]) -> Self {
        let mask = generate_csprng_pad(secret.len());
        let masked = secret.iter().zip(&mask).map(|(s, m)| s ^ m).collect();
        Self { masked, mask }
    }
}
impl Drop for MaskedMemory {
    fn drop(&mut self) {
        self.masked.zeroize();
        self.mask.zeroize();
    }
}`
      }
    },
    {
      id: "envelope",
      tag: "Cryptographic Identity",
      icon: ShieldCheck,
      title: "Surreptitious Forwarding & Sender Impersonation",
      oneLiner: "Naive sign-then-encrypt lets a recipient pretend you sent a message to someone else. Hermes binds recipient fingerprints inside the signature.",
      theFlaw: {
        heading: "The Flaw in Naive Sign-Then-Encrypt",
        description: "In simple sign-then-encrypt systems, Alice signs a message for Bob, but doesn't bind Bob's identity into the signature. Malicious recipient Bob can decrypt it and re-encrypt Alice's signed message to Charlie, claiming Alice said it to Charlie (Davis' Surreptitious Forwarding).",
        impact: "Recipients can weaponize signed messages by re-addressing them to unintended third parties."
      },
      atAGlance: {
        heading: "The Hermes Solution at a Glance",
        description: "Hermes packs messages into a 60-byte binary envelope that explicitly embeds the recipient's OpenPGP fingerprint inside the signed data before encrypting. A forged forward is instantly detected and rejected.",
        impact: "Surreptitious re-forwarding mathematically defeated; perfect forward secrecy via Noise_XX."
      },
      howWeFixedIt: {
        module: "aura::crypto & aura::session",
        steps: [
          "Context-Bound Sign-Then-Encrypt Envelope: Packs [Recipient FP (32B) || Timestamp (8B) || Nonce (16B) || Payload Len (4B) || Payload] and signs the entire envelope before encryption.",
          "Anti-Forwarding Validation: Receiver decrypts and verifies that Recipient FP matches their own fingerprint. Charlie detects the mismatch and drops the message.",
          "Noise_XX Ratchet Sessions: Ephemeral Diffie-Hellman ratchets guarantee perfect forward secrecy, wiping session keys after transfer mode transition."
        ],
        codeSnippet: `// aura/src/crypto.rs
// Context-Bound Envelope: Recipient FP bound inside the signature
pub fn create_secure_envelope(
    recipient_fp: &[u8; 32],
    sender_signer: &Signer,
    payload: &[u8]
) -> Result<Vec<u8>> {
    let mut envelope = Vec::new();
    envelope.extend_from_slice(recipient_fp); // Binds recipient identity!
    envelope.extend_from_slice(&current_unix_time().to_be_bytes());
    envelope.extend_from_slice(&random_16_byte_nonce());
    envelope.extend_from_slice(payload);
    
    // Sign envelope FIRST, then encrypt to recipient
    let signed = sender_signer.sign(&envelope)?;
    encrypt_to_recipient(recipient_fp, &signed)
}`
      }
    }
  ]

  const activeProblem = problems[activeTab]
  const IconComponent = activeProblem.icon

  return (
    <section id="problems-and-fixes" className="py-24 relative border-t border-white/5 bg-[#07090e]">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-mono font-medium mb-4">
            <CheckCircle2 className="w-3.5 h-3.5" />
            ENGINEERING BREAKTHROUGHS
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            The Flaws in Standard Systems &amp; How We Fixed Them
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            Privacy tools often break under real-world attacks. Here is an honest breakdown of the vulnerabilities in traditional implementations, our plain-English solution, and the exact code fixes in the <code className="text-emerald-400 font-mono">aura</code> engine.
          </p>
        </div>

        {/* Problem Selector Tabs */}
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2.5 mb-10">
          {problems.map((p, index) => {
            const TabIcon = p.icon
            const isSelected = activeTab === index
            return (
              <button
                key={p.id}
                onClick={() => setActiveTab(index)}
                className={`p-3.5 rounded-xl text-left transition-all border ${
                  isSelected
                    ? 'bg-gradient-to-b from-slate-900 to-slate-950 border-emerald-500/50 shadow-lg shadow-emerald-950/30 ring-1 ring-emerald-500/40'
                    : 'bg-slate-900/40 border-white/5 hover:border-white/10 hover:bg-slate-900/60'
                }`}
              >
                <div className="flex items-center gap-2 mb-1.5">
                  <TabIcon className={`w-4 h-4 ${isSelected ? 'text-emerald-400' : 'text-slate-400'}`} />
                  <span className={`text-[11px] font-mono font-bold uppercase ${isSelected ? 'text-emerald-400' : 'text-slate-400'}`}>
                    0{index + 1}
                  </span>
                </div>
                <div className={`text-xs font-bold leading-snug line-clamp-2 ${isSelected ? 'text-white' : 'text-slate-300'}`}>
                  {p.title.split('&')[0]}
                </div>
              </button>
            )
          })}
        </div>

        {/* Active Problem / Fix Showcase Card */}
        <div className="rounded-2xl bg-gradient-to-b from-slate-900/90 to-slate-950/90 border border-white/10 p-6 sm:p-10 shadow-2xl backdrop-blur-xl">
          
          {/* Top Title & Quick One-Liner */}
          <div className="flex flex-wrap items-center justify-between gap-3 pb-6 border-b border-white/10">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                <IconComponent className="w-6 h-6" />
              </div>
              <div>
                <span className="text-xs font-mono uppercase tracking-wider text-emerald-400 font-semibold">
                  {activeProblem.tag}
                </span>
                <h3 className="text-2xl font-bold text-white mt-0.5">
                  {activeProblem.title}
                </h3>
              </div>
            </div>

            <span className="text-xs font-mono px-3 py-1 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5" />
              Resolved in {activeProblem.howWeFixedIt.module}
            </span>
          </div>

          {/* Quick Plain-English Summary Banner */}
          <div className="my-6 p-4 rounded-xl bg-slate-950/80 border border-emerald-500/20 flex items-start gap-3">
            <div className="w-2 h-2 rounded-full bg-emerald-400 mt-2 shrink-0 animate-pulse" />
            <div className="text-sm text-slate-200 leading-relaxed font-medium">
              <strong className="text-emerald-300 font-mono uppercase text-xs tracking-wider mr-2">Quick Summary:</strong>
              {activeProblem.oneLiner}
            </div>
          </div>

          {/* Side-by-Side: The Flaw vs At A Glance Solution */}
          <div className="grid md:grid-cols-2 gap-6 mb-8">
            
            {/* The Flaw Card */}
            <div className="p-6 rounded-xl bg-red-950/10 border border-red-500/20 relative overflow-hidden">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-red-400 uppercase tracking-wider mb-3">
                <ShieldAlert className="w-4 h-4" />
                <span>{activeProblem.theFlaw.heading}</span>
              </div>
              <p className="text-sm text-slate-300 leading-relaxed mb-4">
                {activeProblem.theFlaw.description}
              </p>
              <div className="pt-3 border-t border-red-500/10 text-xs font-mono text-red-300/80">
                <strong>Failure Mode:</strong> {activeProblem.theFlaw.impact}
              </div>
            </div>

            {/* At A Glance Solution Card */}
            <div className="p-6 rounded-xl bg-emerald-950/15 border border-emerald-500/30 relative overflow-hidden glow-emerald">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-emerald-400 uppercase tracking-wider mb-3">
                <ShieldCheck className="w-4 h-4" />
                <span>{activeProblem.atAGlance.heading}</span>
              </div>
              <p className="text-sm text-slate-200 leading-relaxed mb-4 font-normal">
                {activeProblem.atAGlance.description}
              </p>
              <div className="pt-3 border-t border-emerald-500/20 text-xs font-mono text-emerald-300">
                <strong>Guaranteed Invariant:</strong> {activeProblem.atAGlance.impact}
              </div>
            </div>

          </div>

          {/* How We Fixed It: Technical Deep Dive & Code */}
          <div className="rounded-xl bg-slate-950 border border-white/10 overflow-hidden">
            
            {/* Drawer Header */}
            <div 
              onClick={() => setShowCode(!showCode)}
              className="p-4 bg-slate-900/60 border-b border-white/10 flex items-center justify-between cursor-pointer hover:bg-slate-900/80 transition-colors"
            >
              <div className="flex items-center gap-2">
                <Code2 className="w-4 h-4 text-emerald-400" />
                <span className="text-xs font-mono font-bold text-white uppercase tracking-wider">
                  How We Fixed It in Code ({activeProblem.howWeFixedIt.module})
                </span>
              </div>
              <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
                <span>{showCode ? 'Collapse Details' : 'Expand Code & Implementation'}</span>
                {showCode ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </div>
            </div>

            {/* Drawer Body */}
            {showCode && (
              <div className="p-6 space-y-6">
                
                {/* Specific Implementation Steps */}
                <div className="space-y-2.5">
                  <div className="text-xs font-mono text-slate-400 uppercase tracking-wider mb-1">
                    Architectural Invariants &amp; Fix Sequence:
                  </div>
                  {activeProblem.howWeFixedIt.steps.map((step, idx) => (
                    <div key={idx} className="flex items-start gap-2.5 text-xs text-slate-300 leading-relaxed font-sans">
                      <span className="text-emerald-400 font-mono font-bold shrink-0 mt-0.5">0{idx + 1}.</span>
                      <span>{step}</span>
                    </div>
                  ))}
                </div>

                {/* Concrete Rust Code */}
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-mono text-slate-400">Production Rust Implementation:</span>
                    <span className="text-[11px] font-mono text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded border border-emerald-500/20">
                      Standalone aura Crate
                    </span>
                  </div>
                  <pre className="p-4 rounded-xl bg-[#06080d] border border-white/5 font-mono text-xs text-slate-300 overflow-x-auto leading-relaxed">
                    <code>{activeProblem.howWeFixedIt.codeSnippet}</code>
                  </pre>
                </div>

              </div>
            )}

          </div>

        </div>

      </div>
    </section>
  )
}
