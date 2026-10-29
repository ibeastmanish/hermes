import React, { useState } from 'react'
import { ShieldAlert, ShieldCheck, Filter, AlertTriangle, CheckCircle2, ChevronDown, ChevronUp } from 'lucide-react'

export default function ThreatModelMatrix() {
  const [selectedAdv, setSelectedAdv] = useState('ALL')
  const [expandedRow, setExpandedRow] = useState(null)

  const threats = [
    {
      id: "ADV-1",
      adversary: "Local Network Observer",
      actors: "Coffee shop Wi-Fi sniffer, residential ISP, state-level DPI firewall",
      threat: "Packet-size profiling & conversation timing analysis",
      countermeasure: "514B Cell-Aligned HPAD Framing + Murmur Truncated-Exponential Cover Traffic",
      invariant: "Wire traffic is an exact multiple of 498 bytes usable; inter-arrival timing sampled from continuous inverse-CDF (μ=45s, [15s, 90s]).",
      category: "Network"
    },
    {
      id: "ADV-2",
      adversary: "Malicious Tor Relay Operators",
      actors: "Sybil operators, rogue HSDir directory relays, middle relay colluders",
      threat: "HSDir descriptor scraping, service presence tracking & guard discovery",
      countermeasure: "Restricted Discovery (Layer-2 Descriptor Encryption) + Vanguards-Lite + IsolationTokens",
      invariant: "HSDir relays receive only opaque ciphertext blobs encrypted to X25519 client-auth keys; contacts never share circuits.",
      category: "Routing"
    },
    {
      id: "ADV-3",
      adversary: "Active Network Attacker",
      actors: "Man-in-the-middle (MITM), packet injection/dropping, BGP hijacker",
      threat: "Wire eavesdropping, packet tampering & replay attacks",
      countermeasure: "Noise_XX Symmetric Ratchets + ReplayNonceCache (±300s Freshness Window)",
      invariant: "Perfect forward secrecy per session; duplicate nonces within the ±300s window are dropped instantly.",
      category: "Cryptographic"
    },
    {
      id: "ADV-4",
      adversary: "Malicious Peer / Counterparty",
      actors: "Compromised contact device, connection flood attacker",
      threat: "Surreptitious message forwarding & connection queue flooding",
      countermeasure: "Context-Bound Sign-Then-Encrypt Envelope + 128 Ingress Permits + Bounded Queue",
      invariant: "Recipient fingerprint is bound inside sender's OpenPGP signature; unknown peers capped at 5 pending requests.",
      category: "Identity"
    },
    {
      id: "ADV-5",
      adversary: "Forensic Memory / Disk Examiner",
      actors: "Forensic investigator, stolen device examiner, userland malware",
      threat: "Offline disk extraction & cold-boot RAM dump key scraping",
      countermeasure: "AVLT v2 Vault (Argon2id 64 MiB, p=1) + MaskedMemory XOR Pads + Win32 Anti-Debug",
      invariant: "Zero plaintext keys on disk with hardware-synced fsync; RAM secrets split into random XOR pads erased on drop.",
      category: "Storage"
    },
    {
      id: "ADV-6",
      adversary: "Introduction Denial-of-Service",
      actors: "DDoS botnets attempting to exhaust hidden service rendezvous points",
      threat: "Introduction point circuit exhaustion & CPU starvation",
      countermeasure: "Tor Prop 327 Proof-of-Work (Equi-X / HashX) + Precomputed Responder Signatures",
      invariant: "Connecting clients solve memory-hard CPU puzzles under elevated load; responders eliminate real-time signature overhead.",
      category: "Network"
    }
  ]

  const filteredThreats = selectedAdv === 'ALL' 
    ? threats 
    : threats.filter(t => t.id === selectedAdv || t.category === selectedAdv)

  return (
    <section id="threat-model" className="py-24 relative border-t border-white/5 bg-slate-950/40">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-red-500/10 border border-red-500/20 text-red-400 text-xs font-mono font-medium mb-4">
            <ShieldAlert className="w-3.5 h-3.5" />
            PILLAR 5: FORMAL ADVERSARY MODELS & DEFENSE MATRIX
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            Security Architecture & Threat Model
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            Hermes operates under a formal adversarial model classifying attackers from local passive sniffers to state-sponsored Tor Sybil relays and physical memory extractors.
          </p>
        </div>

        {/* Filter Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-3 mb-6 p-3 rounded-xl bg-slate-900/60 border border-white/10">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
            <Filter className="w-4 h-4 text-emerald-400" />
            <span>Filter Adversary:</span>
          </div>
          <div className="flex flex-wrap gap-1.5 text-xs font-mono">
            {['ALL', 'ADV-1', 'ADV-2', 'ADV-3', 'ADV-4', 'ADV-5', 'ADV-6'].map((cat) => (
              <button
                key={cat}
                onClick={() => setSelectedAdv(cat)}
                className={`px-3 py-1 rounded-lg transition-all ${
                  selectedAdv === cat
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'bg-white/5 text-slate-400 hover:text-white border border-white/5'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>

        {/* Threat Matrix Table / Cards */}
        <div className="space-y-4">
          {filteredThreats.map((t, idx) => (
            <div
              key={t.id}
              className="rounded-xl bg-slate-900/70 border border-white/10 hover:border-emerald-500/30 transition-all overflow-hidden"
            >
              <div 
                onClick={() => setExpandedRow(expandedRow === idx ? null : idx)}
                className="p-5 flex flex-wrap items-center justify-between gap-4 cursor-pointer select-none"
              >
                <div className="flex items-center gap-4">
                  <span className="px-2.5 py-1 rounded font-mono font-bold text-xs bg-red-500/10 text-red-400 border border-red-500/20">
                    {t.id}
                  </span>
                  <div>
                    <h4 className="text-base font-bold text-white">{t.adversary}</h4>
                    <p className="text-xs text-slate-400 font-mono mt-0.5">{t.actors}</p>
                  </div>
                </div>

                <div className="flex items-center gap-4">
                  <div className="hidden sm:block text-right">
                    <span className="text-xs font-mono text-emerald-400">Guaranteed Defense</span>
                    <div className="text-xs text-slate-300 font-medium truncate max-w-xs">{t.countermeasure}</div>
                  </div>
                  {expandedRow === idx ? (
                    <ChevronUp className="w-5 h-5 text-slate-400" />
                  ) : (
                    <ChevronDown className="w-5 h-5 text-slate-400" />
                  )}
                </div>
              </div>

              {/* Expanded Invariant & Details */}
              {expandedRow === idx && (
                <div className="px-5 pb-5 pt-2 border-t border-white/5 bg-slate-950/60 font-mono text-xs space-y-3">
                  <div>
                    <span className="text-red-400 uppercase font-semibold">Threat Vector:</span>
                    <p className="text-slate-300 font-sans mt-0.5">{t.threat}</p>
                  </div>
                  <div>
                    <span className="text-emerald-400 uppercase font-semibold">Aura Invariant Guaranteed:</span>
                    <p className="text-slate-300 font-sans mt-0.5">{t.invariant}</p>
                  </div>
                  <div className="flex items-center gap-2 pt-1 text-[11px] text-slate-400">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Cryptographic boundary enforced in <code className="text-slate-300">aura::lib</code> and <code className="text-slate-300">aura::mesh_engine</code></span>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Explicit Non-Claims Box */}
        <div className="mt-12 p-6 rounded-2xl bg-slate-900/40 border border-amber-500/20">
          <div className="flex items-center gap-2 text-amber-400 font-mono text-xs font-semibold uppercase mb-2">
            <AlertTriangle className="w-4 h-4" />
            <span>Explicit Non-Claims & Security Perimeter Boundaries</span>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">
            Hermes explicitly documents the limits of software-level cryptographic protection. Threats outside the security perimeter include: kernel-level rootkits with live RAM debugging privileges, physical hardware cold-boot DRAM extraction, hardware DMA bus attacks (PCIe/Thunderbolt), RTC clock skew exceeding 300 seconds, and rubber-hose coercion.
          </p>
        </div>

      </div>
    </section>
  )
}
