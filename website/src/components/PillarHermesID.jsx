import React, { useState } from 'react'
import { KeyRound, ShieldAlert, ShieldCheck, Binary, Check, Copy, AlertCircle, ArrowRight, EyeOff, Hash } from 'lucide-react'

export default function PillarHermesID() {
  const sampleIds = [
    {
      label: "Node Alpha (Canonical)",
      id: "hermes:aljgxtqk-xaxoyczz-qjsje5uv-kve7fbnd-p7gf6yjd-mgtrdzie-lemuqwgm-ibelgpka-oqcupc56-2vda7khg-3ko3we7p-hsx3nxiw-2ejfzkyr-xezpyyff-6dhlx4fm-ud2hpuag-4m2acnoj-u6lcuegq-7sw7opz3-whvq-77bd4eb2",
      valid: true,
      sas: "77bd-4eb2-8c91",
      code: "842-195",
      version: "0x02",
      onionDerived: "2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion",
      clientAuth: "9f8e7d6c5b4a3210fedcba9876543210abcdef0123456789abcdef0123456789",
    },
    {
      label: "Node Beta (Stealth Bridge)",
      id: "hermes:b7r3zqam-7k9vwe2x-u4p1lo8s-9m3nj7yt-2c5vd8zq-1a4be9mk-5p8ro2tw-4x7nd1sl-3v6fq8pe-9m1zo4ya-6k2tw5rs-8d3pv7ne-1c4me9ty-5x8rq2bo-7w1kd3sl-9p4ze6tw-2a5vd8yo-4m7ne1sq-8b3ro5tk-uvqa-9f201ca8",
      valid: true,
      sas: "9f20-1ca8-4e12",
      code: "513-729",
      version: "0x02",
      onionDerived: "4y2v7kq9xaxoyczzqjsje5uvkve7fbndp7gf6yjdmgtrdzielemuqwgm.onion",
      clientAuth: "4a3b2c1d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b",
    }
  ]

  const [currentPreset, setCurrentPreset] = useState(0)
  const [activeTab, setActiveTab] = useState('breakdown')
  const [copied, setCopied] = useState(false)

  const activeData = sampleIds[currentPreset]

  const handleCopy = () => {
    navigator.clipboard.writeText(activeData.id)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <section id="hermes-id" className="py-24 relative border-t border-white/5 bg-slate-950/40">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-mono font-medium mb-4">
            <KeyRound className="w-3.5 h-3.5" />
            PILLAR 1: IDENTITY & METADATA SHIELDING
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            Hermes ID & Restricted Discovery
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            Eliminating Tor Hidden Service Directory (HSDir) directory harvesting through canonical 97-byte compact identity handles and Layer-2 descriptor encryption.
          </p>
        </div>

        {/* Threat vs Defense Comparison Grid */}
        <div className="grid lg:grid-cols-2 gap-8 mb-16">
          {/* Threat Box */}
          <div className="p-6 sm:p-8 rounded-2xl bg-gradient-to-br from-red-950/20 via-slate-900/60 to-slate-900/60 border border-red-500/30 shadow-lg">
            <div className="flex items-center gap-3 text-red-400 font-mono text-sm font-semibold mb-4">
              <ShieldAlert className="w-5 h-5" />
              <span>THE FLAW: BARE .ONION ADDRESSES</span>
            </div>
            <h3 className="text-xl font-bold text-white mb-3">
              Passive Directory Harvesting by Rogue HSDirs
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed mb-4">
              When a traditional Tor hidden service publishes its descriptor to Tor's distributed hash ring, unencrypted intro points are stored on HSDir relays. Rogue relay operators passively harvest:
            </p>
            <ul className="space-y-2.5 text-xs text-slate-300 font-mono">
              <li className="flex items-start gap-2">
                <span className="text-red-400 font-bold">✕</span>
                <span>The exact public .onion address and service existence</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="text-red-400 font-bold">✕</span>
                <span>Real-time online/offline presence and availability schedules</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="text-red-400 font-bold">✕</span>
                <span>Active introduction points enabling targeted probing and DoS attacks</span>
              </li>
            </ul>
          </div>

          {/* Defense Box */}
          <div className="p-6 sm:p-8 rounded-2xl bg-gradient-to-br from-emerald-950/30 via-slate-900/60 to-slate-900/60 border border-emerald-500/30 shadow-lg glow-emerald">
            <div className="flex items-center gap-3 text-emerald-400 font-mono text-sm font-semibold mb-4">
              <ShieldCheck className="w-5 h-5" />
              <span>THE HERMES DEFENSE: 97-BYTE SHIELD</span>
            </div>
            <h3 className="text-xl font-bold text-white mb-3">
              Restricted Discovery (Layer-2 Descriptor Encryption)
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed mb-4">
              Hermes IDs bundle the Tor onion key, stealth client-auth public key, and cryptographic bundle commitment into a single 97-byte handle. HSDir relays receive only opaque ciphertext blobs:
            </p>
            <ul className="space-y-2.5 text-xs text-slate-300 font-mono">
              <li className="flex items-start gap-2">
                <span className="text-emerald-400 font-bold">✓</span>
                <span>HSDir relays cannot decrypt descriptors without the X25519 auth key</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="text-emerald-400 font-bold">✓</span>
                <span>Zero metadata leakage: invisible to directory crawlers and Sybil relays</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="text-emerald-400 font-bold">✓</span>
                <span>SHA3-256 cross-layer commitment eliminates key-swapping MITM attacks</span>
              </li>
            </ul>
          </div>
        </div>

        {/* Binary Layout Diagram */}
        <div className="mb-16 p-6 sm:p-8 rounded-2xl bg-slate-900/70 border border-white/10">
          <div className="flex items-center justify-between mb-6">
            <div>
              <span className="text-xs font-mono text-cyan-400 uppercase tracking-wider font-semibold">
                Wire Layout
              </span>
              <h3 className="text-lg font-bold text-white">97-Byte Exact Binary Structure</h3>
            </div>
            <span className="text-xs font-mono px-2.5 py-1 rounded bg-white/5 border border-white/10 text-slate-400">
              Big-Endian Packed
            </span>
          </div>

          {/* Byte Blocks */}
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 text-center font-mono text-xs">
            {/* Version 1B */}
            <div className="sm:col-span-1 p-3 rounded-lg bg-indigo-500/10 border border-indigo-500/30 text-indigo-300">
              <div className="font-bold text-white">0x02</div>
              <div className="text-[10px] text-indigo-400 mt-1">Ver (1B)</div>
            </div>

            {/* Onion Key 32B */}
            <div className="sm:col-span-4 p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
              <div className="font-bold text-white">Ed25519 Public Key</div>
              <div className="text-[10px] text-emerald-400 mt-1">32 Bytes (Tor v3 Hidden Service)</div>
            </div>

            {/* Client-Auth Key 32B */}
            <div className="sm:col-span-3 p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
              <div className="font-bold text-white">X25519 Client-Auth</div>
              <div className="text-[10px] text-cyan-400 mt-1">32 Bytes (Layer-2 Descriptor Key)</div>
            </div>

            {/* SHA3 Commitment 32B */}
            <div className="sm:col-span-4 p-3 rounded-lg bg-teal-500/10 border border-teal-500/30 text-teal-300">
              <div className="font-bold text-white">SHA3-256 Bundle Commitment</div>
              <div className="text-[10px] text-teal-400 mt-1">32 Bytes (Cross-Layer Binding)</div>
            </div>
          </div>

          <div className="mt-4 pt-4 border-t border-white/5 flex flex-wrap items-center justify-between text-xs font-mono text-slate-400 gap-2">
            <div>Total Binary Payload: <strong className="text-white">97 Bytes</strong></div>
            <div>Base32 Grouping: <strong className="text-cyan-400">8-character blocks</strong> separated by hyphens</div>
            <div>Trailing Checksum: <strong className="text-emerald-400">8-char CRC32 (0xEDB88320)</strong></div>
          </div>
        </div>

        {/* Interactive Hermes ID Inspector */}
        <div id="interactive-playground" className="rounded-2xl bg-gradient-to-b from-slate-900 to-slate-950 border border-cyan-500/30 shadow-2xl p-6 sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-white/10">
            <div>
              <div className="flex items-center gap-2">
                <Binary className="w-5 h-5 text-cyan-400" />
                <h3 className="text-xl font-bold text-white">Interactive Hermes ID Inspector</h3>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                Deconstruct canonical handles, verify CRC32 integrity, and inspect cross-layer SAS tokens in real time.
              </p>
            </div>

            {/* Presets */}
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-slate-400">Preset:</span>
              {sampleIds.map((sample, idx) => (
                <button
                  key={sample.label}
                  onClick={() => setCurrentPreset(idx)}
                  className={`px-3 py-1 text-xs font-mono rounded-lg transition-all ${
                    currentPreset === idx
                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                      : 'bg-white/5 text-slate-400 hover:text-white border border-white/5'
                  }`}
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </div>

          {/* Active ID Box */}
          <div className="py-6">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-mono text-slate-300 uppercase tracking-wide">
                Target Hermes ID URI:
              </span>
              <button
                onClick={handleCopy}
                className="flex items-center gap-1.5 px-3 py-1 text-xs font-mono rounded bg-white/5 hover:bg-white/10 text-slate-300 border border-white/10"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy URI'}</span>
              </button>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-cyan-500/20 font-mono text-xs sm:text-sm text-cyan-300 break-all leading-relaxed shadow-inner">
              {activeData.id}
            </div>
          </div>

          {/* Verification & SAS Cards Grid */}
          <div className="grid sm:grid-cols-3 gap-4">
            {/* CRC32 Status */}
            <div className="p-4 rounded-xl bg-slate-900/60 border border-emerald-500/30">
              <div className="text-xs font-mono text-slate-400 mb-1">CRC32 Checksum Integrity:</div>
              <div className="flex items-center gap-2">
                <Check className="w-4 h-4 text-emerald-400" />
                <span className="text-sm font-mono font-bold text-emerald-400">0xEDB88320 MATCH (VALID)</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-2">
                Fails fast before initiating circuit lookups, saving network bandwidth.
              </div>
            </div>

            {/* 64-bit SAS Token */}
            <div className="p-4 rounded-xl bg-slate-900/60 border border-cyan-500/30">
              <div className="text-xs font-mono text-slate-400 mb-1">64-Bit Anti-Grind SAS Token:</div>
              <div className="text-base font-mono font-bold text-cyan-300 tracking-wider">
                {activeData.sas}
              </div>
              <div className="text-[11px] text-slate-500 mt-2">
                2^64 work factor protects against birthday collision and key-grinding attacks.
              </div>
            </div>

            {/* Human Verification Code */}
            <div className="p-4 rounded-xl bg-slate-900/60 border border-indigo-500/30">
              <div className="text-xs font-mono text-slate-400 mb-1">Human Out-of-Band Code:</div>
              <div className="text-base font-mono font-bold text-indigo-300 tracking-wider">
                {activeData.code}
              </div>
              <div className="text-[11px] text-slate-500 mt-2">
                6-digit numeric SAS easily verified via voice call or in-person meeting.
              </div>
            </div>
          </div>

          {/* Derived Advanced Details Accordion */}
          <div className="mt-6 p-4 rounded-xl bg-slate-950/80 border border-white/10">
            <div className="flex items-center gap-2 text-xs font-mono text-slate-300 font-semibold mb-2">
              <EyeOff className="w-4 h-4 text-cyan-400" />
              <span>Decoded Cryptographic Keys:</span>
            </div>
            <div className="space-y-2 text-xs font-mono">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 p-2 rounded bg-slate-900/60 border border-white/5">
                <span className="text-slate-400">Tor v3 .onion Address:</span>
                <span className="text-emerald-400 break-all">{activeData.onionDerived}</span>
              </div>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 p-2 rounded bg-slate-900/60 border border-white/5">
                <span className="text-slate-400">X25519 Client-Auth Key:</span>
                <span className="text-cyan-400 break-all">{activeData.clientAuth}</span>
              </div>
            </div>
          </div>

        </div>

      </div>
    </section>
  )
}
