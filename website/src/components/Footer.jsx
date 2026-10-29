import React from 'react'
import { Shield, Lock, Terminal, Cpu, Heart, ArrowUp } from 'lucide-react'

export default function Footer() {
  const scrollToTop = () => {
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  return (
    <footer className="relative border-t border-white/10 bg-slate-950 py-16 overflow-hidden">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Main Footer Content */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-10 pb-12 border-b border-white/10">
          
          {/* Brand Col */}
          <div className="md:col-span-5">
            <div className="flex items-center gap-3 mb-4">
              <div className="flex items-center justify-center w-8 h-8 rounded-lg bg-emerald-500/20 border border-emerald-500/30">
                <Shield className="w-4 h-4 text-emerald-400" />
              </div>
              <span className="text-lg font-bold font-mono text-white">HERMES & AURA</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed max-w-sm mb-6">
              Autonomous, serverless, peer-to-peer privacy engine combining embedded Tor v3 routing, 514-byte cell-aligned HPAD framing, and rateless fountain erasure transfers.
            </p>
            <div className="text-xs font-mono text-slate-500">
              Zero central servers. Zero identity bindings. Zero metadata.
            </div>
          </div>

          {/* Technical Docs Links */}
          <div className="md:col-span-4">
            <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300 mb-4">
              Architectural Specifications
            </h4>
            <ul className="space-y-2 text-xs font-mono text-slate-400">
              <li>
                <a href="#hermes-id" className="hover:text-emerald-400 transition-colors">
                  &gt; Hermes ID (97B Base32 & CRC32)
                </a>
              </li>
              <li>
                <a href="#wire-framing" className="hover:text-emerald-400 transition-colors">
                  &gt; HPAD 514B Wire Framing & Murmur
                </a>
              </li>
              <li>
                <a href="#ctp-fountain" className="hover:text-emerald-400 transition-colors">
                  &gt; Concurrent Tor Transfer Protocol (CTP)
                </a>
              </li>
              <li>
                <a href="#vault-guard" className="hover:text-emerald-400 transition-colors">
                  &gt; AVLT v2 Vault & MaskedMemory Guard
                </a>
              </li>
              <li>
                <a href="#threat-model" className="hover:text-emerald-400 transition-colors">
                  &gt; Formal Threat Model (ADV-1 to ADV-6)
                </a>
              </li>
            </ul>
          </div>

          {/* Upstream & Ecosystem */}
          <div className="md:col-span-3">
            <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300 mb-4">
              Cryptographic Stack
            </h4>
            <ul className="space-y-2 text-xs font-mono text-slate-400">
              <li className="flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                <span>Arti 0.47 (Pure-Rust Tor v3)</span>
              </li>
              <li className="flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                <span>Noise_XX Forward Secrecy</span>
              </li>
              <li className="flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-indigo-400" />
                <span>Sequoia OpenPGP Suite</span>
              </li>
              <li className="flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-teal-400" />
                <span>Argon2id (64 MiB RAM, 3 Passes)</span>
              </li>
              <li className="flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-purple-400" />
                <span>Lyrebird Pluggable Transports</span>
              </li>
            </ul>
          </div>

        </div>

        {/* Bottom copyright / jump to top */}
        <div className="pt-8 flex flex-wrap items-center justify-between text-xs font-mono text-slate-500 gap-4">
          <div>
            Hermes Privacy Engine Architecture & Specification. Free from generic templates.
          </div>
          <button
            onClick={scrollToTop}
            className="flex items-center gap-1.5 text-slate-400 hover:text-white transition-colors"
          >
            <span>Back to Top</span>
            <ArrowUp className="w-3.5 h-3.5" />
          </button>
        </div>

      </div>
    </footer>
  )
}
