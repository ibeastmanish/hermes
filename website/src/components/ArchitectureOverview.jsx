import React from 'react'
import { Layers, Box, Cpu, Shield, Network, ArrowDown, CheckCircle2, AlertTriangle, ShieldCheck, Terminal, Bot, Server, Laptop } from 'lucide-react'

export default function ArchitectureOverview() {
  return (
    <section id="architecture" className="py-24 relative border-t border-white/5">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-mono font-medium mb-4">
            <Layers className="w-3.5 h-3.5" />
            LIFT-AND-DROP MODULARITY
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            Decoupled Privacy Engine Architecture
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            The foundational core of Hermes is <code className="text-emerald-400 font-mono bg-emerald-950/40 px-1.5 py-0.5 rounded border border-emerald-800/40">aura</code>: a standalone, headless Rust crate engineered with zero compile-time dependencies on Tauri, React, or any graphical interface.
          </p>
        </div>

        {/* Lift & Drop Principle Feature Banner */}
        <div className="relative rounded-2xl bg-gradient-to-r from-slate-900 via-slate-900 to-emerald-950/30 border border-emerald-500/30 p-6 sm:p-8 mb-16 shadow-xl">
          <div className="grid lg:grid-cols-12 gap-8 items-center">
            <div className="lg:col-span-7">
              <span className="text-xs font-mono text-emerald-400 font-semibold tracking-wider uppercase">
                Zero-GUI Coupling Philosophy
              </span>
              <h3 className="text-2xl font-bold text-white mt-2 mb-4">
                Lift Out of Hermes. Drop into Any Rust System.
              </h3>
              <p className="text-slate-300 text-sm leading-relaxed mb-4">
                The desktop client (<code className="text-cyan-400 font-mono">pgp-ui</code>) is merely one consumer among many. Any developer can extract the <code className="text-emerald-400 font-mono">aura</code> crate and embed it into autonomous command-line daemons, P2P file agents, or secure IoT gateways to gain sovereign Tor v3 routing and authenticated cryptography instantly.
              </p>
              <div className="flex flex-wrap gap-2 text-xs font-mono text-slate-300">
                <span className="px-2.5 py-1 rounded-md bg-white/5 border border-white/10 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  No Tauri Dependencies
                </span>
                <span className="px-2.5 py-1 rounded-md bg-white/5 border border-white/10 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  No Webview Requirements
                </span>
                <span className="px-2.5 py-1 rounded-md bg-white/5 border border-white/10 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  Pure-Rust Async Tokio Runtime
                </span>
              </div>
            </div>

            {/* Consumers Grid */}
            <div className="lg:col-span-5 grid grid-cols-2 gap-3">
              <div className="p-4 rounded-xl bg-slate-950/70 border border-white/10 text-center">
                <Laptop className="w-6 h-6 text-emerald-400 mx-auto mb-2" />
                <div className="font-semibold text-white text-xs">Hermes Desktop</div>
                <div className="text-[10px] text-slate-400 mt-1 font-mono">React 19 + Tauri v2</div>
              </div>
              <div className="p-4 rounded-xl bg-slate-950/70 border border-white/10 text-center">
                <Terminal className="w-6 h-6 text-cyan-400 mx-auto mb-2" />
                <div className="font-semibold text-white text-xs">Headless CLI</div>
                <div className="text-[10px] text-slate-400 mt-1 font-mono">Terminal Daemon</div>
              </div>
              <div className="p-4 rounded-xl bg-slate-950/70 border border-white/10 text-center">
                <Bot className="w-6 h-6 text-indigo-400 mx-auto mb-2" />
                <div className="font-semibold text-white text-xs">Autonomous Agent</div>
                <div className="text-[10px] text-slate-400 mt-1 font-mono">Automated Tor Bot</div>
              </div>
              <div className="p-4 rounded-xl bg-slate-950/70 border border-white/10 text-center">
                <Server className="w-6 h-6 text-teal-400 mx-auto mb-2" />
                <div className="font-semibold text-white text-xs">Microservice / IoT</div>
                <div className="text-[10px] text-slate-400 mt-1 font-mono">Air-gapped Relay</div>
              </div>
            </div>
          </div>
        </div>

        {/* Visual Architectural Stack Breakdown */}
        <div className="space-y-4">
          <h3 className="text-xl font-bold text-white text-center mb-8 font-mono">
            Full System Protocol Stack
          </h3>

          {/* Layer 1: Application Layer */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-indigo-500/30 hover:border-indigo-400/50 transition-all">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <span className="text-xs font-mono font-bold text-indigo-400 uppercase tracking-wider">
                Layer 5: Application & Identity Envelope
              </span>
              <span className="text-[11px] font-mono text-slate-400">Context-Bound Sign-Then-Encrypt</span>
            </div>
            <p className="text-sm text-slate-300">
              Plaintexts are packed into canonical 60-byte envelopes <code className="text-xs font-mono text-indigo-300">[Recipient FP (32B) || Timestamp (8B) || Nonce (16B) || Payload]</code> signed with Sequoia OpenPGP, eliminating Surreptitious Forwarding attacks.
            </p>
          </div>

          <div className="flex justify-center -my-2">
            <ArrowDown className="w-5 h-5 text-slate-600" />
          </div>

          {/* Layer 2: Session & Transport Protection */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-cyan-500/30 hover:border-cyan-400/50 transition-all">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <span className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider">
                Layer 4: Session Ratchet & Traffic Padding
              </span>
              <span className="text-[11px] font-mono text-slate-400">Noise_XX + HPAD 514B + Murmur</span>
            </div>
            <p className="text-sm text-slate-300">
              Ephemeral Curve25519 ratchets execute Noise_XX handshakes for forward secrecy. Streams are cell-aligned to exact 498B Tor cell multiples (<code className="text-xs font-mono text-cyan-300">HPAD</code>) with continuous Poisson-distributed Murmur cover frames (<code className="text-xs font-mono text-cyan-300">μ = 45s</code>).
            </p>
          </div>

          <div className="flex justify-center -my-2">
            <ArrowDown className="w-5 h-5 text-slate-600" />
          </div>

          {/* Layer 3: High-Throughput CTP Transfer Engine */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-teal-500/30 hover:border-teal-400/50 transition-all">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <span className="text-xs font-mono font-bold text-teal-400 uppercase tracking-wider">
                Layer 3: Concurrent Tor Transfer Protocol (CTP)
              </span>
              <span className="text-[11px] font-mono text-slate-400">Standard, Turbo & Fountain Modes</span>
            </div>
            <p className="text-sm text-slate-300">
              Multi-circuit transfer pipeline overcoming Tor's 500-cell <code className="text-xs font-mono text-teal-300">STREAMWINDOW</code> limits. Turbo utilizes work-stealing across 3 parallel circuits; Fountain utilizes 4-cell rateless symbols (<code className="text-xs font-mono text-teal-300">T=1960B</code>) and GF(2) elimination with zero retransmissions.
            </p>
          </div>

          <div className="flex justify-center -my-2">
            <ArrowDown className="w-5 h-5 text-slate-600" />
          </div>

          {/* Layer 4: Hardened Arti Tor Mesh & Bridges */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-emerald-500/30 hover:border-emerald-400/50 transition-all">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <span className="text-xs font-mono font-bold text-emerald-400 uppercase tracking-wider">
                Layer 2: Embedded Arti Tor v3 Client & Transports
              </span>
              <span className="text-[11px] font-mono text-slate-400">Pure-Rust + Patched Guardmgr + Lyrebird</span>
            </div>
            <p className="text-sm text-slate-300">
              Pure-Rust Arti 0.47 with custom upstream patches: eliminates <code className="text-xs font-mono text-emerald-300">AllGuardsDown</code> deadlocks via exponential jitter retries and prunes stale bridge entries. Lyrebird sidecars provide WebTunnel, Snowflake, and Obfs4 circumvention.
            </p>
          </div>

          <div className="flex justify-center -my-2">
            <ArrowDown className="w-5 h-5 text-slate-600" />
          </div>

          {/* Layer 5: Shielded Addressing & Cryptographic Storage */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-700/60 hover:border-slate-500/50 transition-all">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <span className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider">
                Layer 1: Shielded Identity (Hermes ID) & AVLT Vault
              </span>
              <span className="text-[11px] font-mono text-slate-400">97B Descriptor Encryption + Argon2id 64 MiB</span>
            </div>
            <p className="text-sm text-slate-300">
              Restricted Discovery encrypts onion descriptors on Tor HSDir nodes with ephemeral X25519 keys. Local state is stored in AVLT v2 vaults via Argon2id (64 MiB RAM, 3 iterations) and XChaCha20-Poly1305 with 4-phase atomic commit; RAM secrets are guarded via <code className="text-xs font-mono text-slate-200">MaskedMemory</code> XOR one-time pads.
            </p>
          </div>
        </div>

        {/* Upstream Hardening Highlights Card */}
        <div className="mt-16 grid md:grid-cols-2 gap-6">
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-white/10">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <h4 className="text-base font-bold text-white">Patched tor-guardmgr: Deadlock Elimination</h4>
            </div>
            <p className="text-sm text-slate-300 leading-relaxed">
              Standard Tor clients can stall indefinitely if bridge links flap, permanently flagging all primary guards down. Aura's custom vendor patch introduces exponential jitter retry loops with sample replenishment, ensuring the bootstrap state machine recovers autonomously without manual restarts.
            </p>
          </div>

          <div className="p-6 rounded-2xl bg-slate-900/60 border border-white/10">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                <Network className="w-5 h-5" />
              </div>
              <h4 className="text-base font-bold text-white">Per-Contact Circuit Isolation</h4>
            </div>
            <p className="text-sm text-slate-300 leading-relaxed">
              Every peer conversation maps to an independent <code className="text-cyan-300 font-mono text-xs">arti_client::IsolationToken</code>. Communicating with Contact A builds distinct 3-hop circuits completely disjoint from Contact B, preventing malicious middle relays from correlating contacts through shared circuits.
            </p>
          </div>
        </div>

      </div>
    </section>
  )
}
