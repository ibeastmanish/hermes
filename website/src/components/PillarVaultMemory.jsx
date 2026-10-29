import React from 'react'
import { Lock, ShieldCheck, Database, HardDrive, Cpu, Terminal, RefreshCw, KeyRound, CheckCircle2 } from 'lucide-react'

export default function PillarVaultMemory() {
  return (
    <section id="vault-guard" className="py-24 relative border-t border-white/5">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-mono font-medium mb-4">
            <Lock className="w-3.5 h-3.5" />
            PILLAR 4: ZERO-TRUST STORAGE & MEMORY PROTECTION
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            AVLT Vault & Memory Guard
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            Protecting identity keys and private credentials at rest via GPU-resistant Argon2id KDF, authenticated AEAD ciphers with 4-phase atomic commits, and in-memory XOR anti-forensic pads.
          </p>
        </div>

        {/* 2 Big Pillars: Disk Storage vs Memory Guard */}
        <div className="grid lg:grid-cols-2 gap-8 mb-16">
          
          {/* Card 1: AVLT Local Storage */}
          <div className="p-6 sm:p-8 rounded-2xl bg-slate-900/60 border border-emerald-500/30 shadow-xl">
            <div className="flex items-center gap-3 text-emerald-400 font-mono text-sm font-semibold mb-4">
              <HardDrive className="w-5 h-5" />
              <span>AUTHENTICATED LOCAL STORAGE: AVLT v2</span>
            </div>
            <h3 className="text-xl font-bold text-white mb-3">
              Zero Plaintext on Disk & Hardware Commit
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed mb-6">
              Aura stores PGP private keys, contacts, and chat histories under a zero-trust model. Keys are derived in RAM on demand, never persisted to disk unencrypted:
            </p>

            <div className="space-y-3 font-mono text-xs">
              <div className="p-3 rounded-xl bg-slate-950 border border-white/5 flex items-center justify-between">
                <div>
                  <span className="text-slate-400">KDF Algorithm:</span>
                  <div className="text-white font-bold">Argon2id (Memory-Hard)</div>
                </div>
                <span className="text-emerald-400 bg-emerald-500/10 px-2 py-1 rounded border border-emerald-500/20">
                  64 MiB RAM, 3 Passes
                </span>
              </div>

              <div className="p-3 rounded-xl bg-slate-950 border border-white/5 flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Authenticated Cipher:</span>
                  <div className="text-white font-bold">XChaCha20-Poly1305</div>
                </div>
                <span className="text-cyan-400 bg-cyan-500/10 px-2 py-1 rounded border border-cyan-500/20">
                  192-bit Extended Nonce
                </span>
              </div>

              <div className="p-3 rounded-xl bg-slate-950 border border-white/5 flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Header AAD Binding:</span>
                  <div className="text-white font-bold">60-Byte Header Bound</div>
                </div>
                <span className="text-indigo-400 bg-indigo-500/10 px-2 py-1 rounded border border-indigo-500/20">
                  Tamper Proof
                </span>
              </div>
            </div>
          </div>

          {/* Card 2: In-Memory Anti-Forensics */}
          <div className="p-6 sm:p-8 rounded-2xl bg-slate-900/60 border border-cyan-500/30 shadow-xl">
            <div className="flex items-center gap-3 text-cyan-400 font-mono text-sm font-semibold mb-4">
              <Cpu className="w-5 h-5" />
              <span>IN-MEMORY ANTI-FORENSICS: MASKEDMEMORY</span>
            </div>
            <h3 className="text-xl font-bold text-white mb-3">
              RAM Scrubbing & Random XOR Splitting
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed mb-6">
              Holding secrets in memory as contiguous byte arrays exposes them to cold-boot DRAM extraction and swap-file scraping. Aura wraps secrets in <code className="text-cyan-300 font-mono">MaskedMemory</code>:
            </p>

            <div className="space-y-3 font-mono text-xs">
              <div className="p-3 rounded-xl bg-slate-950 border border-white/5 flex items-center justify-between">
                <div>
                  <span className="text-slate-400">RAM XOR Obfuscation:</span>
                  <div className="text-white font-bold">M = D ⊕ K (One-Time Pad)</div>
                </div>
                <span className="text-cyan-400 bg-cyan-500/10 px-2 py-1 rounded border border-cyan-500/20">
                  2 Disjoint Buffers
                </span>
              </div>

              <div className="p-3 rounded-xl bg-slate-950 border border-white/5 flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Destruction on Drop:</span>
                  <div className="text-white font-bold">ZeroizeOnDrop Handler</div>
                </div>
                <span className="text-emerald-400 bg-emerald-500/10 px-2 py-1 rounded border border-emerald-500/20">
                  0x00 RAM Overwrite
                </span>
              </div>

              <div className="p-3 rounded-xl bg-slate-950 border border-white/5 flex items-center justify-between">
                <div>
                  <span className="text-slate-400">Anti-Debugging Check:</span>
                  <div className="text-white font-bold">Win32 IsDebuggerPresent</div>
                </div>
                <span className="text-red-400 bg-red-500/10 px-2 py-1 rounded border border-red-500/20">
                  Instant Abort
                </span>
              </div>
            </div>
          </div>

        </div>

        {/* 4-Phase Atomic Commit Sequence Diagram */}
        <div className="p-6 sm:p-8 rounded-2xl bg-slate-900/70 border border-white/10">
          <div className="flex items-center justify-between mb-6">
            <div>
              <span className="text-xs font-mono text-emerald-400 uppercase tracking-wider font-semibold">
                Crash Resilience Guarantee
              </span>
              <h3 className="text-lg font-bold text-white">4-Phase Atomic Commit Pipeline</h3>
            </div>
            <span className="text-xs font-mono px-2.5 py-1 rounded bg-white/5 text-slate-300">
              Zero Key Corruption
            </span>
          </div>

          <div className="grid sm:grid-cols-4 gap-4 text-xs font-mono">
            <div className="p-4 rounded-xl bg-slate-950 border border-white/5">
              <div className="text-emerald-400 font-bold mb-1">Phase 1: Perms</div>
              <div className="text-white font-semibold mb-2">Check Directories</div>
              <p className="text-[11px] text-slate-400 font-sans">
                Validates parent directory existence and configures POSIX <code className="text-xs font-mono text-emerald-300">0o700</code> permission masks.
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-white/5">
              <div className="text-cyan-400 font-bold mb-1">Phase 2: Staging</div>
              <div className="text-white font-semibold mb-2">Write to .vault-tmp</div>
              <p className="text-[11px] text-slate-400 font-sans">
                Writes 60B AVLT header and encrypted ciphertext to a temporary sibling file with <code className="text-xs font-mono text-cyan-300">0o600</code> mode.
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-white/5">
              <div className="text-indigo-400 font-bold mb-1">Phase 3: Hardware Sync</div>
              <div className="text-white font-semibold mb-2">fsync / FlushBuffers</div>
              <p className="text-[11px] text-slate-400 font-sans">
                Executes <code className="text-xs font-mono text-indigo-300">sync_all()</code> to force OS and drive hardware controllers to physically flush platters/NAND.
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-emerald-500/30 glow-emerald">
              <div className="text-emerald-400 font-bold mb-1">Phase 4: Atomic Commit</div>
              <div className="text-white font-semibold mb-2">Atomic Rename</div>
              <p className="text-[11px] text-slate-400 font-sans">
                Calls atomic rename (<code className="text-xs font-mono text-emerald-300">.vault-tmp</code> → <code className="text-xs font-mono text-emerald-300">.vault</code>). Single filesystem transaction replaces the file with zero corruption risk.
              </p>
            </div>
          </div>
        </div>

      </div>
    </section>
  )
}
