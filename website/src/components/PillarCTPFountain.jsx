import React, { useState } from 'react'
import { Radio, Zap, ShieldCheck, RefreshCw, AlertOctagon, CheckCircle2, ArrowRight, Gauge, Cpu } from 'lucide-react'

export default function PillarCTPFountain() {
  const [selectedMode, setSelectedMode] = useState('fountain')
  const [packetLoss, setPacketLoss] = useState(25)

  const modes = {
    standard: {
      name: "Standard Mode",
      circuits: 1,
      overhead: "0% Surplus",
      description: "Sequential 64 KiB chunks with stop-and-wait acknowledgments. Ideal for low-footprint text, audio notes, and small documents.",
      speed: "1x Baseline",
      resilience: "Vulnerable to Circuit Drop: 100% Stoppage on failure",
      color: "indigo"
    },
    turbo: {
      name: "Turbo Mode",
      circuits: 3,
      overhead: "0% Surplus",
      description: "Dynamic multi-circuit streaming using an atomic work-stealing queue and pre-allocated file sinks. Delivers 2-3x throughput.",
      speed: "2.8x Speedup",
      resilience: "Moderate: Survives circuit drops via queue re-scheduling with small timeout penalty",
      color: "cyan"
    },
    fountain: {
      name: "Fountain Mode",
      circuits: 4,
      overhead: "~35–50% Proactive Redundancy",
      description: "Rateless erasure symbols (T=1960B, calibrated to exactly 4 Tor cells) with GF(2) Gaussian elimination decoder. Zero tail latency.",
      speed: "3.2x Max Throughput",
      resilience: "Immune to Dropped Circuits: Complete transmission survival with 0 retransmission round-trips",
      color: "emerald"
    }
  }

  const activeMode = modes[selectedMode]

  return (
    <section id="ctp-fountain" className="py-24 relative border-t border-white/5 bg-slate-950/40">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-teal-500/10 border border-teal-500/20 text-teal-400 text-xs font-mono font-medium mb-4">
            <Radio className="w-3.5 h-3.5" />
            PILLAR 3: MULTI-CIRCUIT FOUNTAIN TRANSFER PROTOCOL
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            Concurrent Tor Transfer Protocol (CTP)
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            High-throughput file transmission over Tor onion services overcoming the 500-cell <code className="text-teal-300 font-mono">STREAMWINDOW</code> ceiling through multi-circuit parallelism and 4-cell rateless fountain erasure coding.
          </p>
        </div>

        {/* 3 Modes Grid */}
        <div className="grid md:grid-cols-3 gap-6 mb-16">
          {/* Standard */}
          <div 
            onClick={() => setSelectedMode('standard')}
            className={`p-6 rounded-2xl cursor-pointer transition-all border ${
              selectedMode === 'standard' 
                ? 'bg-slate-900 border-indigo-500/50 shadow-xl shadow-indigo-950/40 ring-1 ring-indigo-500/40' 
                : 'bg-slate-900/60 border-white/10 hover:border-white/20'
            }`}
          >
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-mono text-indigo-400 uppercase font-bold">Mode 01</span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-white/5 text-slate-300">1 Circuit</span>
            </div>
            <h3 className="text-lg font-bold text-white mb-2">Standard Engine</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              64 KiB chunks (<code className="text-indigo-300 font-mono">HCTP</code>) with stop-and-wait ACKs. Minimal memory footprint, 0% data overhead.
            </p>
            <div className="pt-3 border-t border-white/5 flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400">Overhead:</span>
              <span className="text-white font-semibold">0% Surplus</span>
            </div>
          </div>

          {/* Turbo */}
          <div 
            onClick={() => setSelectedMode('turbo')}
            className={`p-6 rounded-2xl cursor-pointer transition-all border ${
              selectedMode === 'turbo' 
                ? 'bg-slate-900 border-cyan-500/50 shadow-xl shadow-cyan-950/40 ring-1 ring-cyan-500/40' 
                : 'bg-slate-900/60 border-white/10 hover:border-white/20'
            }`}
          >
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-mono text-cyan-400 uppercase font-bold">Mode 02</span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300">2–3 Circuits</span>
            </div>
            <h3 className="text-lg font-bold text-white mb-2">Turbo Engine</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              Work-stealing atomic queue spreading 64 KiB chunks across parallel circuits with pre-allocated file sinks. 2–3× speedup.
            </p>
            <div className="pt-3 border-t border-white/5 flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400">Overhead:</span>
              <span className="text-white font-semibold">0% Surplus</span>
            </div>
          </div>

          {/* Fountain */}
          <div 
            onClick={() => setSelectedMode('fountain')}
            className={`p-6 rounded-2xl cursor-pointer transition-all border ${
              selectedMode === 'fountain' 
                ? 'bg-slate-900 border-emerald-500/50 shadow-xl shadow-emerald-950/40 ring-1 ring-emerald-500/40 glow-emerald' 
                : 'bg-slate-900/60 border-white/10 hover:border-white/20'
            }`}
          >
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-mono text-emerald-400 uppercase font-bold">Mode 03 (Flagship)</span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300">2–4 Circuits</span>
            </div>
            <h3 className="text-lg font-bold text-white mb-2">Fountain Engine</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              4-cell aligned rateless symbols (<code className="text-emerald-300 font-mono">T=1960B</code>) and GF(2) elimination. Complete survival with zero retransmissions.
            </p>
            <div className="pt-3 border-t border-white/5 flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400">Survives Circuit Drop:</span>
              <span className="text-emerald-400 font-bold">100% Instant</span>
            </div>
          </div>
        </div>

        {/* 4-Cell Alignment Diagram Box */}
        <div className="mb-16 p-6 sm:p-8 rounded-2xl bg-slate-900/70 border border-white/10">
          <div className="flex items-center justify-between mb-6">
            <div>
              <span className="text-xs font-mono text-teal-400 uppercase tracking-wider font-semibold">
                Wire Frame Geometry
              </span>
              <h3 className="text-lg font-bold text-white">4-Cell Aligned Fountain Frame (1,992 Bytes)</h3>
            </div>
            <span className="text-xs font-mono px-2.5 py-1 rounded bg-teal-500/10 text-teal-300 border border-teal-500/20">
              Exact 4 × 498 B
            </span>
          </div>

          {/* 4-cell visual wire representation */}
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-center font-mono text-xs mb-4">
            <div className="p-3 rounded-lg bg-teal-950/50 border border-teal-500/30 text-teal-300">
              <div className="font-bold text-white">Tor Cell #1</div>
              <div className="text-[10px] text-teal-400 mt-1">498 B Data</div>
            </div>
            <div className="p-3 rounded-lg bg-teal-950/50 border border-teal-500/30 text-teal-300">
              <div className="font-bold text-white">Tor Cell #2</div>
              <div className="text-[10px] text-teal-400 mt-1">498 B Data</div>
            </div>
            <div className="p-3 rounded-lg bg-teal-950/50 border border-teal-500/30 text-teal-300">
              <div className="font-bold text-white">Tor Cell #3</div>
              <div className="text-[10px] text-teal-400 mt-1">498 B Data</div>
            </div>
            <div className="p-3 rounded-lg bg-teal-950/50 border border-teal-500/30 text-teal-300">
              <div className="font-bold text-white">Tor Cell #4</div>
              <div className="text-[10px] text-teal-400 mt-1">498 B Data</div>
            </div>
          </div>

          <div className="p-3 rounded-xl bg-slate-950 border border-white/5 font-mono text-xs text-slate-300">
            <code className="text-teal-300">[Type: 1B]</code> + <code className="text-indigo-300">[TransferID: 8B]</code> + <code className="text-cyan-300">[SBN: 1B]</code> + <code className="text-slate-300">[ESI: 3B]</code> + <strong className="text-emerald-400">[Symbol Payload T: 1960B]</strong> + <code className="text-purple-300">[AEAD Tag: 16B]</code> + <code className="text-slate-500">[Pad: 3B]</code> = <strong className="text-white">1,992 Bytes</strong>
          </div>
        </div>

        {/* Interactive Mode & Flap Simulator */}
        <div className="rounded-2xl bg-gradient-to-b from-slate-900 to-slate-950 border border-teal-500/30 shadow-2xl p-6 sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-white/10">
            <div>
              <div className="flex items-center gap-2">
                <Gauge className="w-5 h-5 text-teal-400" />
                <h3 className="text-xl font-bold text-white">Interactive Circuit Flap & Recovery Simulator</h3>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                Simulate how each CTP engine responds when intermediate Tor circuits experience jitter, latency spikes, or sudden drops.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-slate-400">Active Mode:</span>
              <span className="text-xs font-mono px-3 py-1 rounded bg-teal-500/10 text-teal-300 border border-teal-500/30 uppercase font-bold">
                {activeMode.name}
              </span>
            </div>
          </div>

          {/* Slider for simulated packet loss / circuit flap */}
          <div className="py-6">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <label className="text-xs font-mono text-slate-300 uppercase tracking-wide">
                Simulated Circuit Drop / Jitter Severity:
              </label>
              <span className="text-sm font-mono font-bold text-teal-400 bg-slate-950 px-3 py-1 rounded border border-white/10">
                {packetLoss}% Failure Probability
              </span>
            </div>
            <input
              type="range"
              min="0"
              max="50"
              value={packetLoss}
              onChange={(e) => setPacketLoss(Number(e.target.value))}
              className="w-full h-2 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-teal-500"
            />
          </div>

          {/* Simulated Circuit Streams */}
          <div className="grid sm:grid-cols-3 gap-4 mb-6">
            <div className="p-4 rounded-xl bg-slate-950 border border-white/10">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-slate-400">Circuit #0 (Primary)</span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400">ACTIVE</span>
              </div>
              <div className="h-2 rounded-full bg-emerald-500/30 overflow-hidden">
                <div className="h-full bg-emerald-400 w-full animate-pulse" />
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-2">Signed Manifest & Stream Dispatch</div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-white/10">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-slate-400">Circuit #1 (Auxiliary)</span>
                <span className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                  selectedMode === 'standard' 
                    ? 'bg-slate-800 text-slate-500' 
                    : 'bg-emerald-500/10 text-emerald-400'
                }`}>
                  {selectedMode === 'standard' ? 'UNUSED' : 'ACTIVE'}
                </span>
              </div>
              <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                <div className={`h-full ${selectedMode === 'standard' ? 'w-0' : 'w-4/5 bg-cyan-400 animate-pulse'}`} />
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-2">
                {selectedMode === 'standard' ? 'Single circuit mode' : 'HMAC transfer_auth_key joined'}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-white/10">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-slate-400">Circuit #2 (Auxiliary)</span>
                <span className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                  packetLoss > 20 
                    ? 'bg-red-500/10 text-red-400' 
                    : selectedMode === 'standard' 
                    ? 'bg-slate-800 text-slate-500' 
                    : 'bg-emerald-500/10 text-emerald-400'
                }`}>
                  {packetLoss > 20 ? 'DROPPED / FLAPPING' : selectedMode === 'standard' ? 'UNUSED' : 'ACTIVE'}
                </span>
              </div>
              <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                <div className={`h-full ${
                  packetLoss > 20 ? 'w-1/3 bg-red-400' : selectedMode === 'standard' ? 'w-0' : 'w-full bg-teal-400 animate-pulse'
                }`} />
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-2">
                {packetLoss > 20 ? 'Intermediate rendezvous relay teardown' : 'Auxiliary circuit in-flight'}
              </div>
            </div>
          </div>

          {/* Outcome Status Banner */}
          <div className={`p-4 rounded-xl border font-mono text-xs ${
            selectedMode === 'fountain'
              ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300'
              : selectedMode === 'turbo'
              ? 'bg-cyan-950/40 border-cyan-500/40 text-cyan-300'
              : 'bg-indigo-950/40 border-indigo-500/40 text-indigo-300'
          }`}>
            <div className="font-bold text-white mb-1">
              Mode Behavior Under Current Conditions:
            </div>
            {selectedMode === 'fountain' && (
              <p>
                ✓ <strong>Zero Retransmissions Required:</strong> The GF(2) Gaussian elimination decoder reconstructs the entire file from surviving symbols across remaining circuits. The dropped circuit causes 0 stalled seconds or head-of-line blocking!
              </p>
            )}
            {selectedMode === 'turbo' && (
              <p>
                ⚠ <strong>Work-Stealing Failover:</strong> Unacknowledged 64 KiB chunks assigned to the dropped circuit are re-queued to surviving circuits after timeout expiration (BDP backoff).
              </p>
            )}
            {selectedMode === 'standard' && (
              <p>
                ✕ <strong>Transmission Halted on Drop:</strong> The single TCP stream blocks waiting for Tor rendezvous renegotiation. Retransmission penalty is 100% of unacknowledged window.
              </p>
            )}
          </div>

        </div>

      </div>
    </section>
  )
}
