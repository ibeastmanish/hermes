import React, { useState } from 'react'
import { Layers, ShieldCheck, Activity, Cpu, Sliders, AlertTriangle, Clock, ArrowRight } from 'lucide-react'

export default function PillarWireFraming() {
  const [payloadSize, setPayloadSize] = useState(140)

  // Tor cell math
  const TOR_CELL_DATA_LEN = 498 // usable per 514-byte cell
  
  const calculatePaddedSize = (len) => {
    const CELL = TOR_CELL_DATA_LEN
    if (len <= CELL) return CELL
    if (len <= 2 * CELL) return 2 * CELL
    if (len <= 4 * CELL) return 4 * CELL
    if (len <= 8 * CELL) return 8 * CELL
    if (len <= 16 * CELL) return 16 * CELL
    if (len <= 32 * CELL) return 32 * CELL
    if (len <= 64 * CELL) return 64 * CELL
    if (len <= 128 * CELL) return 128 * CELL
    if (len <= 256 * CELL) return 256 * CELL
    if (len <= 512 * CELL) return 512 * CELL
    const bucket = 512 * CELL
    return Math.ceil(len / bucket) * bucket
  }

  const paddedSize = calculatePaddedSize(payloadSize)
  const cellCount = Math.ceil(paddedSize / TOR_CELL_DATA_LEN)
  const wireBytesTotal = cellCount * 514 // including link headers
  const paddingBytes = paddedSize - payloadSize
  const paddingRatio = ((paddingBytes / paddedSize) * 100).toFixed(1)

  return (
    <section id="wire-framing" className="py-24 relative border-t border-white/5">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-indigo-500/10 border border-indigo-500/20 text-indigo-400 text-xs font-mono font-medium mb-4">
            <Layers className="w-3.5 h-3.5" />
            PILLAR 2: CELL-ALIGNED WIRE FRAMING & COVER TRAFFIC
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            HPAD 514B Framing & Murmur Engine
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            Eliminating packet-size signatures and conversational timing correlation via discrete geometric Tor link cell quantization and continuous Poisson cover traffic.
          </p>
        </div>

        {/* Technical Explainer Grid */}
        <div className="grid lg:grid-cols-3 gap-6 mb-16">
          {/* Card 1: 514B Anatomy */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-white/10">
            <div className="text-xs font-mono text-indigo-400 uppercase tracking-wider mb-2">
              Transport Geometry
            </div>
            <h3 className="text-lg font-bold text-white mb-3">514-Byte Link Cell Anatomy</h3>
            <p className="text-xs text-slate-300 leading-relaxed mb-4">
              Tor transports all circuit data across the internet in fixed 514-byte cells:
            </p>
            <div className="space-y-1.5 font-mono text-xs mb-4">
              <div className="p-2 rounded bg-slate-950 border border-white/5 flex justify-between">
                <span className="text-slate-400">Link Header:</span>
                <span className="text-indigo-400">14 Bytes</span>
              </div>
              <div className="p-2 rounded bg-slate-950 border border-white/5 flex justify-between">
                <span className="text-slate-400">Relay Header:</span>
                <span className="text-indigo-400">2 Bytes</span>
              </div>
              <div className="p-2 rounded bg-emerald-950/40 border border-emerald-500/30 flex justify-between">
                <span className="text-emerald-300">Usable Relay Data:</span>
                <span className="text-emerald-400 font-bold">498 Bytes</span>
              </div>
            </div>
            <p className="text-xs text-slate-400">
              Unpadded protocols emit fractional cells, allowing ISP observers to profile message lengths with precision.
            </p>
          </div>

          {/* Card 2: Zero-Heap Stack Drain */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-white/10">
            <div className="text-xs font-mono text-cyan-400 uppercase tracking-wider mb-2">
              Ingress Anti-DoS
            </div>
            <h3 className="text-lg font-bold text-white mb-3">Zero-Heap Stack Drain</h3>
            <p className="text-xs text-slate-300 leading-relaxed mb-4">
              To defend against Slowloris socket exhaustion and memory bloat:
            </p>
            <ul className="space-y-2 text-xs text-slate-300 font-mono">
              <li className="flex items-start gap-1.5">
                <span className="text-cyan-400 font-bold">▶</span>
                <span><strong>128-Permit Semaphore:</strong> Caps concurrent incoming streams strictly.</span>
              </li>
              <li className="flex items-start gap-1.5">
                <span className="text-cyan-400 font-bold">▶</span>
                <span><strong>5s Header Deadline:</strong> Drops stalling sockets before memory allocation.</span>
              </li>
              <li className="flex items-start gap-1.5">
                <span className="text-cyan-400 font-bold">▶</span>
                <span><strong>Stack Drain:</strong> Exceeded frames drained on stack; zero heap reallocation.</span>
              </li>
            </ul>
          </div>

          {/* Card 3: Murmur Cover Traffic */}
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-white/10">
            <div className="text-xs font-mono text-teal-400 uppercase tracking-wider mb-2">
              Timing Defense
            </div>
            <h3 className="text-lg font-bold text-white mb-3">Murmur Cover Engine</h3>
            <p className="text-xs text-slate-300 leading-relaxed mb-4">
              Active sessions continuously emit cell-aligned dummy frames (<code className="text-teal-300 font-mono">0x01</code>) sampled via inverse-CDF from a continuous truncated exponential distribution:
            </p>
            <div className="p-2.5 rounded bg-slate-950 border border-white/5 font-mono text-[11px] text-teal-300 mb-3 text-center">
              T = -μ ln(e^(-a/μ) - U(e^(-a/μ) - e^(-b/μ)))
            </div>
            <p className="text-xs text-slate-400">
              Mean <code className="text-white font-mono">μ = 45s</code> truncated between <code className="text-white font-mono">[15s, 90s]</code>. Eliminates artificial boundary spikes and blinds statistical timing correlation.
            </p>
          </div>
        </div>

        {/* Interactive Quantizer Tool */}
        <div className="rounded-2xl bg-gradient-to-b from-slate-900 to-slate-950 border border-indigo-500/30 shadow-2xl p-6 sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-white/10">
            <div>
              <div className="flex items-center gap-2">
                <Sliders className="w-5 h-5 text-indigo-400" />
                <h3 className="text-xl font-bold text-white">Tor Link Cell Quantization Simulator</h3>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                Adjust the application payload size to see how HPAD maps data into discrete 514-byte Tor link cells.
              </p>
            </div>
            <div className="text-xs font-mono px-3 py-1.5 rounded-lg bg-indigo-500/10 text-indigo-300 border border-indigo-500/30">
              Protocol: HPAD (Magic: 0x48504144)
            </div>
          </div>

          {/* Slider & Presets */}
          <div className="py-6">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <label className="text-xs font-mono text-slate-300 uppercase tracking-wide">
                Application Message Size:
              </label>
              <div className="flex items-center gap-2">
                <span className="text-sm font-mono font-bold text-emerald-400 bg-slate-950 px-3 py-1 rounded border border-white/10">
                  {payloadSize.toLocaleString()} Bytes
                </span>
              </div>
            </div>

            <input
              type="range"
              min="1"
              max="5000"
              value={payloadSize}
              onChange={(e) => setPayloadSize(Number(e.target.value))}
              className="w-full h-2 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-indigo-500"
            />

            <div className="flex flex-wrap gap-2 mt-4 text-xs font-mono">
              <span className="text-slate-400 py-1">Presets:</span>
              <button
                onClick={() => setPayloadSize(14)}
                className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 border border-white/5 text-slate-300"
              >
                "Hello" (14 B)
              </button>
              <button
                onClick={() => setPayloadSize(320)}
                className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 border border-white/5 text-slate-300"
              >
                Short Text (320 B)
              </button>
              <button
                onClick={() => setPayloadSize(850)}
                className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 border border-white/5 text-slate-300"
              >
                Long Message (850 B)
              </button>
              <button
                onClick={() => setPayloadSize(1800)}
                className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 border border-white/5 text-slate-300"
              >
                PGP Envelope (1.8 KiB)
              </button>
              <button
                onClick={() => setPayloadSize(3900)}
                className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 border border-white/5 text-slate-300"
              >
                Signed Bundle (3.9 KiB)
              </button>
            </div>
          </div>

          {/* Quantization Metrics Grid */}
          <div className="grid sm:grid-cols-4 gap-4 mb-8">
            <div className="p-4 rounded-xl bg-slate-950 border border-white/10">
              <div className="text-xs font-mono text-slate-400 mb-1">Target Padded Size:</div>
              <div className="text-xl font-mono font-bold text-white">
                {paddedSize.toLocaleString()} <span className="text-xs text-slate-400 font-normal">Bytes</span>
              </div>
              <div className="text-[11px] text-indigo-400 font-mono mt-1">Exact n × 498B multiple</div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-white/10">
              <div className="text-xs font-mono text-slate-400 mb-1">Transmitted Tor Cells:</div>
              <div className="text-xl font-mono font-bold text-emerald-400">
                {cellCount} <span className="text-xs text-slate-400 font-normal">Cells</span>
              </div>
              <div className="text-[11px] text-emerald-300 font-mono mt-1">Zero trailing runt cells</div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-white/10">
              <div className="text-xs font-mono text-slate-400 mb-1">CSPRNG Padding Added:</div>
              <div className="text-xl font-mono font-bold text-cyan-400">
                {paddingBytes.toLocaleString()} <span className="text-xs text-slate-400 font-normal">Bytes</span>
              </div>
              <div className="text-[11px] text-slate-400 font-mono mt-1">{paddingRatio}% noise injected</div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-white/10">
              <div className="text-xs font-mono text-slate-400 mb-1">Total Link Wire Size:</div>
              <div className="text-xl font-mono font-bold text-teal-400">
                {wireBytesTotal.toLocaleString()} <span className="text-xs text-slate-400 font-normal">Bytes</span>
              </div>
              <div className="text-[11px] text-slate-400 font-mono mt-1">Includes 14B Link Headers</div>
            </div>
          </div>

          {/* Visual Tor Cells On The Wire */}
          <div className="p-5 rounded-xl bg-slate-950 border border-indigo-500/20">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-mono text-slate-300 uppercase font-semibold">
                Wire Pattern Observed by Passive ISP:
              </span>
              <span className="text-[11px] font-mono text-emerald-400">
                Uniform 514-Byte Link Cell Burst
              </span>
            </div>

            {/* Cell visualizer blocks */}
            <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-8 gap-2">
              {Array.from({ length: Math.min(cellCount, 16) }).map((_, i) => (
                <div
                  key={i}
                  className="p-2.5 rounded-lg bg-gradient-to-b from-indigo-950/60 to-slate-900 border border-indigo-500/30 text-center font-mono text-xs"
                >
                  <div className="text-indigo-300 font-bold">Cell #{i + 1}</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">514 Bytes</div>
                  <div className="mt-1.5 h-1.5 rounded-full bg-emerald-500/40 overflow-hidden">
                    <div className="h-full bg-emerald-400 rounded-full w-full" />
                  </div>
                </div>
              ))}
            </div>

            {cellCount > 16 && (
              <div className="text-center font-mono text-xs text-slate-400 mt-3">
                + {cellCount - 16} additional 514-byte cells in burst
              </div>
            )}
          </div>

        </div>

      </div>
    </section>
  )
}
