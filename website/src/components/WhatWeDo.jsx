import React from 'react'

export default function WhatWeDo() {
  return (
    <section id="what-is-hermes" className="section">
      <div className="section-head">
        <div>
          <div className="kicker">01 / CAPABILITIES &amp; ARCHITECTURE</div>
          <h2>Built for<br />sovereign privacy.</h2>
        </div>
        <p>
          We go beyond surface encryption. Hermes resolves the foundational metadata leaks, wire profiling vectors, and circuit transfer bottlenecks inherent in standard decentralized systems.
        </p>
      </div>

      <div className="cards">
        <article className="card">
          <div className="icon">◈</div>
          <h3>Shielded Identity &amp; Routing</h3>
          <p>
            Eliminates HSDir directory harvesting through canonical 97-byte handles and Layer-2 descriptor encryption. Ephemeral X25519 client-auth keys keep your hidden service completely invisible to untrusted directory relays.
          </p>
        </article>

        <article className="card">
          <div className="icon">✦</div>
          <h3>Cell Framing &amp; Murmur Cover</h3>
          <p>
            Standardizes wire payloads to exact 514-byte Tor link cell multiples (HPAD), completely defeating packet-size profiling. Continuous Poisson-distributed Murmur cover frames (μ=45s) mask conversational rhythms.
          </p>
        </article>

        <article className="card">
          <div className="icon">⌁</div>
          <h3>Concurrent Fountain CTP</h3>
          <p>
            Breaks free of Tor's 500-cell flow control bottlenecks using multi-circuit work-stealing and 4-cell rateless fountain erasure coding (T=1960B). Survives circuit drops with zero retransmission round-trips.
          </p>
        </article>
      </div>
    </section>
  )
}
