import React from 'react'

export default function AllianceBanner() {
  return (
    <section className="section">
      <div className="banner">
        <div className="banner-content">
          <div className="kicker">00 / SYSTEM DECOUPLING</div>
          <h2>The Lift-and-Drop Modularity Principle.</h2>
          <p>
            The foundational core of Hermes is <code style={{ color: 'var(--c)', fontFamily: "'DM Mono', monospace", background: 'rgba(16, 185, 129, 0.1)', padding: '2px 6px', borderRadius: '4px' }}>aura</code>: a decoupled, headless Rust crate with zero compile-time dependencies on Tauri, React, or any graphical interface. Any engineer can lift <code style={{ color: 'var(--c)' }}>aura</code> and drop it into autonomous command-line daemons, P2P file agents, or secure IoT gateways to gain decentralized Tor v3 onion routing and authenticated cipher suites instantly.
          </p>
        </div>
      </div>
    </section>
  )
}
