import React from 'react'

export default function CommandDeck({ isOpen, onClose }) {
  const deckItems = [
    {
      num: "01",
      icon: "◈",
      name: "WHAT IS HERMES",
      desc: "Pure-Rust Arti Tor v3 client, stealth onion routing & lift-and-drop crate architecture.",
      href: "#what-is-hermes"
    },
    {
      num: "02",
      icon: "✦",
      name: "FLAWS & FIXES",
      desc: "Interactive 3D credential plates detailing our fixes for directory leaks, bridge deadlocks, and packet sizing.",
      href: "#flaws-and-fixes"
    },
    {
      num: "03",
      icon: "⌁",
      name: "PROTOCOL LAB",
      desc: "Live interactive simulators for 97B Hermes ID, 514B cell quantization, and CTP fountain streaming.",
      href: "#protocol-lab"
    },
    {
      num: "04",
      icon: "⬡",
      name: "THREAT MATRIX",
      desc: "Formal adversary models (ADV-1 to ADV-6) and mathematical defense invariants.",
      href: "#threat-matrix"
    },
    {
      num: "05",
      icon: "⚡",
      name: "DEVELOPER SDK",
      desc: "Runnable Rust recipes for embedding the standalone aura crate into custom daemons and agents.",
      href: "#developer-sdk"
    }
  ]

  const handleRowClick = (href) => {
    onClose()
    const target = document.querySelector(href)
    if (target) {
      target.scrollIntoView({ behavior: 'smooth' })
    }
  }

  return (
    <div className={`adc-command-deck ${isOpen ? 'open' : ''}`}>
      {/* Top Header */}
      <div className="adc-deck-top">
        <div className="brand">
          <div className="brand-icon-wrap">⬡</div>
          <div className="brand-title">
            <span className="brand-name">HERMES COMMAND DECK</span>
            <span className="brand-sub">AURA PRIVACY ENGINE v0.47</span>
          </div>
        </div>

        <button onClick={onClose} className="adc-deck-close" aria-label="Close Command Deck">
          <span>CLOSE [ESC]</span>
          <span>✕</span>
        </button>
      </div>

      {/* Rows */}
      <div className="adc-deck-rows">
        {deckItems.map((item) => (
          <div
            key={item.num}
            className="adc-deck-row"
            onClick={() => handleRowClick(item.href)}
          >
            <div className="adc-deck-left">
              <span className="adc-deck-num">{item.num}</span>
              <div className="adc-deck-icon">{item.icon}</div>
              <div className="adc-deck-name">{item.name}</div>
            </div>
            <div className="adc-deck-desc">{item.desc}</div>
          </div>
        ))}
      </div>

      {/* Footer bar */}
      <div className="adc-deck-footer">
        <div>TOR V3 ONION • CELL-ALIGNED HPAD • CONCURRENT FOUNTAIN TRANSFER</div>
        <div>PRESS ESCAPE OR CLICK ANY ROW TO NAVIGATE</div>
      </div>
    </div>
  )
}
