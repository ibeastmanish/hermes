import React, { useState, useEffect } from 'react'

export default function Navbar({ onOpenDeck }) {
  const [activeSection, setActiveSection] = useState('overview')

  useEffect(() => {
    const handleScroll = () => {
      const sections = ['overview', 'what-is-hermes', 'flaws-and-fixes', 'protocol-lab', 'threat-matrix', 'developer-sdk']
      const scrollPos = window.scrollY + 200

      for (const s of sections) {
        const el = document.getElementById(s)
        if (el) {
          const top = el.offsetTop
          const height = el.offsetHeight
          if (scrollPos >= top && scrollPos < top + height) {
            setActiveSection(s)
            break
          }
        }
      }
    }

    window.addEventListener('scroll', handleScroll)
    return () => window.removeEventListener('scroll', handleScroll)
  }, [])

  return (
    <nav className="nav">
      {/* Brand */}
      <a className="brand" href="#overview">
        <div className="brand-icon-wrap">⬡</div>
        <div className="brand-title">
          <span className="brand-name">HERMES</span>
          <span className="brand-sub">AURA ENGINE v0.47</span>
        </div>
        <div className="partner-badge">
          <span>TOR v3 ARTI</span>
        </div>
      </a>

      {/* Nav Links */}
      <div className="navlinks">
        <a 
          href="#overview" 
          className={activeSection === 'overview' ? 'active' : ''}
        >
          Overview
        </a>
        <a 
          href="#what-is-hermes" 
          className={activeSection === 'what-is-hermes' ? 'active' : ''}
        >
          Capabilities
        </a>
        <a 
          href="#flaws-and-fixes" 
          className={activeSection === 'flaws-and-fixes' ? 'active' : ''}
        >
          Flaws &amp; Fixes
        </a>
        <a 
          href="#protocol-lab" 
          className={activeSection === 'protocol-lab' ? 'active' : ''}
        >
          Protocol Lab
        </a>
        <a 
          href="#threat-matrix" 
          className={activeSection === 'threat-matrix' ? 'active' : ''}
        >
          Threat Model
        </a>
        <a 
          href="#developer-sdk" 
          className={activeSection === 'developer-sdk' ? 'active' : ''}
        >
          Dev SDK
        </a>
      </div>

      {/* Right Actions */}
      <div className="nav-right">
        <a className="navcta" href="#protocol-lab">
          LAUNCH LAB ↗
        </a>
        <button 
          onClick={onOpenDeck} 
          className="menu" 
          aria-label="Toggle Command Deck"
        >
          ☰ DECK
        </button>
      </div>
    </nav>
  )
}
