import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Shield, Lock, Terminal, ArrowRight, Zap, CheckCircle2 } from 'lucide-react';
import './WelcomeIntro.css';

const CIPHER_GLYPHS = '0123456789abcdefABCDEF!@#$%&*<>[]{}§±‡¶█▓░';
const TITLE_TEXT = 'H E R M E S';
const TOTAL_DURATION_MS = 3400; // Auto-dismiss after 3.4 seconds

export default function WelcomeIntro({ onFinish, torOnline = false, tor = null }) {
  const [displayText, setDisplayText] = useState('');
  const [isDecrypted, setIsDecrypted] = useState(false);
  const [progress, setProgress] = useState(0);
  const [isClosing, setIsClosing] = useState(false);
  const [step, setStep] = useState(0); // For telemetry lines
  const closingRef = useRef(false);

  // Smooth dismiss handler with transition
  const handleDismiss = useCallback(() => {
    if (closingRef.current) return;
    closingRef.current = true;
    setIsClosing(true);
    setTimeout(() => {
      if (onFinish) onFinish();
    }, 450);
  }, [onFinish]);

  // Keyboard dismiss (Escape, Enter, Space)
  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' || e.key === 'Enter' || e.key === ' ' || e.key === 'Tab') {
        e.preventDefault();
        handleDismiss();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [handleDismiss]);

  // Cipher Decrypt Animation for Hero Title
  useEffect(() => {
    const startTime = performance.now();
    const duration = 1200; // 1.2s scramble
    let animId;

    const updateScramble = (now) => {
      const elapsed = now - startTime;
      const pct = Math.min(1, elapsed / duration);
      const resolvedCount = Math.floor(pct * TITLE_TEXT.length);

      let scrambled = '';
      for (let i = 0; i < TITLE_TEXT.length; i++) {
        if (TITLE_TEXT[i] === ' ') {
          scrambled += ' ';
        } else if (i < resolvedCount) {
          scrambled += TITLE_TEXT[i];
        } else {
          const rand = CIPHER_GLYPHS[Math.floor(Math.random() * CIPHER_GLYPHS.length)];
          scrambled += rand;
        }
      }

      setDisplayText(scrambled);

      if (pct < 1) {
        animId = requestAnimationFrame(updateScramble);
      } else {
        setDisplayText(TITLE_TEXT);
        setIsDecrypted(true);
      }
    };

    const delayTimer = setTimeout(() => {
      animId = requestAnimationFrame(updateScramble);
    }, 250);

    return () => {
      clearTimeout(delayTimer);
      if (animId) cancelAnimationFrame(animId);
    };
  }, []);

  // Telemetry stepped progression
  useEffect(() => {
    const t1 = setTimeout(() => setStep(1), 500);
    const t2 = setTimeout(() => setStep(2), 1100);
    const t3 = setTimeout(() => setStep(3), 1700);
    const t4 = setTimeout(() => setStep(4), 2300);
    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
      clearTimeout(t3);
      clearTimeout(t4);
    };
  }, []);

  // Auto-progress bar and timer
  useEffect(() => {
    const start = performance.now();
    let frameId;

    const tick = (now) => {
      const elapsed = now - start;
      const pct = Math.min(100, (elapsed / TOTAL_DURATION_MS) * 100);
      setProgress(pct);

      if (pct < 100) {
        frameId = requestAnimationFrame(tick);
      } else {
        handleDismiss();
      }
    };

    frameId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frameId);
  }, [handleDismiss]);

  return (
    <div
      className="hermes-intro-overlay"
      data-closing={isClosing ? '' : undefined}
      onClick={handleDismiss}
      role="dialog"
      aria-modal="true"
      aria-label="Welcome to Hermes"
    >
      <div className="hermes-intro-glow" />
      <div className="hermes-intro-grid" />
      <div className="hermes-intro-scanline" />

      <div className="hermes-intro-container" onClick={(e) => e.stopPropagation()}>
        {/* Emblem Crest */}
        <div className="hermes-intro-emblem-wrap">
          <div className="hermes-intro-circuit-outer" />
          <div className="hermes-intro-circuit-inner" />
          <div className="hermes-intro-shield-halo" />
          <div className="hermes-intro-shield-box">
            <Shield size={40} color="var(--accent-ink, #38d6ac)" strokeWidth={2.2} />
          </div>
        </div>

        {/* Top Protocol Pill */}
        <div className="hermes-intro-badge">
          <span className="hermes-intro-badge-dot" />
          AURA CRYPTOGRAPHIC MESH v2.0
        </div>

        {/* Subtitle */}
        <div className="hermes-intro-subtitle">
          WELCOME TO
        </div>

        {/* Hero Title with Cipher Scramble Decryption */}
        <h1 className="hermes-intro-title">
          <span style={{ letterSpacing: '0.22em', fontFamily: isDecrypted ? 'var(--font-serif)' : 'var(--font-mono)' }}>
            {displayText || TITLE_TEXT}
          </span>
        </h1>

        {/* Core Pillars */}
        <div className="hermes-intro-pillars">
          <span className="hermes-intro-pillar-chip">TOR ONION MESH</span>
          <span className="hermes-intro-pillar-chip">ZERO-METADATA P2P</span>
          <span className="hermes-intro-pillar-chip">ARGON2ID + CHACHA20</span>
          <span className="hermes-intro-pillar-chip">POISSON COVER SYNTH</span>
        </div>

        {/* Live Armoring Telemetry Box */}
        <div className="hermes-intro-terminal">
          <div className={`hermes-intro-terminal-line ${step >= 1 ? 'ready' : ''}`}>
            <span>&gt; ZeroizeOnDrop Memory Armor &amp; KDF</span>
            <span className="hermes-intro-terminal-status">{step >= 1 ? '[INITIALIZED]' : '...'}</span>
          </div>
          <div className={`hermes-intro-terminal-line ${step >= 2 ? 'ready' : ''}`}>
            <span>&gt; Embedded Arti Onion Rendezvous</span>
            <span className="hermes-intro-terminal-status">
              {step >= 2 ? (torOnline ? '[ONLINE]' : '[ROUTING]') : '...'}
            </span>
          </div>
          <div className={`hermes-intro-terminal-line ${step >= 3 ? 'ready' : ''}`}>
            <span>&gt; Murmur Poisson Stochastic Dummy Engine</span>
            <span className="hermes-intro-terminal-status">{step >= 3 ? '[ENGAGED]' : '...'}</span>
          </div>
          <div className={`hermes-intro-terminal-line ${step >= 4 ? 'active' : ''}`}>
            <span>&gt; Node Protection &amp; Anti-Forensics</span>
            <span className="hermes-intro-terminal-status" style={{ color: 'var(--accent-ink)' }}>
              {step >= 4 ? '[ARMORED]' : '...'}
            </span>
          </div>
        </div>

        {/* Auto Progress Bar & Enter Prompt */}
        <div className="hermes-intro-footer">
          <div className="hermes-intro-progressbar">
            <div className="hermes-intro-progressfill" style={{ width: `${progress}%` }} />
          </div>
          <button
            type="button"
            className="hermes-intro-dismiss-btn"
            onClick={handleDismiss}
            title="Press Esc, Enter, or Click to proceed"
          >
            <span>ENTER CLIENT</span>
            <ArrowRight size={14} />
          </button>
        </div>
      </div>
    </div>
  );
}
