import React, { useState } from 'react';
import { AlertCircle, Clock, Calendar, ShieldAlert, Copy, Check } from 'lucide-react';
import { parseFormattedError } from '../licenseErrors';

export default function LicenseErrorBanner({ error, onCopyActualHwid }) {
  const [copiedHwid, setCopiedHwid] = useState(false);
  const parsed = parseFormattedError(error);
  if (!parsed) return null;

  const handleCopy = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedHwid(true);
      setTimeout(() => setCopiedHwid(false), 2000);
      if (onCopyActualHwid) onCopyActualHwid(text);
    } catch {
      // Clipboard write unavailable in current context.
    }
  };

  return (
    <div
      role="alert"
      aria-live="polite"
      style={{
        background: 'var(--error-wash, rgba(226, 102, 63, 0.14))',
        border: '1px solid var(--error-line, rgba(226, 102, 63, 0.35))',
        borderRadius: '10px',
        padding: '0.85rem 1rem',
        color: 'var(--error, #e2663f)',
        display: 'flex',
        flexDirection: 'column',
        gap: '0.65rem',
        boxShadow: '0 4px 16px rgba(0, 0, 0, 0.25)',
        wordBreak: 'break-word',
        overflowWrap: 'anywhere'
      }}
    >
      {/* Header Row */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '0.5rem',
        flexWrap: 'wrap'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <AlertCircle size={16} style={{ flexShrink: 0, color: 'var(--error, #e2663f)' }} />
          <span style={{ fontWeight: 600, fontSize: '0.85rem', color: 'var(--error, #e2663f)' }}>
            {parsed.title}
          </span>
        </div>
        {parsed.badge && (
          <span style={{
            fontSize: '0.7rem',
            fontWeight: 600,
            background: 'rgba(226, 102, 63, 0.22)',
            border: '1px solid rgba(226, 102, 63, 0.4)',
            color: 'var(--error, #e2663f)',
            padding: '2px 8px',
            borderRadius: '999px',
            letterSpacing: '0.02em',
            textTransform: 'uppercase'
          }}>
            {parsed.badge}
          </span>
        )}
      </div>

      {/* Structured Details Box for Expired */}
      {parsed.type === 'expired' && parsed.expiryDate && (
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
          gap: '0.6rem',
          background: 'rgba(0, 0, 0, 0.35)',
          padding: '0.6rem 0.75rem',
          borderRadius: '7px',
          border: '1px solid rgba(226, 102, 63, 0.2)'
        }}>
          <div>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
              color: 'var(--text-secondary, #94a39c)',
              fontSize: '0.7rem',
              textTransform: 'uppercase',
              letterSpacing: '0.04em',
              marginBottom: '3px'
            }}>
              <Calendar size={12} />
              <span>Expired On</span>
            </div>
            <div style={{
              fontFamily: 'var(--font-mono, monospace)',
              fontSize: '0.8rem',
              fontWeight: 600,
              color: 'var(--text-primary, #e8ece8)'
            }}>
              {parsed.expiryDate}
            </div>
          </div>

          <div>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
              color: 'var(--text-secondary, #94a39c)',
              fontSize: '0.7rem',
              textTransform: 'uppercase',
              letterSpacing: '0.04em',
              marginBottom: '3px'
            }}>
              <Clock size={12} />
              <span>Current System Time</span>
            </div>
            <div style={{
              fontFamily: 'var(--font-mono, monospace)',
              fontSize: '0.8rem',
              fontWeight: 600,
              color: 'var(--text-primary, #e8ece8)'
            }}>
              {parsed.currentDate}
            </div>
          </div>
        </div>
      )}

      {/* Structured Details Box for Clock Rollback */}
      {parsed.type === 'clock_rollback' && (
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
          gap: '0.6rem',
          background: 'rgba(0, 0, 0, 0.35)',
          padding: '0.6rem 0.75rem',
          borderRadius: '7px',
          border: '1px solid rgba(226, 102, 63, 0.2)'
        }}>
          <div>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
              color: 'var(--text-secondary, #94a39c)',
              fontSize: '0.7rem',
              textTransform: 'uppercase',
              marginBottom: '3px'
            }}>
              <Clock size={12} />
              <span>Current System Clock</span>
            </div>
            <div style={{ fontFamily: 'var(--font-mono, monospace)', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-primary, #e8ece8)' }}>
              {parsed.currentDate}
            </div>
          </div>
          <div>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
              color: 'var(--text-secondary, #94a39c)',
              fontSize: '0.7rem',
              textTransform: 'uppercase',
              marginBottom: '3px'
            }}>
              <ShieldAlert size={12} />
              <span>Monotonic Ledger Time ({parsed.skewText})</span>
            </div>
            <div style={{ fontFamily: 'var(--font-mono, monospace)', fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-primary, #e8ece8)' }}>
              {parsed.recordedDate}
            </div>
          </div>
        </div>
      )}

      {/* Structured Details Box for HWID Mismatch */}
      {parsed.type === 'hwid_mismatch' && (
        <div style={{
          background: 'rgba(0, 0, 0, 0.35)',
          padding: '0.6rem 0.75rem',
          borderRadius: '7px',
          border: '1px solid rgba(226, 102, 63, 0.2)',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.5rem',
          fontSize: '0.76rem'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '4px' }}>
            <span style={{ color: 'var(--text-secondary, #94a39c)' }}>Certificate Target HWID:</span>
            <code style={{ fontFamily: 'var(--font-mono, monospace)', color: 'var(--text-primary, #e8ece8)', background: 'rgba(0,0,0,0.4)', padding: '2px 6px', borderRadius: '4px', letterSpacing: '0.04em' }}>
              {parsed.expectedHwid}
            </code>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '4px' }}>
            <span style={{ color: 'var(--text-secondary, #94a39c)' }}>This Device HWID:</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <code style={{ fontFamily: 'var(--font-mono, monospace)', color: 'var(--accent-ink, #38d6ac)', background: 'rgba(0,0,0,0.4)', padding: '2px 6px', borderRadius: '4px', letterSpacing: '0.04em' }}>
                {parsed.actualHwid}
              </code>
              <button
                type="button"
                onClick={() => handleCopy(parsed.actualHwid)}
                style={{
                  background: 'rgba(56, 214, 172, 0.15)',
                  border: '1px solid var(--accent, #38d6ac)',
                  color: 'var(--accent-ink, #38d6ac)',
                  borderRadius: '4px',
                  padding: '2px 6px',
                  fontSize: '0.7rem',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '3px'
                }}
              >
                {copiedHwid ? <Check size={11} /> : <Copy size={11} />}
                <span>{copiedHwid ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Description / Instructions */}
      <div style={{
        fontSize: '0.76rem',
        color: 'var(--text-secondary, #94a39c)',
        lineHeight: 1.45
      }}>
        {parsed.description}
      </div>
    </div>
  );
}
