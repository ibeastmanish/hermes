import React from 'react';
import { AlertCircle, Clock, Calendar, ShieldAlert } from 'lucide-react';

function formatDate(timestampSec) {
  if (!timestampSec) return 'N/A';
  const d = new Date(Number(timestampSec) * 1000);
  if (isNaN(d.getTime())) return String(timestampSec);
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: true
  });
}

function formatRelativeTime(diffSec) {
  if (diffSec <= 0) return 'just now';
  const days = Math.floor(diffSec / 86400);
  const hours = Math.floor((diffSec % 86400) / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);

  if (days > 0) {
    return `${days}d ${hours}h ago`;
  }
  if (hours > 0) {
    return `${hours}h ${mins}m ago`;
  }
  if (mins > 0) {
    return `${mins}m ago`;
  }
  return 'just now';
}

export function parseFormattedError(rawError) {
  if (!rawError || typeof rawError !== 'string') return null;

  // 1. Expired with timestamps: "License has expired: Expiry=1793816940, CurrentTime=1793969653"
  const expiredMatch = rawError.match(/License has expired:\s*Expiry=(\d+),\s*CurrentTime=(\d+)/i);
  if (expiredMatch) {
    const expirySec = Number(expiredMatch[1]);
    const currentSec = Number(expiredMatch[2]);
    const diff = Math.max(0, currentSec - expirySec);
    return {
      type: 'expired',
      title: 'License Certificate Expired',
      badge: diff > 0 ? `Expired ${formatRelativeTime(diff)}` : 'Expired',
      expiryDate: formatDate(expirySec),
      currentDate: formatDate(currentSec),
      description: 'The validity period for this Creator-signed license has elapsed. Request a refreshed license token from the creator for this Node HWID.'
    };
  }

  // 1b. Expired generic
  if (/License has expired/i.test(rawError)) {
    return {
      type: 'expired',
      title: 'License Certificate Expired',
      badge: 'Expired',
      description: 'The validity period for this Creator-signed license has elapsed. Please obtain a refreshed license token.'
    };
  }

  // 2. Clock rollback: "Clock rollback detected: Current system clock ({now}) is behind last recorded timestamp ({last_seen})"
  const clockMatch = rawError.match(/Clock rollback detected:\s*Current system clock \((\d+)\) is behind last recorded timestamp \((\d+)\)/i);
  if (clockMatch) {
    const nowSec = Number(clockMatch[1]);
    const lastSec = Number(clockMatch[2]);
    return {
      type: 'clock_rollback',
      title: 'Clock Rollback Guard Triggered',
      badge: 'Time Sync Error',
      currentDate: formatDate(nowSec),
      recordedDate: formatDate(lastSec),
      description: 'Your system clock is behind the monotonic state timestamp. Anti-tamper protection prevents license reuse. Please synchronize your system clock.'
    };
  }

  // 3. HWID mismatch: "Hardware ID mismatch: License is bound to {expected}, but this node is {actual}"
  const hwidMatch = rawError.match(/Hardware ID mismatch:\s*License is bound to ([^,]+),\s*but this node is (.+)/i);
  if (hwidMatch) {
    return {
      type: 'hwid_mismatch',
      title: 'Hardware ID (HWID) Mismatch',
      badge: 'Device Mismatch',
      expectedHwid: hwidMatch[1].trim(),
      actualHwid: hwidMatch[2].trim(),
      description: 'This license certificate is bound to a different machine. Copy your Node HWID above and request a matching license.'
    };
  }

  // 4. Revocation
  if (/revoked by the Creator/i.test(rawError)) {
    return {
      type: 'revoked',
      title: 'License Certificate Revoked',
      badge: 'Blacklisted (CRL)',
      description: 'This license has been permanently blacklisted in the Certificate Revocation List by the Creator. Access to the sovereign Tor mesh is blocked.'
    };
  }

  // 5. Signature error
  if (/Invalid Ed25519 signature/i.test(rawError) || /was not signed by Creator/i.test(rawError)) {
    return {
      type: 'invalid_sig',
      title: 'Invalid Cryptographic Signature',
      badge: 'Untrusted Signature',
      description: 'The Ed25519 signature on this license token could not be verified against the Creator master authority public key.'
    };
  }

  // Fallback: generic
  return {
    type: 'generic',
    title: 'Verification Failed',
    description: rawError
  };
}

export default function LicenseErrorBanner({ error }) {
  const parsed = parseFormattedError(error);
  if (!parsed) return null;

  return (
    <div style={{
      background: 'var(--error-wash, rgba(226, 102, 63, 0.14))',
      border: '1px solid var(--error-line, rgba(226, 102, 63, 0.35))',
      borderRadius: '10px',
      padding: '0.85rem 1rem',
      color: 'var(--error, #e2663f)',
      display: 'flex',
      flexDirection: 'column',
      gap: '0.65rem',
      boxShadow: '0 4px 16px rgba(0, 0, 0, 0.25)'
    }}>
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
              <span>Last Recorded Monotonic Time</span>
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
          gap: '0.4rem',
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
            <code style={{ fontFamily: 'var(--font-mono, monospace)', color: 'var(--accent-ink, #38d6ac)', background: 'rgba(0,0,0,0.4)', padding: '2px 6px', borderRadius: '4px', letterSpacing: '0.04em' }}>
              {parsed.actualHwid}
            </code>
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
