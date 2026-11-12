import React, { useState, useEffect } from 'react';
import { Shield, Key, Copy, Check, AlertCircle, Cpu, Lock, Sparkles, RefreshCw } from 'lucide-react';
import { invoke } from '@tauri-apps/api/core';
import LicenseErrorBanner from './LicenseErrorBanner';
import { PREF_KEYS, readPref } from '../prefs';

export default function ActivationModal({ isOpen, licenseStatus, onActivated, showNotification }) {
  const [tokenInput, setTokenInput] = useState('');
  const [hwid, setHwid] = useState(licenseStatus?.hwid || '');
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(licenseStatus?.error || '');

  useEffect(() => {
    // Always query live HWID directly from Tauri backend to guarantee 100% parity with disk state
    invoke('get_node_hwid')
      .then(res => {
        if (res) setHwid(res);
      })
      .catch(err => {
        console.error('Failed to get HWID:', err);
        if (licenseStatus?.hwid) setHwid(licenseStatus.hwid);
      });

    if (licenseStatus?.error) {
      setError(licenseStatus.error);
    }
  }, [isOpen, licenseStatus]);

  if (!isOpen) return null;

  const handleCopyHwid = async () => {
    if (!hwid) return;
    try {
      await navigator.clipboard.writeText(hwid);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
      if (showNotification) showNotification('Hardware ID copied to clipboard!', 'success');
    } catch (e) {
      console.error('Failed to copy HWID:', e);
    }
  };

  const handleRegenerateHwid = async () => {
    try {
      const newStatus = await invoke('regenerate_node_hwid');
      setHwid(newStatus.hwid);
      setError('');
      setTokenInput('');
      let savedUrl;
      try { 
        savedUrl = localStorage.getItem('hermes_admin_url');
        if (savedUrl && savedUrl.includes('2ehi57ok')) {
          localStorage.removeItem('hermes_admin_url');
          savedUrl = undefined;
        }
      } catch {}
      const strictTor = readPref(PREF_KEYS.strictTor, 'true') === 'true';
      invoke('send_presence_beacon', { adminUrl: savedUrl || undefined, strictTor }).catch(() => {});
      if (showNotification) showNotification(`Generated new Node HWID: ${newStatus.hwid}`, 'success');
    } catch (e) {
      setError(String(e));
    }
  };

  const handleActivate = async (e) => {
    if (e) e.preventDefault();
    const cleanToken = tokenInput.trim();
    if (!cleanToken) {
      setError('Please paste your Creator-signed license certificate.');
      return;
    }

    setLoading(true);
    setError('');

    try {
      const result = await invoke('activate_license', { token: cleanToken });
      if (result.is_licensed) {
        if (showNotification) {
          showNotification(`Node activated successfully! Tier: ${result.tier || 'Alpha Tester'}`, 'success');
        }
        onActivated(result);
      } else {
        setError(result.error || 'License verification failed.');
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      position: 'fixed',
      inset: 0,
      zIndex: 99999,
      background: 'rgba(5, 7, 6, 0.94)',
      backdropFilter: 'blur(16px)',
      WebkitBackdropFilter: 'blur(16px)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '1.5rem',
      fontFamily: 'inherit'
    }}>
      <div style={{
        width: '100%',
        maxWidth: '540px',
        background: 'var(--panel-bg, #111514)',
        border: '1px solid var(--panel-border, #243230)',
        borderRadius: '16px',
        boxShadow: '0 24px 60px rgba(0,0,0,0.7), 0 0 40px rgba(53, 194, 156, 0.08)',
        padding: '2rem',
        display: 'flex',
        flexDirection: 'column',
        gap: '1.5rem'
      }}>
        {/* Header */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          <div style={{
            width: '48px',
            height: '48px',
            borderRadius: '12px',
            background: 'var(--accent-wash, rgba(53, 194, 156, 0.12))',
            border: '1px solid var(--accent-line, rgba(53, 194, 156, 0.3))',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--accent-ink, #38d6ac)'
          }}>
            <Lock size={26} />
          </div>
          <div>
            <h2 style={{ margin: 0, fontSize: '1.25rem', fontWeight: 600, color: 'var(--text-primary, #e8ece8)' }}>
              Hermes Alpha · Activation Gate
            </h2>
            <p style={{ margin: '0.2rem 0 0', fontSize: '0.85rem', color: 'var(--text-secondary, #94a39c)' }}>
              Closed-Alpha sovereign build. Valid Creator license required.
            </p>
          </div>
        </div>

        {/* HWID Card */}
        <div style={{
          background: 'var(--inset, rgba(0,0,0,0.3))',
          border: '1px solid var(--panel-border, #243230)',
          borderRadius: '10px',
          padding: '1rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.6rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--text-faint, #5a6a64)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
              <Cpu size={14} /> Your Node Hardware ID (HWID)
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <button
                type="button"
                onClick={handleRegenerateHwid}
                title="Generate new HWID to test activation pipeline"
                style={{
                  background: 'transparent',
                  border: '1px solid var(--panel-border, #243230)',
                  color: 'var(--text-secondary, #94a39c)',
                  padding: '4px 8px',
                  borderRadius: '6px',
                  fontSize: '0.75rem',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.3rem'
                }}
              >
                <RefreshCw size={12} />
                <span>New ID</span>
              </button>
              <button
                type="button"
                onClick={handleCopyHwid}
                style={{
                  background: 'transparent',
                  border: '1px solid var(--panel-border, #243230)',
                  color: copied ? 'var(--accent-ink, #38d6ac)' : 'var(--text-secondary, #94a39c)',
                  padding: '4px 10px',
                  borderRadius: '6px',
                  fontSize: '0.75rem',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.4rem'
                }}
              >
                {copied ? <Check size={13} /> : <Copy size={13} />}
                {copied ? 'Copied' : 'Copy HWID'}
              </button>
            </div>
          </div>

          <div style={{
            fontFamily: 'monospace',
            fontSize: '1.05rem',
            fontWeight: 600,
            letterSpacing: '0.08em',
            color: 'var(--accent-ink, #38d6ac)',
            padding: '0.4rem 0.2rem',
            userSelect: 'all'
          }}>
            {hwid || 'Detecting hardware identity...'}
          </div>

          <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--text-faint, #5a6a64)' }}>
            Send this HWID to the creator to receive your cryptographically bound license token.
          </p>
        </div>

        {/* Input Form */}
        <form onSubmit={handleActivate} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 500, color: 'var(--text-secondary, #94a39c)', marginBottom: '0.5rem' }}>
              License Certificate Token
            </label>
            <textarea
              rows={4}
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Paste your HERMES-LIC-v1... token here"
              style={{
                width: '100%',
                boxSizing: 'border-box',
                background: 'var(--inset-strong, rgba(0,0,0,0.5))',
                border: '1px solid var(--panel-border, #243230)',
                borderRadius: '8px',
                padding: '0.75rem',
                color: 'var(--text-primary, #e8ece8)',
                fontFamily: 'monospace',
                fontSize: '0.8rem',
                resize: 'none',
                outline: 'none'
              }}
            />
          </div>

          {/* Error Banner */}
          {error && (
            <LicenseErrorBanner error={error} />
          )}

          {/* Action Button */}
          <button
            type="submit"
            disabled={loading || !tokenInput.trim()}
            style={{
              marginTop: '0.5rem',
              background: loading || !tokenInput.trim() ? 'var(--surface-3, #243130)' : 'var(--accent, #35c29c)',
              color: loading || !tokenInput.trim() ? 'var(--text-faint, #5a6a64)' : 'var(--on-accent, #04110d)',
              border: 'none',
              borderRadius: '9px',
              padding: '0.85rem',
              fontSize: '0.9rem',
              fontWeight: 600,
              cursor: loading || !tokenInput.trim() ? 'not-allowed' : 'pointer',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '0.5rem',
              transition: 'all 0.15s ease'
            }}
          >
            {loading ? <RefreshCw size={18} className="spin" /> : <Sparkles size={18} />}
            {loading ? 'Verifying Ed25519 Signature...' : 'Activate Node & Start Tor'}
          </button>
        </form>

        {/* Security Invariant Note */}
        <div style={{ fontSize: '0.72rem', color: 'var(--text-faint, #5a6a64)', textAlign: 'center' }}>
          Protected by Ed25519 Asymmetric Verification, Monotonic Clock Guards & HWID Binding.
        </div>
      </div>
    </div>
  );
}
