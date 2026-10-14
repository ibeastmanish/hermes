import React, { useState, useEffect, useRef } from 'react';
import { Shield, Lock, Unlock, Key, AlertTriangle, ArrowRight, Check } from 'lucide-react';
import { invoke } from '@tauri-apps/api/core';

export default function AppLockModal({ isLocked, onUnlock, showNotification }) {
  const [isConfigured, setIsConfigured] = useState(null);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [shake, setShake] = useState(false);
  const inputRef = useRef(null);

  // Check whether a master password has been configured on disk
  const checkStatus = async () => {
    try {
      const res = await invoke('get_lock_status');
      setIsConfigured(Boolean(res?.is_configured));
    } catch (e) {
      console.error('Failed to get lock status:', e);
      setIsConfigured(false);
    }
  };

  useEffect(() => {
    checkStatus();
  }, [isLocked]);

  useEffect(() => {
    if (isLocked) {
      setPassword('');
      setConfirmPassword('');
      setError('');
      setTimeout(() => inputRef.current?.focus(), 100);
    }
  }, [isLocked, isConfigured]);

  const triggerShake = () => {
    setShake(true);
    setTimeout(() => setShake(false), 500);
  };

  const handleUnlock = async (e) => {
    if (e) e.preventDefault();
    if (!password) {
      setError('Password is required');
      triggerShake();
      return;
    }
    setLoading(true);
    setError('');
    try {
      const valid = await invoke('verify_master_lock', { password });
      if (valid) {
        setPassword('');
        setError('');
        onUnlock();
      } else {
        setError('Incorrect Master Password. Access denied.');
        triggerShake();
        setPassword('');
      }
    } catch (err) {
      setError(`Verification failed: ${err}`);
      triggerShake();
    } finally {
      setLoading(false);
    }
  };

  const handleSetup = async (e) => {
    if (e) e.preventDefault();
    if (!password) {
      setError('Password cannot be empty.');
      triggerShake();
      return;
    }
    if (password.length < 6) {
      setError('Password should be at least 6 characters.');
      triggerShake();
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      triggerShake();
      return;
    }

    setLoading(true);
    setError('');
    try {
      await invoke('setup_master_lock', { password });
      showNotification('Master Password created with Argon2id protection!', 'success');
      setIsConfigured(true);
      setPassword('');
      setConfirmPassword('');
      onUnlock();
    } catch (err) {
      setError(`Failed to set up master password: ${err}`);
      triggerShake();
    } finally {
      setLoading(false);
    }
  };

  const handleSkipSetup = () => {
    onUnlock();
  };

  if (!isLocked) return null;

  return (
    <div style={{
      position: 'fixed',
      inset: 0,
      backgroundColor: 'rgba(5, 7, 10, 0.94)',
      backdropFilter: 'blur(12px)',
      zIndex: 9999,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '1.5rem',
      fontFamily: 'inherit'
    }}>
      <style>{`
        @keyframes shakeAnim {
          0%, 100% { transform: translateX(0); }
          20%, 60% { transform: translateX(-8px); }
          40%, 80% { transform: translateX(8px); }
        }
        .shake {
          animation: shakeAnim 0.4s ease-in-out;
        }
      `}</style>

      <div className={shake ? 'shake' : ''} style={{
        background: 'var(--surface-1, #12161f)',
        border: '1px solid var(--panel-border, #1f2735)',
        borderRadius: '16px',
        width: '100%',
        maxWidth: '440px',
        padding: '2.25rem 2rem',
        boxShadow: '0 24px 60px rgba(0, 0, 0, 0.8)',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        textAlign: 'center'
      }}>
        <div style={{
          width: '56px',
          height: '56px',
          borderRadius: '50%',
          background: 'var(--tint-strong, rgba(56, 214, 172, 0.12))',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          marginBottom: '1.25rem',
          border: '1px solid var(--accent, #38d6ac)'
        }}>
          {isConfigured ? (
            <Lock size={28} color="var(--accent, #38d6ac)" />
          ) : (
            <Shield size={28} color="var(--accent, #38d6ac)" />
          )}
        </div>

        <h2 style={{ fontSize: '1.4rem', fontWeight: 700, margin: '0 0 0.5rem 0', color: 'var(--text-primary, #ffffff)' }}>
          {isConfigured ? 'Hermes Node Locked' : 'Secure Master Lock'}
        </h2>

        <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary, #8c98a9)', margin: '0 0 1.75rem 0', lineHeight: 1.5 }}>
          {isConfigured
            ? 'Enter your master passphrase to decrypt node session memory and unlock communication.'
            : 'Protect your node, keys, and session from local unauthorized access using Argon2id key derivation.'}
        </p>

        {error && (
          <div style={{
            width: '100%',
            padding: '0.6rem 0.85rem',
            background: 'var(--error-wash, rgba(239, 68, 68, 0.15))',
            border: '1px solid var(--error-line, rgba(239, 68, 68, 0.3))',
            color: 'var(--error, #ef4444)',
            borderRadius: '6px',
            fontSize: '0.8rem',
            marginBottom: '1.25rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
            textAlign: 'left'
          }}>
            <AlertTriangle size={15} style={{ flexShrink: 0 }} />
            <span>{error}</span>
          </div>
        )}

        {isConfigured ? (
          <form onSubmit={handleUnlock} style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div style={{ textAlign: 'left' }}>
              <label style={{ fontSize: '0.75rem', color: 'var(--text-secondary, #8c98a9)', textTransform: 'uppercase', letterSpacing: '0.5px', marginBottom: '0.35rem', display: 'block' }}>
                Master Passphrase
              </label>
              <input
                ref={inputRef}
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                placeholder="Enter passphrase..."
                autoFocus
                disabled={loading}
                style={{
                  width: '100%',
                  background: 'var(--surface-2, #0d1117)',
                  border: '1px solid var(--panel-border, #1f2735)',
                  color: 'var(--text-primary, #fff)',
                  padding: '12px 14px',
                  borderRadius: '8px',
                  fontSize: '0.95rem',
                  outline: 'none',
                  boxSizing: 'border-box'
                }}
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              style={{
                marginTop: '0.5rem',
                width: '100%',
                padding: '12px',
                background: 'var(--accent, #38d6ac)',
                color: 'var(--on-accent, #0b1118)',
                border: 'none',
                borderRadius: '8px',
                fontWeight: 600,
                fontSize: '0.95rem',
                cursor: loading ? 'wait' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '0.5rem'
              }}
            >
              {loading ? 'Verifying Argon2id Hash...' : <><Unlock size={16} /> Unlock Client</>}
            </button>
          </form>
        ) : (
          <form onSubmit={handleSetup} style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div style={{ textAlign: 'left' }}>
              <label style={{ fontSize: '0.75rem', color: 'var(--text-secondary, #8c98a9)', textTransform: 'uppercase', letterSpacing: '0.5px', marginBottom: '0.35rem', display: 'block' }}>
                New Master Passphrase
              </label>
              <input
                ref={inputRef}
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                placeholder="Choose a strong passphrase..."
                disabled={loading}
                style={{
                  width: '100%',
                  background: 'var(--surface-2, #0d1117)',
                  border: '1px solid var(--panel-border, #1f2735)',
                  color: 'var(--text-primary, #fff)',
                  padding: '10px 14px',
                  borderRadius: '8px',
                  fontSize: '0.9rem',
                  outline: 'none',
                  boxSizing: 'border-box'
                }}
              />
            </div>

            <div style={{ textAlign: 'left' }}>
              <label style={{ fontSize: '0.75rem', color: 'var(--text-secondary, #8c98a9)', textTransform: 'uppercase', letterSpacing: '0.5px', marginBottom: '0.35rem', display: 'block' }}>
                Confirm Passphrase
              </label>
              <input
                type="password"
                value={confirmPassword}
                onChange={e => setConfirmPassword(e.target.value)}
                placeholder="Repeat passphrase..."
                disabled={loading}
                style={{
                  width: '100%',
                  background: 'var(--surface-2, #0d1117)',
                  border: '1px solid var(--panel-border, #1f2735)',
                  color: 'var(--text-primary, #fff)',
                  padding: '10px 14px',
                  borderRadius: '8px',
                  fontSize: '0.9rem',
                  outline: 'none',
                  boxSizing: 'border-box'
                }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button
                type="submit"
                disabled={loading}
                style={{
                  width: '100%',
                  padding: '12px',
                  background: 'var(--accent, #38d6ac)',
                  color: 'var(--on-accent, #0b1118)',
                  border: 'none',
                  borderRadius: '8px',
                  fontWeight: 600,
                  fontSize: '0.95rem',
                  cursor: loading ? 'wait' : 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '0.5rem'
                }}
              >
                {loading ? 'Deriving Argon2 Hash...' : <><Lock size={16} /> Enable Master Lock</>}
              </button>

              <button
                type="button"
                onClick={handleSkipSetup}
                style={{
                  width: '100%',
                  padding: '10px',
                  background: 'transparent',
                  color: 'var(--text-secondary, #8c98a9)',
                  border: '1px solid var(--panel-border, #1f2735)',
                  borderRadius: '8px',
                  fontSize: '0.85rem',
                  cursor: 'pointer'
                }}
              >
                Skip for Now
              </button>
            </div>
          </form>
        )}

        <div style={{ marginTop: '1.5rem', fontSize: '0.7rem', color: 'var(--text-secondary, #8c98a9)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
          <span>Tip: Press <strong>Ctrl+L</strong> anytime to instantly panic-lock</span>
        </div>
      </div>
    </div>
  );
}
