import React, { useState, useEffect } from 'react';
import { BookUser, Plus, Search, Star, MessageSquare, Trash2, ShieldCheck, Copy, Check, X, Tag, Clock } from 'lucide-react';
import { invoke } from '@tauri-apps/api/core';

export default function PhoneBook({ isOpen, onClose, onSelectContact, showNotification }) {
  const [contacts, setContacts] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem('hermes_contacts') || '[]');
    } catch {
      return [];
    }
  });

  const [search, setSearch] = useState('');
  const [activeTag, setActiveTag] = useState('ALL');
  const [showAddModal, setShowAddModal] = useState(false);
  const [newAlias, setNewAlias] = useState('');
  const [newInput, setNewInput] = useState(''); // Can be hermes: ID or .onion
  const [newPubKey, setNewPubKey] = useState('');
  const [newTags, setNewTags] = useState('');
  const [copiedId, setCopiedId] = useState(null);
  const [currentTime, setCurrentTime] = useState(() => Date.now());

  useEffect(() => {
    if (!isOpen) return;
    const interval = setInterval(() => setCurrentTime(Date.now()), 30000);
    return () => clearInterval(interval);
  }, [isOpen]);

  const reloadContacts = () => {
    try {
      const raw = localStorage.getItem('hermes_contacts');
      setContacts(raw ? JSON.parse(raw) : []);
    } catch {
      setContacts([]);
    }
  };

  // Reload contacts whenever the modal opens
  useEffect(() => {
    if (isOpen) {
      const raf = requestAnimationFrame(() => reloadContacts());
      return () => cancelAnimationFrame(raf);
    }
  }, [isOpen]);

  // Listen for storage or internal contacts updated events
  useEffect(() => {
    const handleUpdate = () => reloadContacts();
    window.addEventListener('storage', handleUpdate);
    window.addEventListener('hermes_contacts_updated', handleUpdate);
    return () => {
      window.removeEventListener('storage', handleUpdate);
      window.removeEventListener('hermes_contacts_updated', handleUpdate);
    };
  }, []);

  const saveContacts = (updated) => {
    setContacts(updated);
    try {
      localStorage.setItem('hermes_contacts', JSON.stringify(updated));
      window.dispatchEvent(new Event('hermes_contacts_updated'));
    } catch (e) {
      console.error('Failed to save contacts:', e);
    }
  };

  // When input is typed into Add Contact, auto-detect Hermes ID
  const handleInputChange = async (val) => {
    const trimmed = val.trim();
    setNewInput(trimmed);
    if (trimmed.startsWith('hermes:') || trimmed.startsWith('hermes://')) {
      try {
        const parsed = await invoke('parse_hermes_id', { input: trimmed });
        if (parsed.onion) {
          if (parsed.pub_key_hex) {
            setNewPubKey(parsed.pub_key_hex);
          }
          showNotification('Hermes ID unpacked: Onion link and PGP key detected!', 'success');
        }
      } catch {
        // Still typing or invalid
      }
    }
  };

  const handleAddContact = async (e) => {
    e.preventDefault();
    if (!newAlias.trim()) {
      showNotification('Please provide an alias for the contact.', 'error');
      return;
    }

    let targetOnion = newInput.trim();
    let targetPub = newPubKey.trim();

    // Check if input is a Hermes ID
    if (targetOnion.startsWith('hermes:') || targetOnion.startsWith('hermes://')) {
      try {
        const parsed = await invoke('parse_hermes_id', { input: targetOnion });
        targetOnion = parsed.onion;
        if (parsed.pub_key_hex) {
          targetPub = parsed.pub_key_hex;
        }
      } catch (err) {
        showNotification(`Could not parse Hermes ID: ${err}`, 'error');
        return;
      }
    }

    if (!targetOnion.endsWith('.onion')) {
      showNotification('A valid .onion address or Hermes ID is required.', 'error');
      return;
    }

    const tagsArr = newTags
      .split(',')
      .map(t => t.trim().toLowerCase())
      .filter(Boolean);

    const newContact = {
      id: Date.now().toString(),
      alias: newAlias.trim(),
      onion: targetOnion,
      hermesId: (newInput.startsWith('hermes:') || newInput.startsWith('hermes://')) ? newInput.trim() : null,
      pubKeyHex: targetPub,
      tags: tagsArr,
      pinned: false,
      lastActive: null, // Passive presence only
      addedAt: Date.now()
    };

    saveContacts([newContact, ...contacts]);
    showNotification(`Contact '${newAlias}' added to Phone Book!`, 'success');
    setShowAddModal(false);
    setNewAlias('');
    setNewInput('');
    setNewPubKey('');
    setNewTags('');
  };

  const handleDeleteContact = (id, alias) => {
    saveContacts(contacts.filter(c => c.id !== id));
    showNotification(`Contact '${alias}' deleted.`, 'info');
  };

  const togglePin = (id) => {
    saveContacts(contacts.map(c => c.id === id ? { ...c, pinned: !c.pinned } : c));
  };

  const copyToClipboard = async (text, id) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      showNotification('Copied to clipboard!', 'success');
      setTimeout(() => setCopiedId(null), 2000);
    } catch {
      showNotification('Copy failed', 'error');
    }
  };

  // Filter contacts
  const filteredContacts = contacts
    .filter(c => {
      const matchSearch = c.alias.toLowerCase().includes(search.toLowerCase()) ||
        c.onion.toLowerCase().includes(search.toLowerCase()) ||
        c.tags.some(t => t.toLowerCase().includes(search.toLowerCase()));
      const matchTag = activeTag === 'ALL' || c.tags.includes(activeTag.toLowerCase());
      return matchSearch && matchTag;
    })
    .sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0));

  // Extract all unique tags
  const allTags = ['ALL', ...Array.from(new Set(contacts.flatMap(c => c.tags)))];

  if (!isOpen) return null;

  return (
    <div style={{
      position: 'fixed',
      inset: 0,
      backgroundColor: 'rgba(0, 0, 0, 0.7)',
      backdropFilter: 'blur(4px)',
      zIndex: 1000,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      animation: 'fadeIn 0.2s ease-out'
    }}>
      <div style={{
        background: 'var(--surface-1)',
        border: '1px solid var(--panel-border)',
        borderRadius: '12px',
        width: '90%',
        maxWidth: '680px',
        maxHeight: '85vh',
        boxShadow: '0 20px 40px rgba(0, 0, 0, 0.5)',
        display: 'flex',
        flexDirection: 'column'
      }}>
        {/* Header */}
        <div style={{
          padding: '1.25rem 1.5rem',
          borderBottom: '1px solid var(--panel-border)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          background: 'var(--inset)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <BookUser size={18} color="var(--accent)" />
            <span style={{ fontSize: '16px', fontWeight: 600 }}>Hermes Phone Book (Contacts)</span>
          </div>
          <button onClick={onClose} style={{ background: 'transparent', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <X size={18} />
          </button>
        </div>

        {/* Toolbar: Search, Filter, Add */}
        <div style={{ padding: '1rem 1.5rem', display: 'flex', gap: '0.75rem', alignItems: 'center', borderBottom: '1px solid var(--panel-border)', flexWrap: 'wrap' }}>
          <div style={{ position: 'relative', flex: 1, minWidth: '180px' }}>
            <Search size={14} style={{ position: 'absolute', left: '10px', top: '10px', color: 'var(--text-secondary)' }} />
            <input
              type="text"
              placeholder="Search by alias, tag, or onion..."
              value={search}
              onChange={e => setSearch(e.target.value)}
              style={{
                width: '100%',
                padding: '8px 10px 8px 32px',
                background: 'var(--surface-2)',
                border: '1px solid var(--panel-border)',
                borderRadius: '6px',
                color: 'var(--text-primary)',
                fontSize: '12px'
              }}
            />
          </div>
          <button
            onClick={() => setShowAddModal(true)}
            style={{
              padding: '8px 14px',
              background: 'var(--accent)',
              color: 'var(--on-accent)',
              border: 'none',
              borderRadius: '6px',
              fontSize: '12px',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px'
            }}
          >
            <Plus size={14} /> Add Contact
          </button>
        </div>

        {/* Tag Pills */}
        {allTags.length > 1 && (
          <div style={{ padding: '0.5rem 1.5rem', display: 'flex', gap: '6px', overflowX: 'auto', background: 'var(--inset)' }}>
            {allTags.map(tag => (
              <button
                key={tag}
                onClick={() => setActiveTag(tag)}
                style={{
                  padding: '3px 10px',
                  borderRadius: '12px',
                  fontSize: '11px',
                  border: 'none',
                  cursor: 'pointer',
                  background: activeTag === tag ? 'var(--accent)' : 'var(--tint)',
                  color: activeTag === tag ? 'var(--on-accent)' : 'var(--text-secondary)'
                }}
              >
                {tag}
              </button>
            ))}
          </div>
        )}

        {/* Contact List */}
        <div style={{ flex: 1, overflowY: 'auto', padding: '1rem 1.5rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          {filteredContacts.length === 0 ? (
            <div style={{ textAlign: 'center', color: 'var(--text-secondary)', padding: '2rem 0', fontSize: '13px' }}>
              No contacts found. Click "Add Contact" to store your peer's Onion address & PGP key.
            </div>
          ) : (
            filteredContacts.map(c => (
              <div
                key={c.id}
                style={{
                  background: 'var(--surface-2)',
                  border: `1px solid ${c.pinned ? 'var(--accent-line, var(--panel-border))' : 'var(--panel-border)'}`,
                  borderRadius: '8px',
                  padding: '12px 14px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '1rem'
                }}
              >
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', minWidth: 0, flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span style={{ fontWeight: 600, fontSize: '14px', color: 'var(--text-primary)' }}>{c.alias}</span>
                    {c.pubKeyHex && (
                      <span title="PGP Public Key Pinned" style={{ display: 'flex', alignItems: 'center', color: 'var(--success)' }}>
                        <ShieldCheck size={14} />
                      </span>
                    )}
                    {c.tags.map(t => (
                      <span key={t} style={{ fontSize: '10px', background: 'var(--tint)', padding: '2px 6px', borderRadius: '4px', color: 'var(--text-secondary)' }}>
                        #{t}
                      </span>
                    ))}
                  </div>

                  <div style={{ fontSize: '11px', color: 'var(--text-secondary)', fontFamily: 'monospace', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '300px' }}>
                      {c.onion}
                    </span>
                    <button
                      onClick={() => copyToClipboard(c.onion, c.id)}
                      style={{ background: 'transparent', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', padding: 0 }}
                      title="Copy Onion Address"
                    >
                      {copiedId === c.id ? <Check size={12} color="var(--success)" /> : <Copy size={12} />}
                    </button>
                  </div>

                  <div style={{ fontSize: '10px', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '4px' }}>
                    <Clock size={11} />
                    <span>
                      {c.lastActive
                        ? `Recently active (${Math.round((currentTime - c.lastActive) / 60000)}m ago)`
                        : 'Passive presence: No messages received in current session'}
                    </span>
                  </div>
                </div>

                {/* Actions */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <button
                    onClick={() => togglePin(c.id)}
                    style={{ background: 'transparent', border: 'none', cursor: 'pointer', color: c.pinned ? 'var(--warn, #eab308)' : 'var(--text-secondary)' }}
                    title={c.pinned ? 'Unpin contact' : 'Pin to top'}
                  >
                    <Star size={15} fill={c.pinned ? 'currentColor' : 'none'} />
                  </button>

                  <button
                    onClick={() => {
                      onSelectContact({ onion: c.onion, pubKeyHex: c.pubKeyHex });
                      onClose();
                    }}
                    style={{
                      padding: '6px 12px',
                      background: 'var(--accent)',
                      color: 'var(--on-accent)',
                      border: 'none',
                      borderRadius: '6px',
                      fontSize: '12px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '5px'
                    }}
                  >
                    <MessageSquare size={13} /> Chat Now
                  </button>

                  <button
                    onClick={() => handleDeleteContact(c.id, c.alias)}
                    style={{ background: 'transparent', border: 'none', color: 'var(--error)', cursor: 'pointer', padding: '4px' }}
                    title="Delete Contact"
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Add Contact Modal Sub-dialog */}
        {showAddModal && (
          <div style={{
            position: 'absolute',
            inset: 0,
            background: 'rgba(0,0,0,0.75)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '1rem',
            borderRadius: '12px'
          }}>
            <form
              onSubmit={handleAddContact}
              style={{
                background: 'var(--surface-1)',
                border: '1px solid var(--panel-border)',
                borderRadius: '8px',
                padding: '1.25rem',
                width: '100%',
                maxWidth: '460px',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.75rem'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontWeight: 600, fontSize: '14px' }}>Add Peer to Phone Book</span>
                <button type="button" onClick={() => setShowAddModal(false)} style={{ background: 'transparent', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                  <X size={16} />
                </button>
              </div>

              <div>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Contact Alias</label>
                <input
                  type="text"
                  placeholder="e.g. Alice (Lead Dev)"
                  value={newAlias}
                  onChange={e => setNewAlias(e.target.value)}
                  style={{ width: '100%', padding: '8px', background: 'var(--surface-2)', border: '1px solid var(--panel-border)', borderRadius: '6px', color: 'var(--text-primary)', fontSize: '12px' }}
                />
              </div>

              <div>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Hermes ID or Tor .onion Address</label>
                <input
                  type="text"
                  placeholder="Paste hermes:... unified ID or ...xyz.onion"
                  value={newInput}
                  onChange={e => handleInputChange(e.target.value)}
                  style={{ width: '100%', padding: '8px', background: 'var(--surface-2)', border: '1px solid var(--panel-border)', borderRadius: '6px', color: 'var(--text-primary)', fontSize: '12px', fontFamily: 'monospace' }}
                />
              </div>

              <div>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>PGP Public Key (Hex, auto-filled if using Hermes ID)</label>
                <input
                  type="text"
                  placeholder="Peer's public key hex"
                  value={newPubKey}
                  onChange={e => setNewPubKey(e.target.value)}
                  style={{ width: '100%', padding: '8px', background: 'var(--surface-2)', border: '1px solid var(--panel-border)', borderRadius: '6px', color: 'var(--text-primary)', fontSize: '12px', fontFamily: 'monospace' }}
                />
              </div>

              <div>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Tags (comma-separated)</label>
                <input
                  type="text"
                  placeholder="e.g. work, trusted, core"
                  value={newTags}
                  onChange={e => setNewTags(e.target.value)}
                  style={{ width: '100%', padding: '8px', background: 'var(--surface-2)', border: '1px solid var(--panel-border)', borderRadius: '6px', color: 'var(--text-primary)', fontSize: '12px' }}
                />
              </div>

              <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button
                  type="button"
                  onClick={() => setShowAddModal(false)}
                  style={{ flex: 1, padding: '8px', background: 'var(--tint)', color: 'var(--text-primary)', border: 'none', borderRadius: '6px', fontSize: '12px', cursor: 'pointer' }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  style={{ flex: 1, padding: '8px', background: 'var(--accent)', color: 'var(--on-accent)', border: 'none', borderRadius: '6px', fontSize: '12px', cursor: 'pointer' }}
                >
                  Save Contact
                </button>
              </div>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}
