import { invoke } from '@tauri-apps/api/core';

let memContacts = [];
let memBlockedPeers = [];

function consumeLegacyLocalStorage() {
  let contacts = null;
  let blocked = null;
  try {
    const rawC = localStorage.getItem('hermes_contacts');
    if (rawC) {
      const parsed = JSON.parse(rawC);
      if (Array.isArray(parsed)) contacts = parsed;
    }
  } catch {
    // Ignore malformed or unavailable legacy localStorage contacts.
  }
  try {
    const rawB = localStorage.getItem('hermes_blocked_peers');
    if (rawB) {
      const parsed = JSON.parse(rawB);
      if (Array.isArray(parsed)) blocked = parsed;
    }
  } catch {
    // Ignore malformed or unavailable legacy localStorage blocklist.
  }
  try {
    localStorage.removeItem('hermes_contacts');
    localStorage.removeItem('hermes_blocked_peers');
  } catch {
    // Storage removal may fail in restricted environments.
  }
  return { contacts, blocked };
}

function notifyStoreUpdated() {
  window.dispatchEvent(new CustomEvent('hermes_contacts_updated', {
    detail: { contacts: memContacts, blocked: memBlockedPeers },
  }));
}

export function getContactsSnapshot() {
  return memContacts;
}

export function getBlockedPeersSnapshot() {
  return memBlockedPeers;
}

export async function loadEncryptedContactsState() {
  const legacy = consumeLegacyLocalStorage();
  let decryptedJson = null;
  try {
    decryptedJson = await invoke('load_encrypted_contacts', {
      passphrase: null,
    });
  } catch (e) {
    console.warn('Could not load encrypted contacts vault:', e);
  }

  let loadedContacts = [];
  let loadedBlocked = [];
  if (decryptedJson) {
    try {
      const parsed = JSON.parse(decryptedJson);
      if (Array.isArray(parsed?.contacts)) loadedContacts = parsed.contacts;
      if (Array.isArray(parsed?.blocked)) loadedBlocked = parsed.blocked;
    } catch {
      // Ignore invalid JSON payload from encrypted store.
    }
  }

  let needsMigrationSave = false;
  if (legacy.contacts && legacy.contacts.length > 0) {
    const seen = new Set(loadedContacts.map(c => c.id));
    for (const c of legacy.contacts) {
      if (c && !seen.has(c.id)) {
        loadedContacts.push(c);
        needsMigrationSave = true;
      }
    }
  }
  if (legacy.blocked && legacy.blocked.length > 0) {
    const seen = new Set(loadedBlocked.map(b => b.id));
    for (const b of legacy.blocked) {
      if (b && !seen.has(b.id)) {
        loadedBlocked.push(b);
        needsMigrationSave = true;
      }
    }
  }

  memContacts = loadedContacts;
  memBlockedPeers = loadedBlocked;

  if (needsMigrationSave) {
    await persistEncryptedState();
  }
  notifyStoreUpdated();
  return { contacts: memContacts, blocked: memBlockedPeers };
}

async function persistEncryptedState() {
  const payload = JSON.stringify({
    contacts: memContacts,
    blocked: memBlockedPeers,
  });
  try {
    await invoke('save_encrypted_contacts', {
      stateJson: payload,
      passphrase: null,
    });
  } catch (e) {
    console.error('Failed persisting encrypted contacts store:', e);
  }
}

export async function saveContactsList(updatedContacts) {
  memContacts = Array.isArray(updatedContacts) ? updatedContacts : [];
  notifyStoreUpdated();
  await persistEncryptedState();
}

export async function saveBlockedPeersList(updatedBlocked) {
  memBlockedPeers = Array.isArray(updatedBlocked) ? updatedBlocked : [];
  notifyStoreUpdated();
  await persistEncryptedState();
}

export function clearContactsMemory() {
  memContacts = [];
  memBlockedPeers = [];
  notifyStoreUpdated();
}
