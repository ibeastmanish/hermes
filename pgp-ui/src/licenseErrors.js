export function formatLicenseDate(timestampSec) {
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

export function formatLicenseRelativeTime(diffSec) {
  if (diffSec <= 0) return 'just now';
  const days = Math.floor(diffSec / 86400);
  const hours = Math.floor((diffSec % 86400) / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);

  if (days > 0) {
    return `${days}d ${hours}h`;
  }
  if (hours > 0) {
    return `${hours}h ${mins}m`;
  }
  if (mins > 0) {
    return `${mins}m`;
  }
  return `${diffSec}s`;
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
      badge: diff > 0 ? `Expired ${formatLicenseRelativeTime(diff)} ago` : 'Expired',
      expiryDate: formatLicenseDate(expirySec),
      currentDate: formatLicenseDate(currentSec),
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
    const skewSec = Math.max(0, lastSec - nowSec);
    return {
      type: 'clock_rollback',
      title: 'Clock Rollback Guard Triggered',
      badge: 'Time Sync Error',
      skewText: skewSec > 0 ? `${formatLicenseRelativeTime(skewSec)} behind` : 'Desynchronized',
      currentDate: formatLicenseDate(nowSec),
      recordedDate: formatLicenseDate(lastSec),
      description: `Your system clock is behind the monotonic state ledger by approximately ${formatLicenseRelativeTime(skewSec)}. Anti-tamper protection halts license verification to prevent replay attacks. Please sync your OS clock automatically.`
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
      description: 'This license certificate is bound to another device. Copy your Node HWID below and request an updated license bound to this hardware.'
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
