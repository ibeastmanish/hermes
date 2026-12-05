//! Cryptographic License Certificate & Clock Rollback Engine
//!
//! Provides Ed25519 signature verification against the embedded Creator Public Key,
//! hardware binding enforcement, and monotonic system clock-rollback protection.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum accepted serialized license token size (16 KiB) to guard against decode/JSON DoS.
pub const MAX_LICENSE_TOKEN_BYTES: usize = 16 * 1024;
/// Maximum accepted persisted clock state file size (4 KiB).
const MAX_CLOCK_STATE_BYTES: u64 = 4096;

/// Master Creator Ed25519 Public Key (Hex Encoded).
/// Only certificates signed by the corresponding offline Creator Private Key are accepted.
/// Note: Can be overridden at compile time via `HERMES_CREATOR_PUBKEY_HEX` during release key rotation.
pub const CREATOR_PUBLIC_KEY_HEX: &str = "ddfc2ca4647916de2dfb20ca5968b051ffd5f0d4a50c5bb99de521d7d6fd2a91";

/// Returns the active Creator Ed25519 verifying key hex string.
pub fn creator_public_key_hex() -> &'static str {
    option_env!("HERMES_CREATOR_PUBKEY_HEX").unwrap_or(CREATOR_PUBLIC_KEY_HEX)
}

fn load_creator_verifying_key() -> Result<VerifyingKey, VerificationError> {
    let pub_bytes = hex::decode(creator_public_key_hex())
        .map_err(|e| VerificationError::KeyError(format!("Failed to decode Creator public key: {e}")))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| VerificationError::KeyError("Creator public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| VerificationError::KeyError(format!("Invalid Creator verifying key: {e}")))
}

fn parse_and_verify_cert_signature(
    token: &str,
    vkey: &VerifyingKey,
) -> Result<LicenseCertificate, VerificationError> {
    let token = token.trim().trim_matches('"').trim_matches('\'').trim();
    if token.len() > MAX_LICENSE_TOKEN_BYTES {
        return Err(VerificationError::MalformedToken);
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[0] != "HERMES-LIC-v1" || parts[1].is_empty() || parts[2].len() != 128 {
        return Err(VerificationError::MalformedToken);
    }

    let payload_bytes = hex::decode(parts[1])
        .map_err(|e| VerificationError::InvalidEncoding(format!("Payload hex decode error: {e}")))?;
    let sig_bytes = hex::decode(parts[2])
        .map_err(|e| VerificationError::InvalidEncoding(format!("Signature hex decode error: {e}")))?;

    if sig_bytes.len() != 64 {
        return Err(VerificationError::InvalidSignature);
    }

    let cert: LicenseCertificate = serde_json::from_slice(&payload_bytes)
        .map_err(|e| VerificationError::InvalidEncoding(format!("JSON parse error: {e}")))?;

    if cert.lic_id.trim().is_empty() || cert.hwid.trim().is_empty() {
        return Err(VerificationError::InvalidEncoding("Certificate missing required lic_id or hwid".into()));
    }

    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VerificationError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_array);

    let candidate_tiers: &[&str] = match cert.tier {
        LicenseTier::AlphaTester => &["ALPHATESTER", "ALPHA_TESTER", "OPERATOR", "AlphaTester", "Operator"],
        LicenseTier::Creator => &["CREATOR", "SOVEREIGN", "Creator", "Sovereign"],
        LicenseTier::Vip => &["VIP", "Vip"],
        LicenseTier::Auditor => &["AUDITOR", "Auditor"],
    };

    let signature_valid = candidate_tiers.iter().any(|tier_str| {
        let preimage = format!(
            "HERMES_LIC_V1|{}|{}|{}|{}|{}|{}",
            cert.lic_id,
            tier_str,
            cert.hwid.trim().to_uppercase(),
            cert.issued_at,
            cert.expires_at,
            cert.metadata.trim()
        );
        vkey.verify_strict(preimage.as_bytes(), &signature).is_ok()
    });

    if !signature_valid {
        return Err(VerificationError::InvalidSignature);
    }

    Ok(cert)
}

/// Maximum tolerated backward system clock jitter (5 minutes).
pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;

/// License authorization tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseTier {
    /// Full unrestricted creator / development access.
    #[serde(alias = "CREATOR", alias = "creator", alias = "SOVEREIGN", alias = "sovereign")]
    Creator,
    /// Standard bounded closed-alpha testing access.
    #[serde(alias = "ALPHATESTER", alias = "alphatester", alias = "ALPHA_TESTER", alias = "alpha_tester", alias = "Operator", alias = "operator", alias = "OPERATOR")]
    AlphaTester,
    /// VIP / Partner bounded access.
    #[serde(alias = "VIP", alias = "vip")]
    Vip,
    /// Security auditor access (read-only node inspection).
    #[serde(alias = "AUDITOR", alias = "auditor")]
    Auditor,
}

impl LicenseTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            LicenseTier::Creator => "CREATOR",
            LicenseTier::AlphaTester => "ALPHATESTER",
            LicenseTier::Vip => "VIP",
            LicenseTier::Auditor => "AUDITOR",
        }
    }
}

/// The inner signed payload of a Hermes License Certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseCertificate {
    /// Unique license tracking ID (e.g. "LIC-ALPHA-1049").
    pub lic_id: String,
    /// Assigned license tier.
    pub tier: LicenseTier,
    /// Hardware ID this license is cryptographically bound to ("HM-XXXX-XXXX-XXXX-XXXX").
    /// Wildcard "*" is permitted exclusively for Creator-tier keys.
    pub hwid: String,
    /// Unix timestamp (seconds) when this license was issued.
    pub issued_at: u64,
    /// Unix timestamp (seconds) when this license expires (or u64::MAX for permanent).
    pub expires_at: u64,
    /// Optional metadata notes (e.g. "Tester: Alice").
    pub metadata: String,
}

impl LicenseCertificate {
    /// Serializes the certificate into a canonical signing preimage.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let canonical_str = format!(
            "HERMES_LIC_V1|{}|{}|{}|{}|{}|{}",
            self.lic_id,
            self.tier.as_str(),
            self.hwid.trim().to_uppercase(),
            self.issued_at,
            self.expires_at,
            self.metadata.trim()
        );
        canonical_str.into_bytes()
    }

    /// Signs this certificate with the Creator's 32-byte private key and returns the token string.
    pub fn sign(&self, signing_key_bytes: &[u8; 32]) -> Result<String, String> {
        let signing_key = SigningKey::from_bytes(signing_key_bytes);
        let preimage = self.canonical_bytes();
        let signature = signing_key.sign(&preimage);

        let cert_json = serde_json::to_string(self).map_err(|e| e.to_string())?;
        let payload_hex = hex::encode(cert_json.as_bytes());
        let sig_hex = hex::encode(signature.to_bytes());

        Ok(format!("HERMES-LIC-v1.{payload_hex}.{sig_hex}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedClockEnvelope {
    version: u8,
    last_seen_unix: u64,
    hwid_digest: String,
    mac: String,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq_32(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 32 || b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn derive_clock_mac_key(local_hwid: &str) -> [u8; 32] {
    let normalized_hwid = local_hwid.trim().to_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"HERMES-MONOTONIC-CLOCK-KEY-V2|");
    hasher.update(creator_public_key_hex().as_bytes());
    hasher.update(b"|");
    hasher.update(normalized_hwid.as_bytes());
    hasher.finalize().into()
}

fn compute_clock_hwid_digest(local_hwid: &str) -> String {
    let normalized_hwid = local_hwid.trim().to_uppercase();
    let digest = Sha256::digest(normalized_hwid.as_bytes());
    hex::encode(digest)
}

fn compute_clock_envelope_mac(last_seen_unix: u64, hwid_digest: &str, local_hwid: &str) -> String {
    let key = derive_clock_mac_key(local_hwid);
    let msg = format!("HERMES-CLOCK-V2|{last_seen_unix}|{hwid_digest}");
    hex::encode(hmac_sha256(&key, msg.as_bytes()))
}

/// Monotonic clock state tracking the highest Unix timestamp ever witnessed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClockState {
    /// Maximum observed Unix timestamp in seconds.
    pub last_seen_unix: u64,
}

impl ClockState {
    /// Initializes or loads clock state from disk (prefer `load_verified_or_init` for licensing).
    pub fn load_or_init<P: AsRef<Path>>(path: P) -> Self {
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(state) = serde_json::from_slice::<ClockState>(&bytes) {
                return state;
            }
        }
        let now = current_unix_timestamp();
        Self { last_seen_unix: now }
    }

    /// Loads and authenticates the monotonic clock state, failing closed on tampering,
    /// corruption, hardware mismatch, or missing state when `require_existing` is true.
    pub fn load_verified_or_init<P: AsRef<Path>>(
        path: P,
        local_hwid: &str,
        require_existing: bool,
    ) -> Result<Self, VerificationError> {
        let path_ref = path.as_ref();
        if !path_ref.exists() {
            if require_existing {
                return Err(VerificationError::ClockStateTampered(
                    "Monotonic clock state missing for existing license".into(),
                ));
            }
            return Ok(Self {
                last_seen_unix: current_unix_timestamp(),
            });
        }

        let meta = std::fs::metadata(path_ref).map_err(|e| {
            VerificationError::ClockStateTampered(format!("Unable to stat clock state: {e}"))
        })?;
        if meta.len() > MAX_CLOCK_STATE_BYTES {
            return Err(VerificationError::ClockStateTampered(
                "Clock state file exceeds maximum allowed size".into(),
            ));
        }

        let bytes = std::fs::read(path_ref).map_err(|e| {
            VerificationError::ClockStateTampered(format!("Unable to read clock state: {e}"))
        })?;
        let env: PersistedClockEnvelope = serde_json::from_slice(&bytes).map_err(|e| {
            VerificationError::ClockStateTampered(format!("Corrupt or unauthenticated clock state: {e}"))
        })?;

        if env.version != 2 {
            return Err(VerificationError::ClockStateTampered(
                "Unsupported clock state envelope version".into(),
            ));
        }

        let expected_digest = compute_clock_hwid_digest(local_hwid);
        if env.hwid_digest != expected_digest {
            return Err(VerificationError::ClockStateTampered(
                "Clock state hardware binding mismatch".into(),
            ));
        }

        let expected_mac_hex =
            compute_clock_envelope_mac(env.last_seen_unix, &env.hwid_digest, local_hwid);
        let actual_mac = hex::decode(&env.mac).map_err(|_| {
            VerificationError::ClockStateTampered("Malformed clock state MAC encoding".into())
        })?;
        let expected_mac = hex::decode(&expected_mac_hex).map_err(|_| {
            VerificationError::ClockStateTampered("Internal MAC encoding error".into())
        })?;

        if !constant_time_eq_32(&actual_mac, &expected_mac) {
            return Err(VerificationError::ClockStateTampered(
                "Clock state integrity check failed (invalid MAC)".into(),
            ));
        }

        Ok(Self {
            last_seen_unix: env.last_seen_unix,
        })
    }

    /// Atomically persists an unauthenticated clock state to disk (legacy helper).
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        atomic_write_file(path.as_ref(), &bytes)
    }

    /// Atomically persists a hardware-bound, HMAC-SHA256 authenticated clock state to disk.
    pub fn save_verified<P: AsRef<Path>>(&self, path: P, local_hwid: &str) -> Result<(), String> {
        let hwid_digest = compute_clock_hwid_digest(local_hwid);
        let mac = compute_clock_envelope_mac(self.last_seen_unix, &hwid_digest, local_hwid);
        let env = PersistedClockEnvelope {
            version: 2,
            last_seen_unix: self.last_seen_unix,
            hwid_digest,
            mac,
        };
        let bytes = serde_json::to_vec_pretty(&env).map_err(|e| e.to_string())?;
        atomic_write_file(path.as_ref(), &bytes)
    }

    /// Checks for monotonic clock rollback and advances the recorded timestamp.
    pub fn update(&mut self, now: u64) -> Result<(), VerificationError> {
        if now + CLOCK_SKEW_TOLERANCE_SECS < self.last_seen_unix {
            return Err(VerificationError::ClockRollbackDetected {
                now,
                last_seen: self.last_seen_unix,
            });
        }
        if now > self.last_seen_unix {
            self.last_seen_unix = now;
        }
        Ok(())
    }
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hermes_clock.state");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    Ok(())
}

/// Result of license verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationResult {
    /// Valid active license certificate.
    Valid {
        cert: LicenseCertificate,
        remaining_seconds: u64,
        tier: LicenseTier,
    },
}

/// Potential errors encountered during license verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationError {
    MalformedToken,
    InvalidEncoding(String),
    InvalidSignature,
    HwidMismatch { expected: String, actual: String },
    Expired { expires_at: u64, now: u64 },
    ClockRollbackDetected { now: u64, last_seen: u64 },
    ClockStateTampered(String),
    KeyError(String),
}

impl std::fmt::Display for VerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerificationError::MalformedToken => write!(f, "Malformed license token format"),
            VerificationError::InvalidEncoding(e) => write!(f, "Invalid payload encoding: {e}"),
            VerificationError::InvalidSignature => write!(f, "Invalid Ed25519 signature: License was not signed by Creator master key"),
            VerificationError::HwidMismatch { expected, actual } => write!(f, "Hardware ID mismatch: License is bound to {expected}, but this node is {actual}"),
            VerificationError::Expired { expires_at, now } => write!(f, "License has expired: Expiry={expires_at}, CurrentTime={now}"),
            VerificationError::ClockRollbackDetected { now, last_seen } => write!(f, "Clock rollback detected: Current system clock ({now}) is behind last recorded timestamp ({last_seen})"),
            VerificationError::ClockStateTampered(reason) => write!(f, "Clock state integrity check failed: {reason}"),
            VerificationError::KeyError(e) => write!(f, "Creator public key derivation error: {e}"),
        }
    }
}

impl std::error::Error for VerificationError {}

/// Verifies a license token against local HWID, Creator public key, and monotonic clock.
pub struct LicenseVerifier;

impl LicenseVerifier {
    /// Extracts the license ID (lic_id) from a raw token without signature verification.
    pub fn parse_lic_id(token: &str) -> Option<String> {
        let token = token.trim().trim_matches('"').trim_matches('\'').trim();
        if token.len() > MAX_LICENSE_TOKEN_BYTES {
            return None;
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts[0] != "HERMES-LIC-v1" || parts[1].is_empty() || parts[2].len() != 128 {
            return None;
        }
        let payload_bytes = hex::decode(parts[1]).ok()?;
        let cert: LicenseCertificate = serde_json::from_slice(&payload_bytes).ok()?;
        Some(cert.lic_id)
    }

    /// Parses and cryptographically verifies a raw license token.
    pub fn verify(
        token: &str,
        local_hwid: &str,
        clock_state: &mut ClockState,
    ) -> Result<VerificationResult, VerificationError> {
        let vkey = load_creator_verifying_key()?;
        Self::verify_with_key(token, local_hwid, clock_state, &vkey)
    }

    /// Parses and verifies a license token against an explicit Ed25519 verifying key.
    pub fn verify_with_key(
        token: &str,
        local_hwid: &str,
        clock_state: &mut ClockState,
        vkey: &VerifyingKey,
    ) -> Result<VerificationResult, VerificationError> {
        let cert = parse_and_verify_cert_signature(token, vkey)?;

        // Verify HWID Binding (Creator tier with "*" can bypass hardware restriction)
        let normalized_local = local_hwid.trim().to_uppercase();
        let normalized_cert_hwid = cert.hwid.trim().to_uppercase();

        let hwid_allowed = if cert.tier == LicenseTier::Creator && normalized_cert_hwid == "*" {
            true
        } else {
            normalized_cert_hwid == normalized_local
        };

        if !hwid_allowed {
            return Err(VerificationError::HwidMismatch {
                expected: cert.hwid.clone(),
                actual: local_hwid.to_string(),
            });
        }

        // Monotonic Clock-Rollback & Expiration Verification
        let now = current_unix_timestamp();
        clock_state.update(now)?;

        if now + CLOCK_SKEW_TOLERANCE_SECS < cert.issued_at {
            return Err(VerificationError::ClockRollbackDetected {
                now,
                last_seen: cert.issued_at,
            });
        }

        if cert.expires_at < cert.issued_at || now > cert.expires_at {
            return Err(VerificationError::Expired {
                expires_at: cert.expires_at,
                now,
            });
        }

        let remaining_seconds = cert.expires_at.saturating_sub(now);

        Ok(VerificationResult::Valid {
            tier: cert.tier,
            cert,
            remaining_seconds,
        })
    }

    /// Verifies a peer's Creator Access Pass presented during P2P handshake.
    /// Guarantees that the remote peer is an authorized alpha node signed by Creator master key.
    pub fn verify_peer_pass(token: &str) -> Result<LicenseCertificate, VerificationError> {
        let vkey = load_creator_verifying_key()?;
        Self::verify_peer_pass_with_key(token, &vkey)
    }

    /// Verifies a peer's Creator Access Pass against an explicit Ed25519 verifying key.
    pub fn verify_peer_pass_with_key(
        token: &str,
        vkey: &VerifyingKey,
    ) -> Result<LicenseCertificate, VerificationError> {
        let cert = parse_and_verify_cert_signature(token, vkey)?;

        let now = current_unix_timestamp();
        if cert.expires_at < cert.issued_at || now > cert.expires_at {
            return Err(VerificationError::Expired {
                expires_at: cert.expires_at,
                now,
            });
        }

        Ok(cert)
    }
}

/// Helper returning current system clock in Unix seconds.
pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    #[test]
    fn test_license_lifecycle_and_rollback() {
        // Ephemeral test-only keypair (never embed production/creator private keys in source)
        let mut priv_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut priv_bytes);
        let vkey = SigningKey::from_bytes(&priv_bytes).verifying_key();

        let cert = LicenseCertificate {
            lic_id: "LIC-TEST-0001".into(),
            tier: LicenseTier::AlphaTester,
            hwid: "HM-TEST-1234-5678-ABCD".into(),
            issued_at: current_unix_timestamp(),
            expires_at: current_unix_timestamp() + 86400 * 30, // 30 days
            metadata: "Test User".into(),
        };

        let token = cert.sign(&priv_bytes).unwrap();
        assert!(token.starts_with("HERMES-LIC-v1."));

        let mut clock = ClockState { last_seen_unix: cert.issued_at };

        // Test successful validation against test verifying key
        let result = LicenseVerifier::verify_with_key(&token, "HM-TEST-1234-5678-ABCD", &mut clock, &vkey);
        assert!(result.is_ok());

        // Test signature rejection under a different verifying key (e.g. production Creator key)
        assert!(matches!(
            LicenseVerifier::verify(&token, "HM-TEST-1234-5678-ABCD", &mut clock),
            Err(VerificationError::InvalidSignature)
        ));

        // Test HWID mismatch
        let hwid_err = LicenseVerifier::verify_with_key(&token, "HM-WRONG-HWID-0000-0000", &mut clock, &vkey);
        assert!(matches!(hwid_err, Err(VerificationError::HwidMismatch { .. })));

        // Test clock rollback tamper
        let mut tampered_clock = ClockState { last_seen_unix: current_unix_timestamp() + 50000 };
        let rollback_err = LicenseVerifier::verify_with_key(&token, "HM-TEST-1234-5678-ABCD", &mut tampered_clock, &vkey);
        assert!(matches!(rollback_err, Err(VerificationError::ClockRollbackDetected { .. })));

        // Test pre-issuance clock rollback rejection
        let future_cert = LicenseCertificate {
            lic_id: "LIC-TEST-FUTURE".into(),
            tier: LicenseTier::AlphaTester,
            hwid: "HM-TEST-1234-5678-ABCD".into(),
            issued_at: current_unix_timestamp() + CLOCK_SKEW_TOLERANCE_SECS + 120,
            expires_at: current_unix_timestamp() + 86400 * 30,
            metadata: "Future Issued".into(),
        };
        let future_token = future_cert.sign(&priv_bytes).unwrap();
        let future_err = LicenseVerifier::verify_with_key(&future_token, "HM-TEST-1234-5678-ABCD", &mut clock, &vkey);
        assert!(matches!(future_err, Err(VerificationError::ClockRollbackDetected { .. })));
    }

    #[test]
    fn test_clock_state_authenticated_persistence_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "hermes_clock_test_{}_{}",
            std::process::id(),
            current_unix_timestamp()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let clock_path = dir.join("hermes_clock.state");
        let hwid = "HM-TEST-1111-2222-3333";

        // Missing file when required must fail closed
        assert!(matches!(
            ClockState::load_verified_or_init(&clock_path, hwid, true),
            Err(VerificationError::ClockStateTampered(_))
        ));

        // Initial load when not required succeeds and saves authenticated state
        let state = ClockState::load_verified_or_init(&clock_path, hwid, false).unwrap();
        state.save_verified(&clock_path, hwid).unwrap();

        let reloaded = ClockState::load_verified_or_init(&clock_path, hwid, true).unwrap();
        assert_eq!(reloaded.last_seen_unix, state.last_seen_unix);

        // Wrong HWID must fail closed
        assert!(matches!(
            ClockState::load_verified_or_init(&clock_path, "HM-OTHER-0000-0000-0000", true),
            Err(VerificationError::ClockStateTampered(_))
        ));

        // Tampering timestamp in JSON must fail closed
        let mut raw_val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&clock_path).unwrap()).unwrap();
        raw_val["last_seen_unix"] = serde_json::json!(1);
        std::fs::write(&clock_path, serde_json::to_vec(&raw_val).unwrap()).unwrap();
        assert!(matches!(
            ClockState::load_verified_or_init(&clock_path, hwid, true),
            Err(VerificationError::ClockStateTampered(_))
        ));

        // Legacy unsigned JSON without MAC must fail closed
        std::fs::write(&clock_path, br#"{"last_seen_unix": 100}"#).unwrap();
        assert!(matches!(
            ClockState::load_verified_or_init(&clock_path, hwid, true),
            Err(VerificationError::ClockStateTampered(_))
        ));

        // Corrupt bytes must fail closed
        std::fs::write(&clock_path, b"not-json-garbage").unwrap();
        assert!(matches!(
            ClockState::load_verified_or_init(&clock_path, hwid, true),
            Err(VerificationError::ClockStateTampered(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_oversized_token_rejected_before_hex_decode() {
        let huge_payload = "a".repeat(MAX_LICENSE_TOKEN_BYTES + 100);
        let huge_token = format!("HERMES-LIC-v1.{huge_payload}.{}", "b".repeat(128));
        assert!(LicenseVerifier::parse_lic_id(&huge_token).is_none());
        let mut clock = ClockState { last_seen_unix: current_unix_timestamp() };
        assert!(matches!(
            LicenseVerifier::verify(&huge_token, "HM-TEST-1111-2222-3333", &mut clock),
            Err(VerificationError::MalformedToken)
        ));
    }
}
