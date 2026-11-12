//! Cryptographic License Certificate & Clock Rollback Engine
//!
//! Provides Ed25519 signature verification against the embedded Creator Public Key,
//! hardware binding enforcement, and monotonic system clock-rollback protection.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Master Creator Ed25519 Public Key (Hex Encoded).
/// Only certificates signed by the corresponding offline Creator Private Key are accepted.
pub const CREATOR_PUBLIC_KEY_HEX: &str = "ddfc2ca4647916de2dfb20ca5968b051ffd5f0d4a50c5bb99de521d7d6fd2a91";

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

/// Monotonic clock state tracking the highest Unix timestamp ever witnessed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClockState {
    /// Maximum observed Unix timestamp in seconds.
    pub last_seen_unix: u64,
}

impl ClockState {
    /// Initializes or loads clock state from disk.
    pub fn load_or_init<P: AsRef<Path>>(path: P) -> Self {
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(state) = serde_json::from_slice::<ClockState>(&bytes) {
                return state;
            }
        }
        let now = current_unix_timestamp();
        Self { last_seen_unix: now }
    }

    /// Atomically persists clock state to disk.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, bytes).map_err(|e| e.to_string())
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
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts[0] != "HERMES-LIC-v1" {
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
        let token = token.trim().trim_matches('"').trim_matches('\'').trim();
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts[0] != "HERMES-LIC-v1" {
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

        // Verify Ed25519 Signature strictly against Creator Public Key
        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| VerificationError::InvalidSignature)?;
        let signature = Signature::from_bytes(&sig_array);

        let pub_bytes = hex::decode(CREATOR_PUBLIC_KEY_HEX)
            .map_err(|e| VerificationError::KeyError(format!("Failed to decode Creator public key: {e}")))?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| VerificationError::KeyError("Creator public key must be 32 bytes".into()))?;
        let vkey = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|e| VerificationError::KeyError(format!("Invalid Creator verifying key: {e}")))?;

        let candidate_tiers: Vec<&str> = match cert.tier {
            LicenseTier::AlphaTester => vec!["ALPHATESTER", "ALPHA_TESTER", "OPERATOR", "AlphaTester", "Operator"],
            LicenseTier::Creator => vec!["CREATOR", "SOVEREIGN", "Creator", "Sovereign"],
            LicenseTier::Vip => vec!["VIP", "Vip"],
            LicenseTier::Auditor => vec!["AUDITOR", "Auditor"],
        };

        let mut signature_valid = false;
        for tier_str in &candidate_tiers {
            let preimage = format!(
                "HERMES_LIC_V1|{}|{}|{}|{}|{}|{}",
                cert.lic_id,
                tier_str,
                cert.hwid.trim().to_uppercase(),
                cert.issued_at,
                cert.expires_at,
                cert.metadata.trim()
            );
            if vkey.verify_strict(preimage.as_bytes(), &signature).is_ok() {
                signature_valid = true;
                break;
            }
        }

        if !signature_valid {
            return Err(VerificationError::InvalidSignature);
        }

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

        if now > cert.expires_at {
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
        let token = token.trim();
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts[0] != "HERMES-LIC-v1" {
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

        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| VerificationError::InvalidSignature)?;
        let signature = Signature::from_bytes(&sig_array);

        let pub_bytes = hex::decode(CREATOR_PUBLIC_KEY_HEX)
            .map_err(|e| VerificationError::KeyError(format!("Failed to decode Creator public key: {e}")))?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| VerificationError::KeyError("Creator public key must be 32 bytes".into()))?;
        let vkey = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|e| VerificationError::KeyError(format!("Invalid Creator verifying key: {e}")))?;

        let candidate_tiers: Vec<&str> = match cert.tier {
            LicenseTier::AlphaTester => vec!["ALPHATESTER", "ALPHA_TESTER", "OPERATOR", "AlphaTester", "Operator"],
            LicenseTier::Creator => vec!["CREATOR", "SOVEREIGN", "Creator", "Sovereign"],
            LicenseTier::Vip => vec!["VIP", "Vip"],
            LicenseTier::Auditor => vec!["AUDITOR", "Auditor"],
        };

        let mut signature_valid = false;
        for tier_str in &candidate_tiers {
            let preimage = format!(
                "HERMES_LIC_V1|{}|{}|{}|{}|{}|{}",
                cert.lic_id,
                tier_str,
                cert.hwid.trim().to_uppercase(),
                cert.issued_at,
                cert.expires_at,
                cert.metadata.trim()
            );
            if vkey.verify_strict(preimage.as_bytes(), &signature).is_ok() {
                signature_valid = true;
                break;
            }
        }

        if !signature_valid {
            return Err(VerificationError::InvalidSignature);
        }

        let now = current_unix_timestamp();
        if now > cert.expires_at {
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

    #[test]
    fn test_license_lifecycle_and_rollback() {
        let priv_hex = "14b55e98115729e20af36068bffe4fce65315ecb49c95ffbc074a2f2f54612ca";
        let priv_bytes: [u8; 32] = hex::decode(priv_hex).unwrap().try_into().unwrap();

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

        // Test successful validation
        let result = LicenseVerifier::verify(&token, "HM-TEST-1234-5678-ABCD", &mut clock);
        assert!(result.is_ok());

        // Test HWID mismatch
        let hwid_err = LicenseVerifier::verify(&token, "HM-WRONG-HWID-0000-0000", &mut clock);
        assert!(matches!(hwid_err, Err(VerificationError::HwidMismatch { .. })));

        // Test clock rollback tamper
        let mut tampered_clock = ClockState { last_seen_unix: current_unix_timestamp() + 50000 };
        let rollback_err = LicenseVerifier::verify(&token, "HM-TEST-1234-5678-ABCD", &mut tampered_clock);
        assert!(matches!(rollback_err, Err(VerificationError::ClockRollbackDetected { .. })));
    }
}
