//! Sovereign Over-The-Air (OTA) Update Verification & Staging Subsystem
//! ---------------------------------------------------------------------
//! Provides cryptographic verification of OTA build manifests and binary payloads.
//! Enforces:
//! 1. Monotonic versioning to prevent downgrade/replay attacks.
//! 2. Ed25519 signature validation against embedded Creator Public Key.
//! 3. SHA-256 payload integrity validation before disk staging.
//! 4. Windows pending hot-swap staging for `hermes.exe` supervisor.

use std::path::{Path, PathBuf};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::licensing::cert::creator_public_key_hex;

/// Incoming OTA update offer payload from Creator Admin Command Center
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtaOffer {
    pub build_id: String,
    pub label: String,
    pub version: String,
    pub version_code: u32,
    pub sha256: String,
    pub file_size: u64,
    pub creator_sig: String,
    pub release_notes: String,
    pub stream_url: String,
    #[serde(default)]
    pub mandatory: bool,
}

/// Maximum allowed OTA binary download size (256 MiB).
pub const MAX_OTA_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Verifies an OTA offer cryptographically before accepting
pub fn verify_ota_offer(offer: &OtaOffer, local_version_code: u32) -> Result<(), String> {
    if offer.version_code <= local_version_code {
        return Err(format!(
            "Rollback attempt blocked: Proposed version_code {} <= local version_code {}",
            offer.version_code, local_version_code
        ));
    }

    let preimage = format!(
        "HERMES_OTA_V1|{}|{}|{}|{}",
        offer.build_id.trim(),
        offer.version.trim(),
        offer.version_code,
        offer.sha256.trim().to_lowercase()
    );

    let sig_bytes = hex::decode(&offer.creator_sig)
        .map_err(|e| format!("Invalid signature hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let pub_bytes = hex::decode(creator_public_key_hex())
        .map_err(|e| format!("Failed to decode Creator public key: {e}"))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "Creator public key must be 32 bytes".to_string())?;
    let vkey = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| format!("Invalid Creator verifying key: {e}"))?;

    if vkey.verify_strict(preimage.as_bytes(), &signature).is_err() {
        return Err("Creator Ed25519 digital signature verification failed".to_string());
    }

    Ok(())
}

/// Validates binary payload SHA-256 and stages file for launcher supervisor
pub fn verify_and_stage_binary(
    payload_bytes: &[u8],
    expected_sha256: &str,
    target_dir: &Path,
) -> Result<PathBuf, String> {
    if (payload_bytes.len() as u64) > MAX_OTA_BINARY_BYTES {
        return Err(format!(
            "OTA payload exceeds maximum allowed size ({MAX_OTA_BINARY_BYTES} bytes)"
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(payload_bytes);
    let actual_sha = hex::encode(hasher.finalize());

    if actual_sha != expected_sha256.trim().to_lowercase() {
        return Err(format!(
            "SHA-256 integrity check failed! Expected {}, got {}",
            expected_sha256, actual_sha
        ));
    }

    let bin_dir = target_dir.join("bin");
    let stage_path = if bin_dir.exists() {
        bin_dir.join("hermes_update.exe")
    } else {
        target_dir.join("hermes_update.exe")
    };

    let tmp_stage = stage_path.with_extension("exe.tmp");
    std::fs::write(&tmp_stage, payload_bytes)
        .map_err(|e| format!("Failed to write staged update to {}: {e}", tmp_stage.display()))?;
    std::fs::rename(&tmp_stage, &stage_path)
        .map_err(|e| format!("Failed to finalize staged update to {}: {e}", stage_path.display()))?;

    Ok(stage_path)
}

/// Checks if launcher previously executed an automatic rollback
pub fn check_recent_rollback(app_dir: &Path) -> Option<serde_json::Value> {
    let report_path = app_dir.join("hermes_rollback.json");
    if report_path.exists() {
        if let Ok(content) = std::fs::read_to_string(&report_path) {
            let _ = std::fs::remove_file(&report_path);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                return Some(val);
            }
        }
    }
    None
}
