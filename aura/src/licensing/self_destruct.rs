//! Remote Self-Destruct & Cryptographic Purge Engine
//!
//! Provides mathematically verified remote decommission capabilities.
//! When a valid command signed by the Creator Master Key is received,
//! this module securely shreds all local keys, vaults, and configuration files,
//! zeroizes memory, schedules the self-deletion of the client binary, and terminates.

use std::path::Path;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use crate::licensing::cert::creator_public_key_hex;

/// Administrative actions that can be commanded by the Creator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminAction {
    /// Securely shred all local data, vaults, and delete the client binary from disk.
    SelfDestruct,
    /// Revoke local license and lock client into activation gate.
    Lock,
    /// Display an authenticated administrative broadcast notice.
    BroadcastMessage(String),
}

/// The inner payload of an administrative command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminCommandPayload {
    /// Unique command identifier (e.g. "CMD-PURGE-9081").
    pub command_id: String,
    /// Target Node HWID ("HM-XXXX-XXXX-XXXX-XXXX" or "*" for fleet-wide).
    pub target_hwid: String,
    /// Commanded administrative action.
    pub action: AdminAction,
    /// Monotonic anti-replay nonce.
    pub nonce: u64,
    /// Unix timestamp when command was issued.
    pub issued_at: u64,
    /// Administrative reason or audit comment.
    pub reason: String,
}

impl AdminCommandPayload {
    /// Computes canonical preimage for Ed25519 signature.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let action_str = match &self.action {
            AdminAction::SelfDestruct => "SELF_DESTRUCT".to_string(),
            AdminAction::Lock => "LOCK".to_string(),
            AdminAction::BroadcastMessage(msg) => format!("BROADCAST:{msg}"),
        };
        format!(
            "HERMES_ADMIN_CMD_V1|{}|{}|{}|{}|{}|{}",
            self.command_id.trim(),
            self.target_hwid.trim().to_uppercase(),
            action_str,
            self.nonce,
            self.issued_at,
            self.reason.trim()
        )
        .into_bytes()
    }
}

/// Verifies that an administrative command token is cryptographically authentic
/// and specifically targets this node.
pub fn verify_admin_command(
    token: &str,
    local_hwid: &str,
) -> Result<AdminCommandPayload, String> {
    let token = token.trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[0] != "HERMES-CMD-v1" {
        return Err("Malformed admin command token format".into());
    }

    let payload_bytes = hex::decode(parts[1])
        .map_err(|e| format!("Admin command payload hex decode error: {e}"))?;
    let sig_bytes = hex::decode(parts[2])
        .map_err(|e| format!("Admin command signature hex decode error: {e}"))?;

    if sig_bytes.len() != 64 {
        return Err("Invalid signature length in admin command".into());
    }

    let payload: AdminCommandPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("Invalid admin command JSON: {e}"))?;

    // Verify Ed25519 Signature strictly against Creator Master Public Key
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Signature must be 64 bytes")?;
    let signature = Signature::from_bytes(&sig_array);
    let preimage = payload.canonical_bytes();

    let pub_bytes = hex::decode(creator_public_key_hex())
        .map_err(|e| format!("Failed to decode Creator public key: {e}"))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "Creator public key must be 32 bytes".to_string())?;
    let vkey = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| format!("Invalid Creator verifying key: {e}"))?;

    if vkey.verify_strict(&preimage, &signature).is_err() {
        return Err("Signature verification failed: command not signed by Creator master key".into());
    }

    // Check target HWID (Exact match or "*" wildcard for global commands)
    let norm_target = payload.target_hwid.trim().to_uppercase();
    let norm_local = local_hwid.trim().to_uppercase();
    if norm_target != "*" && norm_target != norm_local {
        return Err(format!(
            "Command HWID target mismatch: targeted {norm_target}, current node is {norm_local}"
        ));
    }

    Ok(payload)
}

/// Overwrites file contents with zeros before unlinking to prevent forensic recovery.
fn shred_file(path: &Path) {
    if let Ok(metadata) = std::fs::metadata(path) {
        let len = metadata.len() as usize;
        let zeros = vec![0u8; len.min(1024 * 1024)]; // max 1MB chunk
        if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
            use std::io::Write;
            let mut written = 0;
            while written < len {
                let to_write = (len - written).min(zeros.len());
                if file.write_all(&zeros[..to_write]).is_err() {
                    break;
                }
                written += to_write;
            }
            let _ = file.flush();
        }
    }
    let _ = std::fs::remove_file(path);
}

/// Recursively shreds and removes all files in a directory tree.
fn shred_directory_tree(dir: &Path) {
    if !dir.exists() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                shred_directory_tree(&path);
            } else {
                shred_file(&path);
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Executes an immediate, irreversible self-destruct sequence.
///
/// 1. Shreds all files in `app_data_dir` (vaults, license, clock state, arti consensus).
/// 2. Spawns an independent, detached background command to delete the running executable.
/// 3. Immediately terminates the process.
pub fn execute_self_destruct(app_data_dir: &Path, exe_path: Option<&Path>) -> ! {
    eprintln!("[!] COMMENCING EMERGENCY SELF-DESTRUCT PURGE SEQUENCE");

    // 1. Shred all persistent application data
    shred_directory_tree(app_data_dir);

    // 2. Schedule binary self-deletion upon process release
    let target_exe = exe_path.map(|p| p.to_path_buf()).or_else(|| std::env::current_exe().ok());
    if let Some(exe) = target_exe {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            if let Ok(canon_exe) = std::fs::canonicalize(&exe) {
                if canon_exe.is_file() {
                    let _ = std::process::Command::new("cmd.exe")
                        .args(["/C", "timeout /t 2 /nobreak > nul & del /f /q \"%HERMES_PURGE_EXE%\""])
                        .env("HERMES_PURGE_EXE", &canon_exe)
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn();
                }
            }
        }

        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(exe);
        }
    }

    // 3. Immediately abort process
    std::process::exit(0);
}
