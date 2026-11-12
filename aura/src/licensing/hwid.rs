//! Hardware Identity (HWID) Extraction Module for Hermes & Aura
//!
//! Generates a deterministic, machine-bound cryptographic fingerprint from native
//! Windows hardware identifiers (MachineGuid, CPU ID, Volume Serial Number) without
//! external command execution or clearnet network requests.

use sha3::{Digest, Sha3_256};

/// Canonical representation of a local node's hardware identity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NodeHwid {
    /// Full 32-byte SHA3-256 cryptographic digest of combined hardware telemetry.
    pub digest: [u8; 32],
    /// Ergonomic 16-character alphanumeric representation: "HM-XXXX-XXXX-XXXX-XXXX".
    pub formatted: String,
}

impl NodeHwid {
    /// Generates the node hardware identity for the current host machine.
    pub fn current() -> Self {
        Self::current_with_salt(None)
    }

    /// Generates the node hardware identity with an optional test salt.
    pub fn current_with_salt(salt: Option<&str>) -> Self {
        let raw = get_raw_hardware_telemetry();
        let mut hasher = Sha3_256::new();
        hasher.update(b"HERMES_HWID_V1:");
        hasher.update(raw.as_bytes());
        if let Some(s) = salt {
            let clean = s.trim();
            if !clean.is_empty() {
                hasher.update(b":SALT:");
                hasher.update(clean.as_bytes());
            }
        }
        let digest_slice = hasher.finalize();
        
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&digest_slice);

        let formatted = format_hwid(&digest);
        Self { digest, formatted }
    }

    /// Verifies if a formatted HWID string matches this node's hardware identity.
    pub fn matches(&self, candidate: &str) -> bool {
        let clean_candidate = candidate.trim().to_uppercase();
        self.formatted == clean_candidate
    }
}

/// Generates a randomized cryptographic test salt for hardware identity simulation.
pub fn generate_test_salt() -> String {
    let random_bytes = rand::random::<[u8; 8]>();
    hex::encode(random_bytes)
}

/// Formats a 32-byte digest into a human-readable "HM-XXXX-XXXX-XXXX-XXXX" string.
fn format_hwid(digest: &[u8; 32]) -> String {
    // Base32-like Crockford uppercase alphanumeric characters (excluding ambiguous I, L, O)
    const CHARS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut out = String::with_capacity(23);
    out.push_str("HM-");

    for i in 0..16 {
        let idx = (digest[i] as usize) % CHARS.len();
        out.push(CHARS[idx] as char);
        if (i + 1) % 4 == 0 && i < 15 {
            out.push('-');
        }
    }
    out
}

#[cfg(windows)]
static RAW_TELEMETRY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(windows)]
fn get_raw_hardware_telemetry() -> &'static str {
    RAW_TELEMETRY.get_or_init(|| {
        let machine_guid = get_windows_machine_guid().unwrap_or_else(|| "UNKNOWN_GUID".into());
        let cpu_info = get_cpu_telemetry();
        let volume_serial = get_system_volume_serial().unwrap_or(0xCAFE_BABE);

        format!("GUID={machine_guid};CPU={cpu_info};VOL={volume_serial:08X}")
    })
}

#[cfg(not(windows))]
static RAW_TELEMETRY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(not(windows))]
fn get_raw_hardware_telemetry() -> &'static str {
    RAW_TELEMETRY.get_or_init(|| {
        // Unix / macOS fallback for development and non-Windows environments
        let machine_id = std::fs::read_to_string("/etc/machine-id")
            .or_else(|_| std::fs::read_to_string("/var/lib/dbus/machine-id"))
            .unwrap_or_else(|_| "NON_WINDOWS_DEV_MACHINE".into());
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into());
        let cpu = get_cpu_telemetry();

        format!("UNIX_ID={};HOST={};CPU={}", machine_id.trim(), host, cpu)
    })
}

/// Extracts CPU model and feature bits using x86_64 __cpuid intrinsic.
#[allow(unused_unsafe)]
fn get_cpu_telemetry() -> String {
    #[cfg(all(windows, target_arch = "x86_64"))]
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadAffinityMask};
        // Temporarily pin thread execution to Core 0 (mask 1) so that CPUID telemetry
        // is 100% deterministic and invariant across Intel Hybrid (P-core vs E-core)
        // architectures and multi-threaded invocations.
        let prev_mask = SetThreadAffinityMask(GetCurrentThread(), 1);

        use core::arch::x86_64::__cpuid;
        let id0 = __cpuid(0);
        let id1 = __cpuid(1);

        if prev_mask != 0 {
            SetThreadAffinityMask(GetCurrentThread(), prev_mask);
        }

        // Bits 24-31 of EBX represent the Initial APIC ID, which varies depending
        // on which logical CPU core/thread executes the instruction. Mask it out to ensure
        // a 100% deterministic, invariant hardware fingerprint across all CPU cores.
        let stable_ebx = id1.ebx & 0x00FF_FFFF;
        format!(
            "V={:08X}_{:08X}_{:08X};F={:08X}_{:08X}_{:08X}_{:08X}",
            id0.ebx, id0.edx, id0.ecx,
            id1.eax, stable_ebx, id1.ecx, id1.edx
        )
    }
    #[cfg(all(not(windows), target_arch = "x86_64"))]
    unsafe {
        use core::arch::x86_64::__cpuid;
        let id0 = __cpuid(0);
        let id1 = __cpuid(1);
        let stable_ebx = id1.ebx & 0x00FF_FFFF;
        format!(
            "V={:08X}_{:08X}_{:08X};F={:08X}_{:08X}_{:08X}_{:08X}",
            id0.ebx, id0.edx, id0.ecx,
            id1.eax, stable_ebx, id1.ecx, id1.edx
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        std::env::consts::ARCH.to_string()
    }
}

#[cfg(windows)]
fn get_windows_machine_guid() -> Option<String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_64KEY,
    };

    // Subkey: "SOFTWARE\\Microsoft\\Cryptography\0"
    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0"
        .encode_utf16()
        .collect();
    // Value name: "MachineGuid\0"
    let value_name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();

    unsafe {
        let mut hkey: HKEY = std::mem::zeroed();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        );

        if status != 0 {
            return None;
        }

        let mut buf = [0u16; 128];
        let mut size = (buf.len() * std::mem::size_of::<u16>()) as u32;
        let mut val_type = 0u32;

        let query_status = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );

        RegCloseKey(hkey);

        if query_status != 0 {
            return None;
        }

        let u16_len = (size as usize) / std::mem::size_of::<u16>();
        let mut slice = &buf[..u16_len.min(buf.len())];
        while let Some(&0) = slice.last() {
            slice = &slice[..slice.len() - 1];
        }

        let guid = String::from_utf16_lossy(slice);
        let trimmed = guid.trim().to_uppercase();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }
}

#[cfg(windows)]
fn get_system_volume_serial() -> Option<u32> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    // Root path: "C:\\\0"
    let root_path: Vec<u16> = "C:\\\0".encode_utf16().collect();
    let mut serial: u32 = 0;

    unsafe {
        let success = GetVolumeInformationW(
            root_path.as_ptr(),
            null_mut(),
            0,
            &mut serial,
            null_mut(),
            null_mut(),
            null_mut(),
            0,
        );

        if success != 0 {
            Some(serial)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_hwid_generation() {
        let hwid = NodeHwid::current();
        println!("Generated Node HWID: {}", hwid.formatted);
        assert!(hwid.formatted.starts_with("HM-"));
        assert_eq!(hwid.formatted.len(), 22); // "HM-" + 4 + "-" + 4 + "-" + 4 + "-" + 4
        assert!(hwid.matches(&hwid.formatted));
        assert!(hwid.matches(&hwid.formatted.to_lowercase()));
    }
}
