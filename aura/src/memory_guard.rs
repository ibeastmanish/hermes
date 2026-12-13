use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// In-memory XOR obfuscation to mitigate plaintext heap scanning.
///
/// Stores sensitive buffers masked with a cryptographic one-time XOR pad in separate heap allocations.
/// Upon dropping, both the mask and masked data are securely zeroized.
/// Calling `unmask()` returns a `Zeroizing<Vec<u8>>` ensuring that the
/// temporary plaintext allocation is also zeroized upon drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MaskedMemory {
    pub(crate) mask: Vec<u8>,
    pub(crate) masked_data: Vec<u8>,
}

impl MaskedMemory {
    /// Masks `data` with a fresh CSPRNG (`OsRng`) one-time XOR pad.
    pub fn new(data: &[u8]) -> Self {
        let mut mask = vec![0u8; data.len()];
        OsRng.fill_bytes(&mut mask);

        let mut masked_data = Vec::with_capacity(data.len());
        for (i, &b) in data.iter().enumerate() {
            masked_data.push(b ^ mask[i]);
        }

        Self { mask, masked_data }
    }

    /// Unmasks the data into a zeroizing heap buffer to mitigate plaintext heap scanning.
    /// The returned `Zeroizing<Vec<u8>>` automatically zeroes out the memory on drop.
    pub fn unmask(&self) -> Zeroizing<Vec<u8>> {
        let mut unmasked = Zeroizing::new(Vec::with_capacity(self.masked_data.len()));
        for (i, &b) in self.masked_data.iter().enumerate() {
            unmasked.push(b ^ self.mask[i]);
        }
        unmasked
    }

    /// Returns the byte length of the masked secret.
    pub fn len(&self) -> usize {
        self.masked_data.len()
    }

    /// Returns true if the masked secret has zero length.
    pub fn is_empty(&self) -> bool {
        self.masked_data.is_empty()
    }
}

/// Protects the application from being run inside a debugger.
/// Exits immediately if a debugger is detected.
#[cfg(target_os = "windows")]
pub fn protect_process() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        if IsDebuggerPresent() != 0 {
            std::process::exit(1);
        }
        let mut is_debugger_present = 0;
        let proc = GetCurrentProcess();
        if CheckRemoteDebuggerPresent(proc, &mut is_debugger_present) != 0 && is_debugger_present != 0 {
            std::process::exit(1);
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn protect_process() {
    // Non-Windows platforms: no-op unless platform ptrace hardening is configured externally.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_guard_osrng_mask_and_zeroize() {
        let secret = b"memory-guard-ephemeral-secret-32";
        let m1 = MaskedMemory::new(secret);
        let m2 = MaskedMemory::new(secret);
        assert_ne!(m1.mask, m2.mask);
        assert_ne!(m1.masked_data, secret);
        assert_eq!(m1.len(), secret.len());
        assert!(!m1.is_empty());
        assert_eq!(m1.unmask().as_slice(), secret);
        assert_eq!(m2.unmask().as_slice(), secret);
    }
}
