# Cryptographic Vault & Memory Guard Specification

This document details the authenticated local storage architecture, atomic commit guarantees, and in-memory anti-forensic safeguards implemented in **Aura** (`aura::lib`).

---

## 🔐 1. Authenticated Local Vault

The Aura vault format (`.vault`) stores OpenPGP identities, secret keys, contacts, and metadata on disk with authenticated encryption. The storage engine operates under a strict **Zero-Trust Local Storage Model**:

* The decryption key never touches disk.
* Keys are derived ephemerally in RAM using **Argon2id**.
* Data integrity is authenticated via **Poly1305** MACs; any bit tampering immediately fails closed.

---

## 🧱 2. Vault Binary Serialization Layout

An Aura `.vault` file is serialized into a compact binary format consisting of an unencrypted 40-byte header followed by the encrypted payload:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                    Argon2id Salt (16 Bytes)                   +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                  XChaCha20 Nonce (24 Bytes)                   +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Ciphertext + Poly1305 Tag                   +
|                      (Variable Length)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Decrypted Plaintext Payload Layout

Before encryption, the identity data is serialized into contiguous binary memory:

```text
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Public Key Length (4B Little-Endian u32)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Public Key Raw Bytes                      |
|                  (Public Key Length bytes)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Private Key Length (4B Little-Endian u32)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Private Key Raw Bytes                     |
|                 (Private Key Length bytes)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

---

## ⚙️ 3. Key Derivation & AEAD Ciphers

### Key Derivation Function: Argon2id
* **Algorithm:** Argon2id (hybrid data-dependent and data-independent memory-hard password hashing).
* **Salt:** 16 cryptographically random bytes generated via `rand::thread_rng()`.
* **Output:** 256-bit (32 bytes) symmetric key.
* **GPU Resistance:** Enforces memory hardness to render GPU/ASIC brute-force dictionary attacks infeasible.

### Symmetric AEAD Cipher: XChaCha20-Poly1305
* **Key Size:** 256 bits.
* **Nonce Size:** 192 bits (24 bytes). The extended nonce allows safe random nonce generation without risk of nonce reuse across millions of vault writes.
* **Authentication:** 128-bit Poly1305 MAC tag appended to the ciphertext.

---

## 🛡️ 4. Atomic Commit & File System Safety

A sudden power outage, kernel panic, or OS crash while writing a vault file must **never** leave a corrupted, half-written file on disk.

Aura implements a strict **4-phase atomic commit sequence**:
1. **Directory Guarantee:** Ensures all parent directories exist (`std::fs::create_dir_all`).
2. **Temporary Staging:** The payload is written to a sibling file with a `.vault-tmp` extension.
3. **Hardware Sync:** Calls `out_file.sync_all()` (`fsync` / `FlushFileBuffers`) to force operating system and drive controller caches to physically commit bytes to disk platters/NAND.
4. **Atomic Rename:** Calls `std::fs::rename(&tmp_path, path)`. On POSIX and modern Windows NTFS, atomic renames guarantee that the existing vault file is replaced instantly in a single filesystem transaction.

### POSIX Permissions
On Unix and macOS systems (`#[cfg(unix)]`), `aura` strictly configures the temporary file descriptor to file mode `0o600` (`-rw-------`), preventing unauthorized user accounts or background processes on the same machine from inspecting the vault.

---

## 🔑 5. Master Lock Verification Records

Applications often require a mechanism to authenticate a user's master password upon launch or resume without persisting the user's password in plaintext.

Aura provides `create_app_lock_record` and `verify_app_lock_record`:
* **Record Size:** Exactly 48 bytes.
  * Bytes `0..16`: Random 16-byte Argon2id salt.
  * Bytes `16..48`: 32-byte Argon2id hash output.
* **Verification:** The candidate password is re-hashed with the extracted 16-byte salt, and compared against the stored hash in constant time.

---

## 🧠 6. In-Memory Anti-Forensics (`MaskedMemory`)

Traditional memory models hold cryptographic private keys as contiguous byte arrays in RAM. This leaves them vulnerable to:
* Cold-boot physical memory extraction.
* OS swap/paging files committed to SSDs.
* Unauthorized memory scrapers or debugging tools.

### Random XOR Pad Obfuscation
`aura::MaskedMemory` stores secret bytes split into two separate vectors:
1. `mask`: A random byte array of length $N$, generated via `thread_rng`.
2. `masked_data`: The ciphertext where $M_i = D_i \oplus K_i$.

```text
Plaintext Byte:      0x41  (ASCII 'A' = 01000001)
Random Mask:      ^  0xD7  (Random    = 11010111)
------------------------------------------------
Stored in RAM:       0x96  (Masked    = 10010110)
```

At no point does the contiguous secret exist in heap allocations while at rest.

### Zeroize on Drop
Both `mask` and `masked_data` implement `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop`. When the struct falls out of scope, the memory buffers are overwritten with zeros, preventing residual heap scanning.

---

## 🚫 7. Process Anti-Debugging Protection

On Windows platforms (`#[cfg(target_os = "windows")]`), `aura::protect_process()` queries the Win32 API to determine if a debugger or memory inspector is attached:

```rust
#[cfg(target_os = "windows")]
pub fn protect_process() {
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
```

If an unauthorized debugger is detected, the process terminates immediately.

---

## 🎯 Next Steps

* Learn how identities are packaged and shared in **[Hermes ID Specification](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Hermes-ID-Specification.md)**.
