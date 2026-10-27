# Cryptographic Vault & Memory Guard Specification

This document details the authenticated local storage architecture, atomic commit guarantees, in-memory anti-forensic safeguards, and process protections implemented in **Aura** (`aura::lib` and `aura::memory_guard`).

---

## 🔐 1. Authenticated Local Storage Architecture

The Aura vault format (`.vault`) stores OpenPGP private key certificates, contacts, chat histories, and application configurations under a strict **Zero-Trust Local Storage Model**:

* **Zero Plaintext on Disk:** Decryption keys never touch persistent media.
* **Ephemeral Key Derivation:** Symmetric keys are derived in RAM using **Argon2id**.
* **Authenticated Encryption with Associated Data (AEAD):** Payloads are encrypted and authenticated via **XChaCha20-Poly1305**. Any bit modification or header tampering fails authentication immediately.

```mermaid
flowchart TD
    subgraph UnlockFlow ["Vault Encryption & Atomic Commit Pipeline"]
        PW["Master Password String"] --> Argon["Argon2id KDF<br/>(64 MiB RAM, 3 Iterations, p=1)"]
        Salt["16-Byte CSPRNG Salt"] --> Argon
        Argon --> SymKey["256-Bit Symmetric Key<br/>(Held in MaskedMemory)"]

        Plaintext["Plaintext Identity & Keypair"] --> Encrypt["XChaCha20-Poly1305 Encrypt"]
        Nonce["24-Byte Random Nonce"] --> Encrypt
        SymKey --> Encrypt
        Header["60-Byte Header (AVLT Magic, Version, Params, Salt, Nonce)"] -->|Bound as AAD| Encrypt

        Encrypt --> Ciphertext["Ciphertext + 16-Byte Poly1305 Tag"]
        Header --> Staging["Write to .vault-tmp"]
        Ciphertext --> Staging

        Staging --> FSync["Call fsync / FlushFileBuffers<br/>(Hardware Commit Guarantee)"]
        FSync --> AtomicRename["Atomic Filesystem Rename<br/>(.vault-tmp -> .vault)"]
    end

    style AtomicRename fill:#1b4332,stroke:#2d6a4f,stroke-width:2px,color:#fff
```

---

## 🧱 2. Vault Binary Serialization Layout (`AVLT` v2)

An Aura `.vault` file is serialized into a compact binary format consisting of an unencrypted 60-byte header followed by the authenticated ciphertext:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Magic "AVLT" (4 Bytes)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Version = 2 (2 Bytes)   |       Flags = 0 (2 Bytes)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    m_cost = 65,536 KiB (4 Bytes)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        t_cost = 3 (4 Bytes)   |        p_cost = 1 (4 Bytes)   |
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

Before encryption, identity data is serialized into contiguous binary memory:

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
* **Memory Cost:** 64 MiB ($65,536\text{ KiB}$).
* **Time Cost (Iterations):** 3 passes.
* **Parallelism:** 1 thread/lane ($p=1$).
* **Salt:** 16 cryptographically random bytes generated via `rand::thread_rng()`.
* **Output:** 256-bit (32 bytes) symmetric key.
* **GPU Resistance:** The 64 MiB memory hardness renders parallel GPU and ASIC brute-force dictionary attacks infeasible.

### Symmetric AEAD Cipher: XChaCha20-Poly1305
* **Key Size:** 256 bits (32 bytes).
* **Nonce Size:** 192 bits (24 bytes). The extended nonce eliminates the risk of nonce collisions when generating nonces randomly across millions of vault writes.
* **Authenticated Additional Data (AAD):** The entire 60-byte unencrypted header (Magic, Version, Flags, m_cost, t_cost, p_cost, Salt, and Nonce) is authenticated as associated data. If an attacker modifies even a single parameter bit, decryption fails closed before payload processing.
* **Integrity Tag:** 128-bit Poly1305 MAC tag appended to the ciphertext.

---

## 🛡️ 4. Atomic Commit & Filesystem Safety

A sudden power outage, system crash, or forced process termination during a vault write must **never** corrupt the user's primary private key or identity database.

Aura implements a strict **4-phase atomic commit sequence**:
1. **Directory Guarantee:** Ensures parent directories exist with restricted permissions (`std::fs::create_dir_all`).
2. **Temporary Staging:** Writes the full payload to a sibling file with a `.vault-tmp` extension.
3. **Hardware Sync:** Executes `out_file.sync_all()` (`fsync` on Unix / `FlushFileBuffers` on Windows) to force operating system and drive controller caches to physically flush all bytes to disk platters/NAND flash.
4. **Atomic Rename:** Calls `std::fs::rename(&tmp_path, path)`. On POSIX and modern Windows NTFS, atomic file renames guarantee that the existing vault file is replaced instantly in a single filesystem transaction.

### POSIX Permissions
On Unix and macOS systems (`#[cfg(unix)]`), `aura` strictly configures the temporary file descriptor to file mode `0o600` (`-rw-------`) and parent directories to `0o700` (`drwx------`), preventing unauthorized user accounts or background processes on the same host from inspecting the vault.

---

## 🔑 5. Master Lock Verification Records

Applications require a method to authenticate a user's master password upon launch or unlock without persisting the user's plaintext password in memory or on disk.

Aura provides `create_app_lock_record` and `verify_app_lock_record`:
* **Record Size:** Exactly 48 bytes.
  * Bytes `0..16`: Random 16-byte Argon2id salt.
  * Bytes `16..48`: 32-byte Argon2id hash output.
* **Calibrated Argon2id:** Uses calibrated parameters (64 MiB RAM, 3 iterations, $p=1$) matching the vault KDF.
* **Constant-Time Verification:** When unlocking, the candidate password is re-hashed with the extracted 16-byte salt, and compared against the stored hash using constant-time comparison (`constant_time_eq`) to eliminate timing side-channels.

---

## 🧠 6. In-Memory Anti-Forensics: `MaskedMemory` & Secret Protection

Holding unprotected cryptographic keys as contiguous byte arrays in RAM exposes them to cold-boot DRAM extraction, paging/swap file leakage, and forensic RAM scraping.

Aura separates key management into two security tiers:
1. **Primary Long-Term OpenPGP Key:** Protected at rest in memory by Sequoia's standard S2K symmetric passphrase cipher. Plaintext secret keys are only decrypted in temporary keypair scopes during active signing or decryption.
2. **Ephemeral Noise Static Private Keys & Transfer Secrets:** Wrapped in `aura::lib::MaskedMemory`.

```mermaid
flowchart LR
    Secret["Ephemeral Secret Key / Static Key<br/>(32 Bytes)"] --> XOR["XOR Operation<br/>(M = D ⊕ K)"]
    Pad["CSPRNG One-Time Pad<br/>(32 Random Bytes)"] --> XOR

    XOR --> MaskedBuffer["Heap Buffer 1: Masked Data"]
    Pad --> MaskBuffer["Heap Buffer 2: Random Pad"]

    subgraph MemoryGuard ["aura::lib::MaskedMemory"]
        MaskedBuffer
        MaskBuffer
    end

    MemoryGuard -->|Drop Event| Zeroize["ZeroizeOnDrop Handler<br/>Overwrites Buffers with 0x00"]
```

### Random XOR Pad Obfuscation
`aura::lib::MaskedMemory` stores secret bytes split into two separate heap allocations:
1. `mask`: A random byte array of length $N$, generated via `rand::thread_rng()`.
2. `masked_data`: The obfuscated payload where each byte $M_i = D_i \oplus K_i$.

Plaintext only exists in an unmasked state inside a `Zeroizing<Vec<u8>>` container for the exact microsecond required to initialize a Noise session or authenticate a transfer frame, and is wiped with zeros immediately on drop.

### Zeroize on Drop
Both `mask` and `masked_data` implement `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop`. When the struct falls out of scope, the memory buffers are overwritten with volatile zero writes, preventing residual heap scanning.

---

## 🚫 7. Process Anti-Debugging Protection

On Windows platforms (`#[cfg(target_os = "windows")]`), `aura::protect_process()` queries the Win32 API to detect attached debuggers or memory inspection tools:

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

If an unauthorized debugger is detected, the process terminates execution immediately.

---

## 🎯 Next Steps

* Review the formal threat analysis in **[Security Architecture & Threat Model](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Security-Architecture-&-Threat-Model.md)**.
* Learn how to integrate the vault SDK in **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)**.
