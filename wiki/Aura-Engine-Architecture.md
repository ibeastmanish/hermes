# Aura Engine Architecture & Modularity

The **Aura Privacy Engine** (`aura`) is the foundational core of the Hermes privacy ecosystem. It is implemented as an independent, decoupled Rust crate located in the [`aura/`](file:///c:/Users/yajath%20krushna/pgp-software/aura) directory of the repository.

---

## 🏗️ Architectural Philosophy: The Decoupled Core

When designing Hermes, a primary requirement was **modularity**: the user interface should merely be one of many potential consumers of the privacy engine.

```text
+---------------------------------------------------------------------------------+
|                                CONSUMER LAYER                                   |
|   +--------------------+   +-----------------------+   +--------------------+   |
|   |  Hermes Desktop UI |   |  Headless CLI Client  |   |  Autonomous Agent  |   |
|   |  (React 19 + Tauri)|   |  (Terminal Daemon)    |   |  (Tor Bot / Peer)  |   |
|   +---------+----------+   +-----------+-----------+   +---------+----------+   |
|             |                          |                         |              |
+-------------|--------------------------|-------------------------|--------------+
              |                          |                         |
              +--------------------------v-------------------------+
                                         |
+----------------------------------------v----------------------------------------+
|                               AURA PRIVACY ENGINE                               |
|                                                                                 |
|   +------------------------------------+  +---------------------------------+   |
|   |        aura::mesh_engine           |  |           aura::lib             |   |
|   |  * Embedded Arti Tor Client 0.47   |  |  * Sequoia OpenPGP Engine       |   |
|   |  * v3 Onion Service Publication    |  |  * Keypair Management (Curve)   |   |
|   |  * P2P Rendezvous Connections      |  |  * Streaming Encryption/Signing |   |
|   |  * Traffic Size Padding (HPAD)     |  |  * Argon2id Key Derivation      |   |
|   |  * Pluggable Transports (Lyrebird) |  |  * XChaCha20-Poly1305 Vault     |   |
|   |  * Live Circuit Telemetry          |  |  * MaskedMemory & Anti-Debug    |   |
|   +------------------------------------+  +---------------------------------+   |
|                                                                                 |
|   +------------------------------------+  +---------------------------------+   |
|   |          aura::hermes_id           |  |           aura::geoip           |   |
|   |  * Unified Identity Bundling       |  |  * Zero-Leak Local DB Lookup    |   |
|   |  * Base32 RFC 4648 Encoding        |  |  * Binary Search IP Ranges      |   |
|   |  * CRC32 Integrity Verification   |  |  * Relay Country Resolution     |   |
|   +------------------------------------+  +---------------------------------+   |
+---------------------------------------------------------------------------------+
```

---

## 🧩 Module Breakdown

### 1. `aura::mesh_engine` — Tor Decentralized Networking
This module encapsulates all interaction with the Tor network via the **Arti** Rust implementation (`arti-client 0.47`).

* **`TorMeshNode`**: The primary coordinator struct. It owns the `TorClient` instance, manages persistent filesystem paths, coordinates Pluggable Transport processes, and maintains the incoming rendezvous event loop.
* **Route Configuration (`Route`)**: Supports direct Tor connections or bridge connections through obfuscated transports (`obfs4`, `Snowflake`, `Webtunnel`). Built-in bridge lines can be queried via `builtin_bridges("obfs4")` or `builtin_bridges("snowflake")`.
* **Onion Service Listener (`start_hidden_service`)**: Spawns an authenticated v3 Onion Service whose key is stored securely in the Arti directory cache. It listens on port 80 and accepts peer rendezvous streams.
* **Message Framing & Traffic Padding (`send_direct_message`)**: To defeat packet-size profiling and statistical traffic analysis, messages are framed with the `HPAD` binary protocol and padded to discrete power-of-two buckets (1 KiB, 4 KiB, 16 KiB, 64 KiB, etc.).
* **Telemetry & Circuit Inspection (`status`)**: Parses the live consensus network directory to extract active 3-hop circuit details (Guard, Middle, Rendezvous Point), relay nicknames, relay flags, round-trip latency (`rtt_ms`), and data transfer counters.

### 2. `aura::lib` — Sequoia Cryptography & Storage
This module provides cryptographic primitives using **Sequoia OpenPGP**, **Argon2id**, and **XChaCha20-Poly1305**.

* **`create_identity`**: Generates full OpenPGP key certificates with bound user IDs and dedicated subkeys for signing and transport encryption. Supported algorithms:
  * `Cv25519` (Ed25519 + X25519) — *Recommended default.*
  * `RSA4k` (RSA-4096).
  * `P384` (NIST P-384).
* **Streaming Encryption & Decryption (`encrypt_message`, `decrypt_message`, `encrypt_file`, `decrypt_file`)**: High-performance OpenPGP serialization and deserialization over arbitrary byte slices and file streams.
* **Signatures & Verification (`sign_message`, `verify_message`)**: Detached OpenPGP signature generation and policy-validated verification.
* **Zero-Knowledge Vault (`save_identity_to_vault`, `load_identity_from_vault`)**:
  * Derives a 256-bit symmetric key using **Argon2id** with a 16-byte random salt.
  * Encrypts the payload using **XChaCha20-Poly1305** with a 24-byte random nonce (`XNonce`).
  * Employs an atomic commit pattern (write to `.vault-tmp`, flush to disk via `fsync`, rename to `.vault`) to prevent file corruption.
  * Enforces `0o600` file permissions on Unix and macOS.
* **Master Lock Verification (`create_app_lock_record`, `verify_app_lock_record`)**: Generates a 48-byte record (16B salt + 32B Argon2id hash) to verify user authentication without persisting plaintext passwords.
* **In-Memory Anti-Forensics (`MaskedMemory`, `protect_process`)**:
  * `MaskedMemory` XOR-masks plaintext buffers in memory using a random bitmask generated by `thread_rng`. Plaintext only exists in unmasked state during active operations and implements `ZeroizeOnDrop`.
  * `protect_process` (on Windows) detects attaching debuggers via `IsDebuggerPresent` and `CheckRemoteDebuggerPresent` and immediately terminates execution.

### 3. `aura::hermes_id` — Unified Addressing
To communicate across Hermes, a peer must provide two pieces of information:
1. Their 56-character v3 `.onion` address (for network routing).
2. Their OpenPGP public key (for payload encryption).

The `hermes_id` module collapses these two identifiers into a single unified string handle:
* **Format:** `hermes:<base32_payload>-<crc32_checksum>`
* **Validation:** Computes CRC32 over the binary payload to guarantee that typoed or corrupted invites fail immediately before initiating a network connection.

### 4. `aura::geoip` — Offline Relay Geolocation
To display country flags and geographic locations for Tor relays without leaking DNS requests or IP addresses:
* Parses local MaxMind CSV databases (`data/geoip` and `data/geoip6`) into a memory-mapped, binary-searchable structure (`Vec<GeoIpEntry>`).
* Performs constant-time binary search over integer IPv4/IPv6 ranges.
* Never contacts third-party geolocation APIs.

---

## 🔒 Dual Cryptography Backends

OpenPGP requires an underlying cryptographic implementation for modular arithmetic, curve operations, and hashing. Sequoia OpenPGP allows choosing the backend at compile time.

In `aura/Cargo.toml`:
```toml
# Windows builds against Microsoft CNG (native, zero OpenSSL dependencies)
[target.'cfg(windows)'.dependencies]
sequoia-openpgp = { version = "2.3.0", default-features = false, features = ["crypto-cng"] }
windows-sys = { version = "0.61.2", features = ["Win32_System_Diagnostics_Debug", "Win32_System_Threading"] }

# macOS & Linux build against OpenSSL (audited, constant-time)
[target.'cfg(not(windows))'.dependencies]
sequoia-openpgp = { version = "2.3.0", default-features = false, features = ["crypto-openssl"] }
```

* **On Windows:** Uses Microsoft's native **CNG** (Cryptography Next Generation). No C compiler or OpenSSL installation is needed.
* **On macOS & Linux:** Uses **OpenSSL** (linked via `openssl-sys`).

---

## 🛠️ Upstream Tor Crate Vendor Patches

Arti is under active development by the Tor Project. During testing on adversarial and high-latency connections, certain default timeouts and retry limits caused connection dropouts.

Hermes bundles custom patches located in the [`patches/`](file:///c:/Users/yajath%20krushna/pgp-software/patches) directory:
* `patches/tor-dirclient`: Increases consensus download timeouts so slow or congested bridges have sufficient time to fetch the full consensus document.
* `patches/tor-guardmgr`: Enhances bridge retry logic to prevent all bridges from being permanently marked as down when temporary network flapping occurs.
* `patches/tor-dirmgr` & `patches/tor-netdoc`: Provides resilience during partial directory downloads.

These patches are wired into Cargo via `[patch.crates-io]` in [`aura/Cargo.toml`](file:///c:/Users/yajath%20krushna/pgp-software/aura/Cargo.toml#L39-L45):
```toml
[patch.crates-io]
tor-dirclient = { path = "../patches/tor-dirclient" }
tor-guardmgr = { path = "../patches/tor-guardmgr" }
tor-dirmgr = { path = "../patches/tor-dirmgr" }
tor-netdoc = { path = "../patches/tor-netdoc" }
```

---

## 🎯 Next Steps

Ready to integrate `aura` into your own application? Read the **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)** for complete, runnable code examples.
