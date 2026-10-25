# Hermes & Aura Privacy Engine — Architecture & Developer Wiki

Welcome to the official technical documentation and architectural reference for **Hermes** and the **Aura Privacy Engine**.

---

## 🌟 The Core Architectural Vision: Lift-and-Drop Modularity

Hermes is built upon a fundamental architectural separation:
1. **The Application Layer (`pgp-ui`):** A modern, responsive desktop interface built with React 19 and packaged via Tauri v2.
2. **The Privacy Engine Layer (`aura`):** A completely autonomous, modular Rust engine containing all Tor networking, onion service publication, OpenPGP cryptographic suites, authenticated encrypted vaults (Argon2id + XChaCha20-Poly1305), and in-memory XOR obfuscation safeguards.

> [!IMPORTANT]
> **The Lift-and-Drop Principle:** The `aura` crate was deliberately designed with **zero dependency on Tauri, React, or the UI layer**. Any developer can lift `aura` out of this repository and drop it directly into their own Rust backend, CLI utility, autonomous bot, IoT gateway, or microservice to instantly equip it with decentralized, serverless Tor v3 onion messaging and military-grade cryptography.

```mermaid
graph TD
    subgraph ModularEcosystem ["Your Custom Applications & Daemons"]
        CLI["Custom CLI Tool"]
        Bot["Autonomous P2P Agent / Bot"]
        Daemon["Headless Serverless Daemon"]
        Desktop["Hermes Desktop (pgp-ui + Tauri)"]
    end

    subgraph AuraEngine ["Aura Privacy Engine (Standalone Rust Crate)"]
        Mesh["aura::mesh_engine<br/>(Arti Tor v3 Onion Services & Traffic Padding)"]
        Crypto["aura::lib<br/>(Sequoia OpenPGP, Argon2id, XChaCha20-Poly1305)"]
        Identity["aura::hermes_id<br/>(Base32 + CRC32 Hermes ID Addressing)"]
        Geo["aura::geoip<br/>(Offline Binary-Search Relay Geolocation)"]
        Defense["aura::memory_guard<br/>(MaskedMemory XOR Pads & Anti-Debug)"]
    end

    CLI --> AuraEngine
    Bot --> AuraEngine
    Daemon --> AuraEngine
    Desktop --> AuraEngine
```

---

## 📚 Wiki Directory & Documentation Index

| Article | Summary |
|---|---|
| **[Aura Engine Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Aura-Engine-Architecture.md)** | Architectural deep-dive into how `aura` organizes Tor Arti, Sequoia PGP, and system security into decoupled components. |
| **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)** | Step-by-step tutorial with ready-to-compile Rust recipes showing how to lift `aura` and embed it in your own software. |
| **[Wire Protocol & Traffic Padding](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Wire-Protocol-&-Traffic-Padding.md)** | Specification of the `HPAD` binary wire framing, discrete bucket size quantization (1 KiB to 1 MiB), and rendezvous circuit semantics. |
| **[Cryptographic Vault & Memory Guard](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Cryptographic-Vault-&-Memory-Guard.md)** | Technical specification of the Argon2id + XChaCha20-Poly1305 authenticated vault, `MaskedMemory` in-memory XOR obfuscation, and anti-forensics. |
| **[Hermes ID Specification](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Hermes-ID-Specification.md)** | Binary and string format definition for `hermes:<base32>-<crc32>` unified address handles. |
| **[CTP & Fountain Transfer Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Phase-P4-CTP-Fountain-Architecture.md)** | Specification of the Chunked Transfer Protocol (CTP), 64 KiB cell alignment, signed manifests, and multi-circuit fountain architecture. |

---

## ⚡ Quick Capabilities Overview

### 1. Embedded Tor v3 Hidden Services (No Tor Browser Required)
* Embeds Rust-native **Arti 0.47**. No system Tor daemons or external processes required.
* Automatically registers, hosts, and publishes 56-character v3 `.onion` services.
* Direct peer-to-peer rendezvous circuits: packets never touch clearnet or centralized relays.
* Censorship circumvention via bundled **Lyrebird Pluggable Transports** (`obfs4`, `Snowflake`, `Webtunnel`, `meek_lite`).

### 2. Multi-Suite Sequoia OpenPGP Cryptography
* Native key generation, signing, and verification.
* **Modern Suite:** Curve25519 (Ed25519 signing + X25519 encryption).
* **Legacy Interop:** RSA-4096.
* **Suite B:** NIST P-384.
* In-memory buffer streaming and secure temporary file encryption.

### 3. Authenticated Local Vaults
* High-entropy **Argon2id** password hashing.
* **XChaCha20-Poly1305** authenticated symmetric encryption with 192-bit random nonces.
* Atomic commit semantics (`.vault-tmp` -> `fsync` -> rename) preventing corruption during system crashes.
* Strict Unix permissions (`0o600` on files, `0o700` on directories).

### 4. Anti-Forensic RAM Protection
* **`MaskedMemory`**: Secret buffers in RAM are masked with cryptographically random XOR pads immediately upon ingestion.
* **`ZeroizeOnDrop`**: Sensitive keys and plaintext data are automatically overwritten with zeros when dropped from memory.
* Process anti-debugging guards to frustrate physical and live memory attach attempts.

---

## 🚀 Getting Started with the Codebase

* To build the desktop app: See the root [README.md](file:///c:/Users/yajath%20krushna/pgp-software/README.md).
* To explore the standalone crate: Navigate to [`aura/`](file:///c:/Users/yajath%20krushna/pgp-software/aura).
* To read the integration guide: Continue to [Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md).
