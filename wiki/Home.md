# Hermes & Aura Privacy Engine — Architecture & Developer Wiki

Welcome to the official technical documentation and architectural reference for **Hermes** and the **Aura Privacy Engine**.

---

## 🌟 The Core Architectural Vision: Lift-and-Drop Modularity

Hermes is engineered upon a strict modular separation of concerns:
1. **The Application Layer (`pgp-ui`):** A high-performance, dark-mode desktop interface built with React 19, Tailwind CSS, and packaged via Tauri v2.
2. **The Privacy Engine Layer (`aura`):** A completely autonomous, decoupled Rust crate encapsulating pure-Rust Tor networking, stealth onion service publication, multi-suite OpenPGP cryptography, cell-aligned traffic padding, rateless fountain file transfers, authenticated local vaults, and in-memory anti-forensic safeguards.

> [!IMPORTANT]
> **The Lift-and-Drop Principle:** The `aura` crate has **zero compile-time dependencies on Tauri, React, or the graphical user interface**. Any developer can lift `aura` out of this repository and drop it directly into their own Rust backend, CLI utility, autonomous bot, secure IoT gateway, or microservice to immediately equip it with decentralized, serverless Tor v3 onion messaging and military-grade cryptography.

```mermaid
graph TD
    subgraph ConsumerLayer ["Application & Consumer Layer"]
        Desktop["Hermes Desktop UI<br/>(React 19 + Tauri v2)"]
        CLI["Custom CLI Tool<br/>(Headless Terminal Client)"]
        Bot["Autonomous P2P Agent<br/>(Automated Tor Bot)"]
        Service["Daemon / Microservice<br/>(Secure Gateway)"]
    end

    subgraph AuraCore ["Aura Privacy Engine (Standalone Rust Crate: aura)"]
        direction TB
        subgraph NetEngine ["Networking & Transport"]
            Mesh["aura::mesh_engine<br/>(Embedded Arti Tor v3 Client)"]
            Bridges["aura::bridges<br/>(Lyrebird Pluggable Transports)"]
            Wire["aura::wire<br/>(HPAD 514B Cell Framing & Murmur Engine)"]
            Transfer["aura::transfer<br/>(CTP: Standard, Turbo & Fountain Modes)"]
        end

        subgraph SecurityEngine ["Identity & Cryptography"]
            HermesID["aura::hermes_id<br/>(97B Shielded Identity & CRC32)"]
            Crypto["aura::crypto<br/>(Sequoia OpenPGP, Noise_XX, BLAKE3)"]
            Vault["aura::vault<br/>(Argon2id + XChaCha20-Poly1305 AVLT)"]
            Guard["aura::memory_guard<br/>(MaskedMemory XOR Pads & Zeroize)"]
        end
    end

    subgraph TorNetwork ["Decentralized Tor v3 Network"]
        Relays["Onion Relays & Rendezvous Points"]
        PT_Relays["Pluggable Transport Bridges (WebTunnel / Snowflake / Obfs4)"]
        HSDir["Encrypted Hidden Service Directories (Restricted Discovery)"]
    end

    Desktop --> AuraCore
    CLI --> AuraCore
    Bot --> AuraCore
    Service --> AuraCore

    NetEngine --> TorNetwork
    SecurityEngine --> NetEngine
```

---

## 📚 Wiki Directory & Master Index

| Document | Primary Focus | Subsystems Covered |
|---|---|---|
| **[Aura Engine Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Aura-Engine-Architecture.md)** | Core engine runtime, embedded Tor Arti client, pluggable transports, resilient bootstrap, and circuit failover. | `aura::mesh_engine`, `tor-guardmgr` patches, Lyrebird sidecars, stealth hidden services. |
| **[Hermes ID Specification](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Hermes-ID-Specification.md)** | Canonical 97-byte compact identity format, Base32 encoding, CRC32 checksum, and Restricted Discovery. | `aura::hermes_id`, Layer-2 stealth descriptors, HSDir metadata shielding, dual-mode UI. |
| **[Wire Protocol & Traffic Padding](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Wire-Protocol-&-Traffic-Padding.md)** | HPAD framing, 514-byte cell-aligned quantization, zero-heap stack drain, 128-permit DoS semaphore with 5s header timeout, and Murmur cover traffic. | `aura::mesh_engine`, `HPAD` protocol, `MurmurEngine`, connection request queue. |
| **[CTP & Fountain Transfer Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/CTP-Fountain-Transfer-Architecture.md)** | Concurrent Tor Transfer Protocol (CTP), 64 KiB chunks, work-stealing Turbo pipeline, and rateless 4-cell fountain coding. | `aura::transfer`, `StandardEngine`, `TurboEngine`, `FountainEngine`, `CircuitScheduler`. |
| **[Cryptographic Vault & Memory Guard](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Cryptographic-Vault-&-Memory-Guard.md)** | Authenticated local storage, Argon2id key derivation, XChaCha20-Poly1305 AEAD, `MaskedMemory` XOR pads, and anti-debug. | `aura::lib`, `AVLT` vault, `MaskedMemory`, `zeroize`, Win32 anti-debug. |
| **[Security Architecture & Threat Model](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Security-Architecture-&-Threat-Model.md)** | Formal adversary models (ADV-1 to ADV-6), defense matrix, cryptographic invariants, and security boundaries. | Threat modeling, passive/active network defense, memory forensics, HSDir harvesting. |
| **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)** | Comprehensive developer manual with runnable Rust code recipes showing how to embed `aura` into third-party software. | Standalone crate setup, Tor bootstrap, P2P sessions, CTP file transfer, Tauri IPC bridges. |

---

## ⚡ Core Architectural Pillars

### 1. Shielded Identity & Restricted Discovery
* **Elimination of HSDir Metadata Leaks:** Standard `.onion` addresses publish unencrypted descriptors to Tor Hidden Service Directory (HSDir) relays, exposing service presence and uptime. Hermes utilizes **Restricted Discovery (Layer-2 Descriptor Encryption)**: introduction points are encrypted using an ephemeral X25519 client-auth key embedded in the Hermes ID. Rogue HSDir relays see only unintelligible ciphertext.
* **97-Byte Compact Binary Layout:** Encodes format version, 32-byte Ed25519 Onion public key, 32-byte Client-Auth public key, and 32-byte SHA3-256 cross-layer bundle commitment into a clean, hyphen-grouped Base32 string with a CRC32 integrity check:
  $$\mathtt{hermes:<base32>-<crc32>}$$
* **Dual-Mode Ergonomics:** The UI highlights the shielded Hermes ID by default, while providing an expandable **Advanced Connection Details** drawer displaying the raw `.onion` hostname and PGP key for external compatibility.

### 2. Pure-Rust Embedded Tor Client & Pluggable Transports
* **Zero External Tor Process Dependencies:** Direct integration of **Arti 0.47** compiled into the binary. No Tor Browser or system Tor daemon required.
* **Censorship Circumvention:** First-class pluggable transport integration via bundled **Lyrebird** sidecars supporting **WebTunnel**, **Snowflake**, and **Obfs4** bridges.
* **Resilient Guard Management:** Hardened against bootstrap stalls and network flapping via patched `tor-guardmgr` logic that prunes stale unlisted bridge entries and eliminates `AllGuardsDown` deadlock states during bridge reconfiguration.
* **Per-Contact Circuit Isolation:** Every peer conversation utilizes independent `arti_client::IsolationToken`s, guaranteeing traffic paths between different contacts never share Tor circuits.

### 3. Cell-Aligned Wire Framing & Murmur Cover Traffic
* **514-Byte Tor Link Cell Alignment:** The `HPAD` binary framing calculates exact multiples of 498 payload bytes ($\text{Bucket}(n) \in \{498\text{ B}, 996\text{ B}, 1992\text{ B}, \dots\}$), completely eliminating fractional Tor cells and defeating packet-size profiling.
* **Zero-Heap Stack Drain:** Network ingress streams process and discard incoming frames on the stack without intermediate heap reallocations, defeating memory bloat and Slowloris socket exhaustion.
* **Murmur Cover Traffic Engine:** Continuous dummy frames sampled from a truncated exponential distribution ($\mu = 45\text{ s}$, $[15\text{ s}, 90\text{ s}]$) mask conversational gaps, frustrating traffic analysis and idle-state timing detection with smooth probability density.
* **Anti-Flood Authorization Gating:** Incoming connection attempts are bounded by a 128-permit DoS semaphore with 5-second header deadlines, and throttled through an interactive Accept/Decline queue capped at 5 pending requests.

### 4. High-Throughput Concurrent Transfer Protocol (CTP)
* **Standard Mode:** Sequential 64 KiB chunk streaming with stop-and-wait ACKs for minimal-footprint transfers (0% overhead).
* **Turbo Mode:** Dynamic multi-circuit streaming (2–3 parallel circuits) utilizing an atomic work-stealing queue and pre-allocated file sinks (0% overhead, 2–3× throughput).
* **Fountain Mode:** Rateless erasure-coded symbols ($T = 1960\text{ bytes}$, calibrated to fill exactly 4 Tor cells) generated via systematic + repair symbols with 50% redundancy and full GF(2) Gaussian elimination decoder. Transfers succeed across 2–4 parallel circuits with zero retransmission round-trips and complete survival against single-circuit drops.

### 5. Authenticated Vaults & Anti-Forensics
* **Argon2id + XChaCha20-Poly1305 (`AVLT`):** Vault storage hardened with memory-intensive key derivation (64 MiB RAM, 3 iterations) and 192-bit extended nonce AEAD authenticated additional data (AAD).
* **4-Phase Atomic Commit:** Guarantees zero data corruption across power failures via `.vault-tmp` staging, hardware disk flush (`fsync`), and atomic filesystem rename.
* **`MaskedMemory` XOR Obfuscation:** Plaintext secrets in RAM are immediately split into random XOR masks and stored in separate heap buffers, reconstructed only during active crypto operations, and zeroized on drop.
* **Anti-Debugging:** Windows binary defense active inspection (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`) terminating execution if memory inspectors attach.

---

## 🔄 System Lifecycle & Operational Flow

The following state diagram illustrates the end-to-end lifecycle of a Hermes node, from cold start through Tor bootstrap, onion publication, session establishment, and communication:

```mermaid
stateDiagram-v2
    [*] --> VaultUnlock: User Enters Master Password
    VaultUnlock --> KeyDerivation: Argon2id (64 MiB, 3 Iterations)
    KeyDerivation --> MemoryProtection: Secrets Loaded into MaskedMemory

    state TorBootstrap {
        [*] --> CheckTransportConfig
        CheckTransportConfig --> DirectConsensus: Bridges Disabled
        CheckTransportConfig --> LyrebirdLaunch: Bridges Configured (WebTunnel/Snowflake/Obfs4)
        LyrebirdLaunch --> BridgeConsensus: Pluggable Transport Handshake
        DirectConsensus --> GuardSelection
        BridgeConsensus --> GuardSelection
        GuardSelection --> CircuitEstablishment: Consensus Verified
    }

    MemoryProtection --> TorBootstrap
    TorBootstrap --> OnionServicePublication: Launch Ephemeral v3 Service

    state ServiceLifecycle {
        OnionServicePublication --> GenerateStealthKeys: X25519 Client-Auth Key
        GenerateStealthKeys --> PublishEncryptedDescriptor: Upload to HSDir (Restricted Discovery)
        PublishEncryptedDescriptor --> ReadyForConnections: Listen on Onion Port 80
    }

    ReadyForConnections --> PeerConnection

    state PeerConnection {
        [*] --> IngressSemaphore: Bounded by 32 Permits
        IngressSemaphore --> ConnectionGate: Filter via Accept/Decline Queue
        ConnectionGate --> NoiseHandshake: Noise_XX Session Key Exchange
        NoiseHandshake --> SessionEstablished: Cross-Layer Commitment Verified
    }

    state ActiveSession {
        SessionEstablished --> SendHPADMessage: 514B Cell-Aligned Frame
        SessionEstablished --> InitiateCTPTransfer: File Transfer (Std / Turbo / Fountain)
        SessionEstablished --> MurmurSchedule: Poisson Cover Traffic Loop
    }

    ActiveSession --> [*]: User Lock / Terminate (Zeroize Memory)
```

---

## 📂 Repository Organization

```text
pgp-software/
├── aura/                     # Standalone Rust Privacy & Cryptography Engine
│   ├── src/
│   │   ├── lib.rs            # Root exports, OpenPGP, Vault & Memory Protection
│   │   ├── mesh_engine.rs    # Embedded Arti Tor client, Onion services & HPAD
│   │   ├── hermes_id.rs      # 97-byte Hermes ID parser, encoder & CRC32
│   │   ├── transfer.rs       # CTP engine (Standard, Turbo, Fountain modes)
│   │   ├── session.rs        # Noise_XX session management & Murmur cover traffic
│   │   ├── offline_queue.rs  # Vault-encrypted store-and-forward queue
│   │   ├── geoip.rs          # Zero-leak local binary-search relay geolocation
│   │   └── memory_guard.rs   # MaskedMemory XOR pads & process protection
│   └── Cargo.toml            # Engine dependencies & upstream vendor patches
├── patches/                  # Upstream Tor Project Arti Vendor Patches
│   ├── tor-guardmgr/         # Resilient bridge retry & unlisted guard pruning
│   ├── tor-dirclient/        # Resilient consensus download timeouts
│   ├── tor-dirmgr/           # Directory manager recovery logic
│   └── tor-netdoc/           # Network document parsing tolerances
├── pgp-ui/                   # Desktop Application Front-End & Host
│   ├── src/                  # React 19 UI (SecureChat, Settings, Contacts)
│   ├── src-tauri/            # Tauri v2 Rust host & IPC bridge
│   └── package.json          # Vite + React desktop dependencies
└── wiki/                     # Technical Architecture & Developer Wiki
```

---

## 🎯 Navigating the Wiki

Continue your exploration through the core documentation:
* To understand the Tor engine and bridge mechanics, proceed to **[Aura Engine Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Aura-Engine-Architecture.md)**.
* To study the compact identity scheme and HSDir shielding, read **[Hermes ID Specification](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Hermes-ID-Specification.md)**.
* To review the cell-aligned binary wire protocol, read **[Wire Protocol & Traffic Padding](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Wire-Protocol-&-Traffic-Padding.md)**.
* To explore the multi-circuit rateless transfer pipeline, see **[CTP & Fountain Transfer Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/CTP-Fountain-Transfer-Architecture.md)**.
* To inspect local storage cryptography and RAM guards, see **[Cryptographic Vault & Memory Guard](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Cryptographic-Vault-&-Memory-Guard.md)**.
* To analyze the formal adversary models and defenses, consult **[Security Architecture & Threat Model](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Security-Architecture-&-Threat-Model.md)**.
* To build software using the `aura` SDK, follow the **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)**.
