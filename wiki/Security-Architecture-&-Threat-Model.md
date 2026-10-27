# Security Architecture & Formal Threat Model

This document specifies the formal threat model, adversary definitions, cryptographic invariants, and defense-in-depth architecture of the **Hermes Desktop Client** and **Aura Privacy Engine**.

---

## 🛡️ 1. System Overview & Trust Assumptions

Hermes is a serverless, zero-account, decentralized peer-to-peer messaging system and local encrypted vault powered by the **Aura Privacy Engine** (`aura`). Unlike centralized messaging architectures (e.g., Signal, Matrix) or relay-dependent federations (e.g., SimpleX Chat), Hermes eliminates all centralized servers, telephone/identity bindings, and push notification aggregators.

All network transport operates exclusively over pure-Rust embedded **Arti (Tor v3)** onion services, hardened by application-layer **Noise_XX** forward secrecy ratchets, discrete **514-byte cell-aligned HPAD** traffic quantization, and **Murmur** cover traffic.

```mermaid
graph TD
    subgraph ProtocolStack ["Hermes & Aura Security Perimeter"]
        direction TB
        AppLayer["Application Layer:<br/>Context-Bound Sign-Then-Encrypt Envelope<br/>(Recipient FP + Timestamp + Nonce + Payload)"]
        SessionLayer["Session Layer:<br/>Noise_XX Forward Secrecy Ratchets<br/>(X25519 + ChaCha20-Poly1305 + BLAKE2s)"]
        CoverLayer["Traffic Obfuscation Layer:<br/>Murmur Continuous Truncated-Exponential Cover Traffic<br/>(μ = 45s, truncated [15s, 90s])"]
        FramingLayer["Framing Layer:<br/>HPAD 514B Tor Cell Alignment<br/>(Quantized Multiples of 498 Bytes)"]
        NetworkLayer["Network & Routing Layer:<br/>Pure-Rust Arti Tor v3 Onion Services<br/>+ Restricted Discovery (Layer-2 Descriptor Encryption)"]
        CircuitLayer["Circuit Hardening Layer:<br/>Per-Contact IsolationTokens<br/>+ Vanguards-Lite Guard Pinning"]
        StorageLayer["Storage & Memory Protection:<br/>AVLT v2 Vault (Argon2id 64 MiB, p=1 + XChaCha20-Poly1305)<br/>+ MaskedMemory XOR Pads & ZeroizeOnDrop"]
    end

    AppLayer --> SessionLayer
    SessionLayer --> CoverLayer
    CoverLayer --> FramingLayer
    FramingLayer --> NetworkLayer
    NetworkLayer --> CircuitLayer
    StorageLayer -.->|Protects Keys For| AppLayer
```

---

## 🎯 2. Adversary Models

We classify potential adversaries according to their positioning, computational capabilities, and access levels:

| Adversary Class | Capability & Access Level | Example Actors |
|---|---|---|
| **ADV-1: Local Network Observer** | Passive or active monitoring of local Wi-Fi, ISP, or national boundary gateway links. | Coffee shop sniffer, residential ISP, government DPI firewall. |
| **ADV-2: Malicious Tor Relay Operators** | Operates one or more Tor relays (Guards, Middles, HSDir directory relays, Rendezvous points). | Sybil attacker, state-sponsored Tor research project. |
| **ADV-3: Active Network Attacker** | Capable of injecting, dropping, replaying, or delaying packets on the IP link. | Man-in-the-middle (MITM), BGP hijacker. |
| **ADV-4: Malicious Peer / Counterparty** | A contact who has received messages or attempts unauthorized connections. | Compromised contact device, connection flood attacker. |
| **ADV-5: Forensic Memory / Disk Examiner** | Physical possession of the user's workstation while powered off, locked, or running. | Forensic investigator, device thief, malware with memory dump capability. |
| **ADV-6: Introduction Denial-of-Service Attacker** | Floods a hidden service with thousands of introduction requests or connection attempts. | Distributed denial-of-service (DDoS) botnet. |

---

## 🧱 3. In-Scope Defenses & Security Invariants

### 3.1 Passive ISP & Network Link Surveillance (Mitigates ADV-1)
* **Tor Multi-Hop Onion Routing:** Traffic is encrypted across 3 hops (Guard, Middle, Rendezvous Point) using Tor's circuit encryption. Local ISPs observe only TLS/Tor handshake traffic to an entry guard or pluggable transport bridge (WebTunnel, Snowflake, Obfs4).
* **514-Byte Tor Cell-Aligned HPAD Quantization:** Standard Tor cells carry exactly 498 bytes of usable stream data. The Aura framing engine calculates:
  $$\text{Total Wire Frame} = \text{Header} + \text{Payload} + \text{Padding} \equiv 0 \pmod{498}$$
  This standardizes packet sizes into discrete geometric buckets:
  $$\text{Bucket}(n) \in \{498\text{ B}, 996\text{ B}, 1992\text{ B}, 3984\text{ B}, 7968\text{ B}, \dots\}$$
  eliminating fractional Tor cells and defeating packet-size profiling.
* **"Murmur" Continuous Truncated-Exponential Cover Traffic:** Active Noise sessions periodically transmit genuine cell-aligned dummy frames (`FRAME_TYPE_COVER = 0x01`) governed by continuous inverse-CDF sampling from a truncated exponential distribution over $[15\text{s}, 90\text{s}]$ with mean $\mu = 45\text{s}$ ($T = -\mu \ln(e^{-a/\mu} - U(e^{-a/\mu} - e^{-b/\mu}))$). This eliminates boundary clustering spikes at 15s and 90s, ensuring passive network observers cannot distinguish active conversation from idling channels.

### 3.2 Malicious Tor Directory Relays (HSDirs) (Mitigates ADV-2)
* **Restricted Discovery (Layer-2 Descriptor Encryption):** Standard Tor onion services publish descriptors in plaintext to HSDir relays, leaking service uptime and hostnames. Aura hidden services enable `restricted_discovery`, encrypting the onion descriptor with an authorized client's 32-byte X25519 key. Untrusted directory relays and internet crawlers cannot decrypt the descriptor and perceive the service as completely non-existent.

### 3.3 Guard Discovery & Middle-Relay Profiling (Mitigates ADV-2)
* **Vanguards-Lite Guard Pinning:** Long-lived hidden services are vulnerable to guard discovery attacks when malicious middle relays force repeated circuit construction. Aura's underlying `tor-guardmgr` pins a pool of 4 Layer-2 middle guards for randomized durations between 1 and 12 days, preventing adversaries from traversing circuit layers back to the user's home ISP entry guard.
* **Strict Per-Contact Circuit Isolation (`IsolationToken`):** Outgoing connections map each contact ID to an independent `arti_client::IsolationToken`. Communication with Contact A never shares guards, middle relays, or rendezvous circuits with Contact B.

### 3.4 Wire Eavesdropping & Forward Secrecy (Mitigates ADV-2 & ADV-3)
* **Noise_XX Forward Secrecy Ratchets:** All stream communication executes inside a mutually authenticated `Noise_XX_25519_ChaChaPoly_BLAKE2s` handshake.
* Ephemeral keys are wiped immediately upon transition to transport mode.
* Monotonically ratcheted symmetric keys ensure that even if long-term identity keys are compromised in the future, past communications cannot be decrypted.
* **Precomputed Responder Signature Caching:** To defend against asymmetric CPU-exhaustion DoS attacks, the Noise responder precomputes and caches the detached OpenPGP signature over its static Noise public key upon initialization. Unauthenticated connection probes receive message 2 with zero real-time CPU signature overhead, eliminating DoS amplification vectors.

```mermaid
sequenceDiagram
    autonumber
    participant Alice as Alice (Initiator)
    participant Bob as Bob (Responder)

    Note over Alice,Bob: Mutually Authenticated Noise_XX Handshake
    Alice->>Bob: Pattern e: Transmit ephemeral public key (e)
    Bob->>Alice: Pattern e, ee, s, es: Ephemeral (e), Diffie-Hellman (ee), Encrypted Static (s), DH (es)
    Alice->>Bob: Pattern s, se: Encrypted Static (s), DH (se)
    
    Note over Alice,Bob: Handshake Complete: Split into Tx / Rx Ratchet Ciphers
    Alice->>Bob: Monotonic Ratchet Messages (ChaCha20-Poly1305 + BLAKE2s)
    Note over Alice,Bob: Past traffic remains undecryptable even if private keys are compromised later
```

### 3.5 Surreptitious Forwarding & Sender Impersonation (Mitigates ADV-3 & ADV-4)
* **Context-Bound Sign-Then-Encrypt Envelope:** Plaintexts are packed into a canonical 60-byte binary envelope:
  $$\text{Envelope} = [\text{Recipient FP (32B)} \parallel \text{Timestamp (8B BE)} \parallel \text{Nonce (16B)} \parallel \text{Payload Len (4B BE)} \parallel \text{Payload}]$$
* The entire envelope is signed with the sender's Sequoia OpenPGP identity key before being encrypted to the recipient's public key.
* **Anti-Forwarding Protection:** The recipient's fingerprint is cryptographically bound inside the signed envelope. A malicious recipient (Bob) cannot forward Alice's signed message to Charlie claiming it was addressed to Charlie (defeats Davis' Surreptitious Forwarding attack).

### 3.6 Replay Attacks (Mitigates ADV-3)
* **Freshness Window Check:** Incoming messages must satisfy $|T_{\text{message}} - T_{\text{system}}| \le 300\text{ seconds}$.
* **In-Memory Sliding Nonce Cache (`ReplayNonceCache`):** Observed 16-byte random nonces are recorded in a thread-safe sliding cache. Duplicate nonces within the active window are dropped immediately.

### 3.7 Connection Flooding & DoS Defense (Mitigates ADV-4 & ADV-6)
* **128-Permit Ingress Semaphore & 5s Header Timeout:** Aura strictly caps concurrent incoming rendezvous streams to 128. Unauthenticated streams that fail to deliver a valid framed header within 5 seconds (`HEADER_READ_TIMEOUT`) are dropped immediately, defeating slowloris permit exhaustion before heap allocation.
* **Bounded Connection Request Queue (Max 5 Pending):** Unknown peers attempting to connect are buffered in a queue capped at 5 pending requests. The user must manually **Accept** or **Decline** before any session or transfer is authorized.
* **Proof-of-Work (PoW) Introduction Circuit Defense (Tor Prop 327):** Under elevated load, onion services require connecting clients to solve Equi-X / HashX memory-hard CPU puzzles before rendezvous circuits are accepted.

### 3.8 Forensic Disk & RAM Extraction (Mitigates ADV-5)
* **Hardened Vault Architecture (`AVLT` v2):** Key derivation via Argon2id with 64 MiB RAM, 3 iterations, 1 lane ($p=1$, calibrated for cross-platform deterministic memory guarantees), and XChaCha20-Poly1305 authenticated encryption with 60-byte header AAD binding and constant-time password verification.
* **Zero Disk Forensics for Ephemeral Keys:** Onion service keys are stored encrypted in the local vault and injected into Arti's keystore in RAM only upon unlock. On app shutdown or lock, plaintext keys are overwritten with zeros, flushed via `sync_all()`, and unlinked.
* **`MaskedMemory` XOR Obfuscation:** Plaintext secrets in RAM are immediately split into random XOR masks, reconstructed only during active crypto operations, and zeroized on drop.
* **Process Anti-Debugging Protection:** On Windows, active Win32 debugger checks (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`) terminate execution immediately if memory inspection tools attach.

---

## 🚫 4. Explicit Non-Claims & Security Perimeter Boundaries

The following threats are outside the security boundaries of Hermes and Aura and cannot be mitigated by application-level cryptographic engineering alone:

1. **Compromised Host Operating System:**
   * If the host machine is compromised by kernel-level rootkits, keyloggers, or malicious debuggers with access to process memory (`/proc/<pid>/mem`, `ReadProcessMemory`), cryptographic keys can be extracted while the vault is unlocked.
2. **Cold-Boot & Hardware DMA Attacks:**
   * Physical extraction of RAM chips or direct memory access (DMA) bus sniffing (e.g., PCIe, Thunderbolt) while the system is powered on or in sleep mode.
3. **Extreme Clock Skew (> 5 Minutes):**
   * Host systems whose RTC differs from true UTC by more than 300 seconds will fail to exchange messages due to replay skew guards.
4. **Physical Coercion & Social Engineering:**
   * Rubber-hose cryptanalysis or shoulder surfing cannot be prevented by cryptography. Users requiring deniability should utilize ephemeral identities and short disappearing message TTLs.

---

## 📊 5. Comprehensive Defense Summary Matrix

| Threat / Attack Vector | Target Adversary | Aura Countermeasure | Invariant Guaranteed |
|---|---|---|---|
| **DPI / ISP Packet Size Profiling** | ADV-1 | 514B Cell-Aligned HPAD Quantization | Wire size is exact multiple of 498B; zero fractional cell leakage. |
| **Conversational Timing Analysis** | ADV-1 | Murmur Truncated-Exp Cover Engine | Continuous dummy frames mask active vs idle chatter with smooth probability density. |
| **HSDir Service Harvesting** | ADV-2 | Restricted Discovery (Client-Auth) | Onion descriptors encrypted with X25519 key; invisible to relays. |
| **Guard Discovery via Middles** | ADV-2 | Vanguards-Lite (Prop 333/292) | Pins 4 L2 middle guards for 1–12 days; prevents path unraveling. |
| **Cross-Contact Circuit Tracing**| ADV-2 | Per-Contact `IsolationToken` | Independent circuits; traffic with Alice never shares hops with Bob. |
| **Wire Eavesdropping / MITM** | ADV-3 | Noise_XX Symmetric Ratchets | Perfect Forward Secrecy; past traffic secure against key theft. |
| **Surreptitious Message Forwarding**| ADV-4 | Sign-Then-Encrypt Envelope | Recipient fingerprint bound inside signature; cannot be re-addressed. |
| **Message Replay Attacks** | ADV-3 | ReplayNonceCache ($\pm 300$s Window) | Replayed packets dropped immediately; duplicate nonces rejected. |
| **Connection Request Flooding** | ADV-4 | 128 Permits + 5s Timeout + Bounded Queue | Slowloris probes dropped in 5s; unknown peers held in bounded queue for user decision. |
| **Introduction Circuit DoS** | ADV-6 | Equi-X / HashX PoW (Prop 327) | Clients must solve memory-hard puzzle before circuit allocation. |
| **Offline Disk Extraction** | ADV-5 | AVLT v2 Vault (Argon2id 64 MiB, p=1) | Hardware-synced atomic commit, zero plaintext keys on disk. |
| **Live RAM Inspection / Dumps** | ADV-5 | MaskedMemory XOR Pads + Zeroize | Secrets stored as XOR split; erased with zeros on drop. |

---

## 🎯 Next Steps

* See how the engine implements these defenses in **[Aura Engine Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Aura-Engine-Architecture.md)**.
* Explore the developer API in **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)**.
