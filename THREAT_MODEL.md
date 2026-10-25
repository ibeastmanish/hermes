# Hermes & Aura: Formal Threat Model & Security Architecture (`THREAT_MODEL.md`)

**Document Version:** 1.0.0  
**Target Architecture:** Hermes Desktop Client & Aura Privacy Engine  
**Last Updated:** October 2026  
**Status:** Formal Specification  

---

## 1. System Overview & Trust Assumptions

Hermes is a serverless, zero-account, Tor-native peer-to-peer messaging system and local encrypted vault powered by the **Aura Privacy Engine**. Unlike centralized messaging architectures (e.g., Signal, Matrix) or relay-dependent federations (e.g., SimpleX Chat), Hermes eliminates all centralized infrastructure, registration servers, push notification hubs, and telephone/identity bindings.

All network transport operates exclusively over pure-Rust embedded **Arti (Tor v3)** onion services, hardened by application-layer **Noise_XX** ratchets, discrete **514-byte cell-aligned HPAD** traffic quantization, and **Murmur** cover traffic.

```
+-----------------------------------------------------------------------------------+
|                                HERMES USER APPLICATION                             |
+-----------------------------------------------------------------------------------+
| Application Layer: Sign-Then-Encrypt Envelope (Recipient FP + Timestamp + Nonce)  |
| Session Layer:     Noise_XX Forward Secrecy Ratchets (snow / ChaCha20-Poly1305)   |
| Framing Layer:     HNFR Framed Transport + 514B Tor Cell-Aligned HPAD Quantization|
| Cover Layer:       "Murmur" Poisson-Distributed Dummy Frame Injection (mean 45s)  |
| Network Layer:     Arti Tor v3 Onion Services + restricted_discovery Client Auth  |
| Circuit Layer:     Per-Contact IsolationTokens + Vanguards-Lite (Tor Prop 333/292)|
| Intro Defense:     Equi-X / HashX Proof-of-Work Circuit Verification (Prop 327)   |
| Storage Layer:     AVLT v2 Vault (Argon2id 64 MiB + XChaCha20-Poly1305 + AAD)     |
+-----------------------------------------------------------------------------------+
```

---

## 2. Adversary Models

We classify potential adversaries according to their positioning, computational capabilities, and access levels:

| Adversary Class | Capability & Access Level | Example Actors |
| :--- | :--- | :--- |
| **ADV-1: Local Network Observer** | Passive or active monitoring of local Wi-Fi, ISP, or national boundary gateway links. | Coffee shop sniffer, residential ISP, government gateway. |
| **ADV-2: Malicious Tor Relay Operators** | Operates one or more Tor relays (Guards, Middle, HSDir directory relays, Rendezvous points). | Sybil attacker, state-sponsored Tor research project. |
| **ADV-3: Active Network Attacker** | Capable of injecting, dropping, replaying, or delaying packets on the IP link. | Man-in-the-middle (MITM), BGP hijacker. |
| **ADV-4: Malicious Peer / Insider** | A legitimate contact who has been accepted into the user's contact store or received messages. | Disgruntled acquaintance, compromised contact device. |
| **ADV-5: Physical Device Seizure** | Physical possession of the user's laptop or workstation while powered off or locked. | Forensic investigator, border inspection, thief. |
| **ADV-6: Introduction Denial-of-Service Botnet** | Floods a hidden service with thousands of introduction requests. | Distributed denial-of-service (DDoS) actor. |

---

## 3. In-Scope Defenses & Security Invariants

### 3.1 Passive ISP & Network Link Surveillance (Mitigates ADV-1)
- **Tor Multi-Hop Onion Routing:** Traffic is encrypted across 3 hops (Guard, Middle, Exit/Rendezvous) using Tor's circuit encryption. Local ISPs observe only TLS/Tor handshake traffic to an entry guard or pluggable transport bridge (obfs4, Snowflake, Webtunnel).
- **514-Byte Tor Cell-Aligned HPAD Quantization:** Standard Tor cells carry exactly 498 bytes of stream data. The Aura framing engine calculates:
  $$\text{Total Wire Frame} = \text{Header} + \text{Payload} + \text{Padding} \equiv 0 \pmod{498}$$
  Standardizes packet sizes into discrete geometric buckets:
  $$\text{Bucket}(n) \in \{498\text{ B}, 996\text{ B}, 1992\text{ B}, 3984\text{ B}, 7968\text{ B}, \dots\}$$
  This eliminates partially filled Tor cells and defeats external packet-count and cell-burst traffic analysis.
- **"Murmur" Poisson-Distributed Cover Traffic:** Active Noise sessions periodically transmit genuine cell-aligned dummy frames (`FRAME_TYPE_COVER = 0x01`) governed by an exponential inter-arrival distribution ($T = -\mu \ln(U)$, mean $\mu = 45\text{s}$, clamped to $[15\text{s}, 90\text{s}]$). Observers cannot distinguish active chat from idling channels.

### 3.2 Malicious Tor Directory Relays (HSDirs) (Mitigates ADV-2)
- **Tor v3 Client Authorization (`restricted_discovery`):** Standard Tor onion services publish descriptors in plaintext to HSDir relays, leaking service uptime and hostnames. Aura hidden services enable `restricted_discovery`, encrypting the onion descriptor with an authorized client's 32-byte X25519 key. Untrusted directory relays and internet crawlers cannot decrypt the descriptor and perceive the service as completely non-existent.

### 3.3 Guard Discovery & Middle-Relay Profiling (Mitigates ADV-2)
- **Vanguards-Lite (Tor Proposals 333 & 292):** Long-lived hidden services are vulnerable to guard discovery attacks when malicious middle relays force repeated circuit construction. Aura's underlying `tor-guardmgr` enables **Vanguards-Lite** by default, pinning a pool of 4 Layer-2 middle guards for randomized durations between 1 and 12 days, preventing adversaries from traversing circuit layers back to the user's home ISP entry guard.
- **Strict Per-Contact Circuit Isolation (`IsolationToken`):** Outgoing connections map each contact ID to an independent `arti_client::IsolationToken` enforced via `StreamPrefs::set_isolation(token)`. Communication with Contact A never shares guards, middle relays, or rendezvous circuits with Contact B.

### 3.4 Malicious Rendezvous Points & Wire Eavesdroppers (Mitigates ADV-2 & ADV-3)
- **Noise_XX Forward Secrecy Ratchets:** All stream communication is wrapped inside a mutually authenticated `Noise_XX_25519_ChaChaPoly_BLAKE2s` handshake.
- Ephemeral keys are wiped immediately upon handshake transition (`into_transport_mode`).
- Monotonically ratcheted symmetric keys ensure that even if long-term identity keys are compromised in the future, past communications cannot be decrypted (Perfect Forward Secrecy).

### 3.5 Surreptitious Forwarding & Sender Impersonation (Mitigates ADV-3 & ADV-4)
- **Context-Bound Sign-Then-Encrypt Envelope:** Plaintexts are packed into a canonical 60-byte binary envelope:
  $$\text{Envelope} = [\text{Recipient FP (32B)} \parallel \text{Timestamp (8B BE)} \parallel \text{Nonce (16B)} \parallel \text{Payload Len (4B BE)} \parallel \text{Payload}]$$
- The entire envelope is signed with the sender's Sequoia OpenPGP identity key before being encrypted to the recipient's public key.
- **Anti-Forwarding Protection:** Recipient identity is cryptographically bound inside the signed envelope. A malicious recipient (Bob) cannot forward Alice's signed message to Charlie claiming it was addressed to Charlie (defeats Davis' Surreptitious Forwarding attack).
- **Identity Binding in Noise:** Static Curve25519 Noise public keys are cross-signed with Sequoia OpenPGP keys, cryptographically binding the transport session to the verified contact identity.

### 3.6 Replay Attacks (Mitigates ADV-3)
- **Dual Anti-Replay Defense:**
  1. Freshness window: Enforces $|T_{\text{message}} - T_{\text{system}}| \le 300\text{ seconds}$.
  2. In-Memory Sliding Nonce Cache: `ReplayNonceCache` tracks observed 16-byte nonces within the active 300s window under a thread-safe `RwLock`. Duplicate nonces are dropped immediately.

### 3.7 Introduction Floods & Denial-of-Service (Mitigates ADV-6)
- **Proof-of-Work (PoW) Introduction Circuit Defenses (Tor Proposal 327):** Onion services enable Equi-X / HashX asymmetric CPU puzzles. Under high traffic or attack conditions, clients must solve dynamic memory-hard mathematical puzzles before rendezvous circuits are accepted.
- **Inbound Stream Concurrency Semaphore:** `stream_semaphore` strictly enforces a maximum of 32 concurrent inbound streams. Excess streams are dropped without allocating memory.
- **Bounded Streaming Allocations:** Reads operate in 8 KiB chunks with a 256 KiB hard message cap. Pre-allocation vectors are eliminated, capping peak stream buffer memory at 8 MiB across all 32 streams.

### 3.8 Forensic Disk Seizure (Mitigates ADV-5)
- **Hardened Vault Architecture (`AVLT` v2):**
  - Calibrated Argon2id: Memory $m = 65,536\text{ KiB}$ (64 MiB), time $t = 3$, parallelism $p = 1$, output length 32B.
  - AEAD AAD Integrity: Unencrypted 60-byte header is bound as Authenticated Associated Data to `XChaCha20-Poly1305`. Parameter tampering fails MAC verification.
  - Pre-Authentication Parameter Clamping: Strict bounds ($1 \le t \le 10, 1 \le p \le 4$) enforced before derivation, eliminating CPU-freeze DoS attacks.
- **Zero Disk Forensics for Onion Keys:** Long-term onion service private keys are stored encrypted in the local vault and injected into Arti's keystore in RAM only upon unlock. On app shutdown or lock, `purge_plaintext_onion_keystores` overwrites key files with zeros, issues `file.sync_all()`, and unlinks them, leaving zero unencrypted key residue on disk.
- **Memory Zeroization:** Sensitive keys and decrypted buffers implement `Zeroize` and `ZeroizeOnDrop` via `zeroize::Zeroizing`.

---

## 4. Explicit Non-Claims & Out-of-Scope Boundaries

The following threats are outside the security boundaries of Hermes and Aura and cannot be mitigated through application-level cryptographic engineering alone:

1. **Compromised Host Operating System:**
   - If the host machine is compromised by kernel-level rootkits, keyloggers, or malicious debuggers with access to process memory (`/proc/<pid>/mem`, `ReadProcessMemory`), cryptographic keys can be extracted while the vault is unlocked.
2. **Cold-Boot & Hardware DMA Attacks:**
   - Physical extraction of RAM chips or direct memory access (DMA) bus sniffing (e.g., PCIe, Thunderbolt) while the system is powered on or in sleep mode.
3. **Extreme Clock Skew (> 5 Minutes):**
   - Host systems whose RTC differs from true UTC by more than 300 seconds will fail to exchange messages due to replay skew guards.
4. **Physical Coercion & Social Engineering:**
   - Rubber-hose cryptanalysis or shoulder surfing cannot be prevented by cryptography. Users requiring deniability should utilize ephemeral identities and short disappearing message TTLs.

---

## 5. Security Summary Matrix

| Defense Mechanism | Target Adversary | Invariant Guaranteed |
| :--- | :--- | :--- |
| **514B Cell-Aligned HPAD** | Local ISP / Eavesdropper | Total wire size is a multiple of 498B; zero cell runt spillover. |
| **Murmur Cover Engine** | Traffic Timing Analyst | Inter-arrival Poisson cover frames mask active vs idle sessions. |
| **Restricted Discovery** | Malicious HSDir Relay | Onion descriptor encrypted with client X25519 key; service invisible. |
| **Vanguards-Lite** | Malicious Middle Relays | Pins 4 L2 middle guards for 1–12 days; prevents guard discovery. |
| **Per-Contact Isolation** | Colluding Tor Relays | Unique `IsolationToken` per contact; circuits never shared. |
| **Noise_XX Ratchets** | Wire Interceptor / MITM | Monotonic symmetric ratchets; forward secrecy guaranteed. |
| **Sign-Then-Encrypt Envelope**| Malicious Peer (Forwarding)| Recipient FP bound in signed envelope; prevents Davis forwarding. |
| **ReplayNonceCache** | Replay Attacker | Timestamp $\pm 300\text{s}$ check + nonce cache drops duplicate packets. |
| **Equi-X PoW Intro Defense**| Intro Point Flooder / DDoS | Clients solve memory-hard CPU puzzle before rendezvous allocation. |
| **AVLT v2 Vault + Ephemeral Keys**| Forensic Investigator | 64 MiB Argon2id, AAD binding, zero plaintext onion keys on disk. |

---
*Hermes & Aura Security Engineering Specification.*
