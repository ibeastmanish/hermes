# Hermes & Aura: Master Engineering & Audit Task Directory (`task.md`)

> **Architectural Lane:** Serverless, Zero-Account, Tor-Native P2P Messaging & Encrypted Vault with Built-in Pluggable Transports, Tor Client Authorization, and Discrete Traffic-Analysis Resistance.  
> **Key Ecosystem Rivals:** Cwtch, Briar, SimpleX Chat, Ricochet-Refresh.  
> **Core Differentiator:** Direct pure-Rust embedded Arti v3 onion services + Tor client authorization (`restricted_discovery`) + discrete `HPAD` bucket padding + "Murmur" cover traffic.  
> **Delegation Strategy:** Execute **P0 alone first**, independently review and verify all security and DoS fixes, then proceed to P1.

---

## 🧭 Milestone Overview & Execution Phases

```mermaid
graph TD
    P0["P0: Critical Codebase Gaps & Hardening (Sprint 1 - Immediate)<br/>• Sender Authentication (Sign-Then-Encrypt with Replay Guard)<br/>• Stream DoS & Chunked Bounded Reads<br/>• Vault AAD & Calibrated Argon2id with .bak Legacy Migration<br/>• Honest Memory & Terminology Alignment"] 
    P0 --> P1["P1: Forward Secrecy & Hermes ID v2 (Sprint 2)<br/>• Long-Lived Noise_XX Sessions via snow (Static Key Signed by PGP)<br/>• 97-Byte Hermes ID v2 (Onion + ClientAuth + Commitment)<br/>• Read-Only Legacy v1 ID Compatibility"]
    P1 --> P2["P2: Standout Differentiators (Sprint 3)<br/>• Arti Client Auth Spike (tor-hsservice restricted_discovery)<br/>• Murmur Cover Traffic on Long-Lived Sessions<br/>• Per-Contact Circuit Isolation (arti_client::IsolationToken)<br/>• Vault-Backed Encrypted Outbound Offline Queue"]
    P2 --> P3["P3: Credibility, Benchmarks & Operational Performance (Sprint 4)<br/>• THREAT_MODEL.md with Non-Claims (Presence & Metadata)<br/>• Automated aura/benches/ Profiling Suite<br/>• Windows Bootstrap Stall & Memory Footprint Investigations<br/>• Upstream Arti Engagement for Consensus Retry"]
```

| Phase | Focus Area | Primary Deliverables | Status |
| :--- | :--- | :--- | :--- |
| **P0** | **Critical Security & DoS Gaps** | Plug sender spoofing, chunked bounded stream reads, calibrated Argon2id with AAD & `.bak`, honest terminology. | ✅ **Completed & Audited (107/107 Tests Passing)** |
| **P1** | **Forward Secrecy & ID v2** | Long-lived Noise_XX sessions via `snow`, 97B compact IDs ($\le 200$ chars grouped), read-only v1 migration. | 🟡 **Ready for Next Sprint** |
| **P2** | **Unique Differentiators** | Tor Client Authorization spike, Murmur cover traffic engine, per-contact circuit isolation, vault offline queue. | ⚪ Pending P1 |
| **P3** | **Credibility & Investigations** | `THREAT_MODEL.md`, empirical benchmarks, Windows stall & 500MB footprint investigations, upstream Arti PR. | ⚪ Pending P2 |

---

## 🚨 P0: Critical Codebase Gaps & Vulnerability Fixes (Completed & Audited)

### P0.1 Sender Authentication with Anti-Replay / Anti-Forwarding
- [x] **Audit Current Flaw in `aura/src/lib.rs`:** `encrypt_message` encrypted the payload solely to the recipient's public key without signing.
- [x] **Implement Sign-Then-Encrypt with Context Binding:**
  - `pack_authenticated_message`: canonical binary envelope `[Recipient Fingerprint (32B) || Timestamp (8B u64) || Nonce (16B) || Payload Len (4B) || Payload]`. Detached OpenPGP signature over envelope, encrypted to recipient public key.
  - Replay & Forwarding Defense: Binding recipient fingerprint prevents message forwarding; timestamp prevents replay.
- [x] **Implement Authenticated Decrypt & Verification:**
  - `unpack_authenticated_message`: Decrypts ciphertext, verifies recipient fingerprint matches self, checks timestamp within 300s skew window, looks up issuer fingerprint in verified contacts, verifies signature, drops unverified/mismatched senders.
- [x] **Unit & Adversarial Tests:** 20 targeted tests in `sender_auth_empirical_test.rs` asserting Alice->Bob delivery, Eve forgery drops, forwarding drops, and exact clock skew boundary enforcement.

### P0.2 Stream DoS & Memory Pre-allocation Hardening in `mesh_engine.rs`
- [x] **Session Concurrency Semaphore:**
  - `stream_semaphore: Arc<tokio::sync::Semaphore>` with 32 permits (`MAX_CONCURRENT_STREAMS = 32`) in `TorMeshNode`. Excess streams shed immediately via non-blocking `try_acquire_owned()`.
- [x] **Eliminate 10 MB Pre-Allocation Vector:**
  - Bounded streaming reads in 8 KiB chunks (`READ_CHUNK_SIZE = 8192`) bounded by `MAX_CHAT_MESSAGE_BYTES = 256 KiB`.
- [x] **Dual-Tier Timeout (Idle Timeout + Size-Scaled Deadline):**
  - `CHUNK_READ_TIMEOUT = 30s` per chunk (Slowloris defense) + dynamic size-scaled deadline `30s + (payload_len / 50_000s)`.
- [x] **Dual Message Size Limits (Chat vs Large Files):**
  - Standard chat messages capped at 256 KiB to cap peak memory across 32 concurrent streams.
- [x] **Purge Legacy Unpadded Path:**
  - Strict `HPAD` magic bytes required; legacy unpadded fallback completely excised. Padding bytes drained into stack buffer with zero heap allocations.

### P0.3 Vault Hardening with Header AAD & Safe Migration
- [x] **Calibrate Argon2id Parameters in Header:**
  - 60-byte unencrypted header layout (`AVLT` magic, v2, flags, `m_cost=65536` [64 MiB], `t_cost=3`, `p_cost=1`, salt, nonce).
  - Bounds checking: $64\text{ MiB} \le \text{m\_cost} \le 1\text{ GiB}$ validated before derivation.
- [x] **Bind Header as Authenticated Associated Data (AAD):**
  - Full 60-byte header passed as AAD to `XChaCha20Poly1305`. Any header field tampering deterministically fails Poly1305 MAC verification.
- [x] **Safe Legacy Auto-Migration with `.bak` Protection:**
  - Detects legacy v1 vaults, decrypts, creates `<path>.bak`, re-encrypts in v2 format with AAD via atomic `.vault-tmp` commit, verifies read-back decryption, and cleans up `.bak`.

### P0.4 Terminology Alignment & Memory Invariants
- [x] **Purge Inaccurate Claims:**
  - All 16 occurrences of "zero-knowledge" purged and replaced across `README.md`, `wiki/`, and UI components with authenticated symmetric encryption and in-memory XOR obfuscation classifications.
- [x] **Heap Memory Scrubbing:**
  - `MaskedMemory::unmask()` updated to return `Zeroizing<Vec<u8>>` so that heap plaintexts are wiped on drop.

---

## 🛡️ P1: Forward Secrecy & Hermes ID v2 (Sprint 2)

### P1.1 Noise Protocol Session Layer (`snow` crate)
- [ ] **Noise Protocol Selection:**
  - Add standard `snow = "0.9"` to `aura/Cargo.toml` (omit `ring-accelerated` since ring lacks BLAKE2s).
  - Use `Noise_XX_25519_ChaChaPoly_BLAKE2s` (mutual authentication, zero pre-shared static keys required).
- [ ] **Cross-Layer Identity Authentication:**
  - During the Noise_XX handshake, the static Noise public key **must be signed by the sender's long-term PGP identity key**.
  - The recipient validates this signature against the contact's verified PGP public key.
- [ ] **Shift from Per-Message Streams to Long-Lived Per-Contact Sessions:**
  - Refactor `mesh_engine.rs`: Establish a single long-lived Tor rendezvous stream per active contact session instead of rebuilding 6-hop rendezvous circuits and 3-RTT handshakes for every individual message.
  - Semaphore limits active concurrent *sessions* rather than individual packets.

### P1.2 Hermes ID v2 Specification (97 Bytes)
- [ ] **97-Byte Binary Layout:**
  ```text
  payload = Version (1B: 0x02) || 
            Onion Ed25519 PubKey (32B) || 
            Tor Client-Auth PubKey (32B) || 
            Key Bundle Commitment (32B)
  ```
- [ ] **Cryptographic Commitment Definition:**
  ```text
  bundle_commitment = SHA3-256("hermes-id-v2" || pgp_fingerprint || noise_static_pubkey || client_auth_pubkey)
  ```
- [ ] **Encoding & Length Verification:**
  - RFC 4648 Base32 encoded + grouped in 8-char blocks + 4-byte CRC32 hex:
    `hermes:v2-<base32_blocks>-<crc32_hex>`
  - Total length: $\approx 190$ characters grouped. **Acceptance criterion: $\le 200$ characters grouped.**
- [ ] **Two-Way Invite Flow & Out-of-Band Fingerprint Verification:**
  - Both parties exchange IDs out of band (QR code or file).
  - Contact addition UI displays a short 6-digit or visual fingerprint derived from `bundle_commitment` for manual out-of-band verification.
- [ ] **Backward Compatibility:**
  - `parse_hermes_id` accepts legacy v1 IDs in read-only mode so existing contacts remain usable, but warns that v1 lacks client authorization.

---

## ⚡ P2: Standout Differentiators (Sprint 3)

### P2.1 Tor v3 Client Authorization Spike & Implementation
- [ ] **Spike: Verify Arti `restricted_discovery` Support:**
  - Create a test binary `aura/examples/client_auth_spike.rs` testing `tor-hsservice` APIs for client authorization.
  - **Pass criteria:** Authorized client key connects successfully; unauthorized client fails to locate/connect.
  - **Fallback:** If Arti does not expose client authorization cleanly, fall back to application-layer authentication (Noise handshake silently drops unauthorized static keys), and use per-contact onion services.
- [ ] **Per-Contact Onion Services:**
  - Generate a distinct onion service per contact to prevent presence tracking across contacts and allow granular contact revocation.

### P2.2 "Murmur" Cover Traffic Engine
- [ ] **Continuous Traffic-Analysis Mitigation:**
  - Implement periodic dummy frame transmission on active long-lived Noise sessions:
    - Interval: Randomized Poisson distribution (mean: 45s).
    - Payload: Genuine `HPAD` quantized dummy frames (`0x01` flag).
    - Receiver records jitter metrics and silently discards dummy payloads.

### P2.3 Per-Contact Circuit Isolation in Arti
- [ ] **Correct Arti Isolation API:**
  - Use `arti_client::IsolationToken` with `StreamPrefs::set_isolation`:
    ```rust
    let mut prefs = StreamPrefs::new();
    prefs.set_isolation(contact_isolation_token);
    let stream = client.connect_with_prefs((onion, 80), &prefs).await?;
    ```
  - Guarantees that communication with Contact A never shares Tor guard, middle, or rendezvous circuits with Contact B.

### P2.4 Encrypted Outbound Offline Queue
- [ ] **Vault-Backed Outbound Queue:**
  - If a peer's onion service is unreachable, serialize the outbound message into `VaultQueueRecord` and persist **encrypted inside the local vault**, never in plaintext SQLite.
  - Automatically retry delivery when Tor status reports network reachability.

---

## 📊 P3: Credibility, Benchmarks & Operational Performance (Sprint 4)

### P3.1 Threat Model Specification (`THREAT_MODEL.md`)
- [ ] Publish formal `THREAT_MODEL.md` documenting:
  - **In-Scope Defenses:** Passive ISP surveillance, malicious middle/rendezvous Tor relays, metadata packet size profiling, offline stolen laptop vault brute-forcing, contact impersonation.
  - **Explicit Non-Claims:** Presence leakage (HSDir knowledge that an onion descriptor is published), compromised OS with kernel keylogger, physical cold-boot DMA bus acquisition.

### P3.2 Empirical Benchmarking Suite (`aura/benches/`)
- [ ] Automated profiling via `cargo bench`:
  - Cold Arti bootstrap vs warm cache start latency.
  - Rendezvous connection establishment RTT.
  - `HPAD` cell packing efficiency and byte expansion ratios.
  - Vault Argon2id unlock throughput on low-end vs high-end hardware.

### P3.3 Performance Investigations
- [ ] **Investigation 1: Windows Bootstrap Stall:** Set up a Windows test environment to reproduce and isolate the residential consensus download timeout.
- [ ] **Investigation 2: Desktop Memory Footprint:** Profile Tauri webview and Tokio task memory allocations to identify pathways to reduce memory from 500 MB+ to < 150 MB.

### P3.4 Upstream Arti Engagement
- [ ] Submit clean bug report and patch for consensus retry logic to the official Tor Project GitLab repository.

---

## 🔬 Benchmark Comparison Matrix

| Project | Serverless? | Forward Secrecy | Metadata Defense | Cover Traffic | Client Auth | Identity Type |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Signal** | ❌ (Central AWS) | ✅ Double Ratchet + PQXDH | ⚠️ Sealed Sender | ❌ None | ❌ N/A | Phone / Username |
| **Briar** | ✅ (Tor + Mesh) | ✅ Bramble BTP Time-based | ⚠️ Tor Onion Only | ❌ None | ❌ None | 56-char Onion Key |
| **SimpleX** | ⚠️ (Relay Queues) | ✅ Double Ratchet | ✅ Unidirectional Queues | ❌ None | ❌ N/A | Zero Persistent IDs |
| **Cwtch** | ✅ (Tor Onion) | ⚠️ P2P / Ephemeral | ⚠️ Tor Onion Only | ❌ None | ❌ None | Onion Address + Profile |
| **Hermes (Target)** | **✅ (Pure Tor)** | **✅ Noise_XX (`snow`)** | **✅ `HPAD` Bucket Quantization** | **✅ Murmur Engine** | **✅ Tor `restricted_discovery`** | **97B Hermes ID v2** |
