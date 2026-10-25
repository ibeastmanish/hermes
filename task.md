# Hermes & Aura: Master Engineering & Audit Task Directory (`task.md`)

> **Architectural Lane:** Serverless, Zero-Account, Tor-Native P2P Messaging & Encrypted Vault with Built-in Pluggable Transports, Tor Client Authorization, and Discrete Traffic-Analysis Resistance.  
> **Key Ecosystem Rivals:** Cwtch, Briar, SimpleX Chat, Ricochet-Refresh.  
> **Core Differentiator:** Direct pure-Rust embedded Arti v3 onion services + Tor client authorization (`restricted_discovery`) + discrete `HPAD` bucket padding + "Murmur" cover traffic.  
> **Delegation Strategy:** Execute **P0 alone first**, independently review and verify all security and DoS fixes, then proceed to P1.

---

## 🧭 Milestone Overview & Execution Phases

```mermaid
graph TD
    P0["P0: Critical Codebase Gaps & Hardening (Sprint 1 - Completed)<br/>• Sender Authentication (Sign-Then-Encrypt with Replay Guard)<br/>• Stream DoS & Chunked Bounded Reads<br/>• Vault AAD & Calibrated Argon2id with .bak Legacy Migration<br/>• Honest Memory & Terminology Alignment"] 
    P0 --> P1["P1: Forward Secrecy & Hermes ID v2 (Sprint 2 - Completed)<br/>• Long-Lived Noise_XX Sessions via snow (Static Key Signed by PGP)<br/>• 97-Byte Hermes ID (Onion + ClientAuth + Commitment)<br/>• Long-Lived HNFR Framed Stream Protocol"]
    P1 --> P2["P2: Standout Differentiators & Tor Hardening (Sprint 3 - Completed)<br/>• Canonical 97B Hermes ID Default (Legacy Purge)<br/>• Tor v3 Client Authorization (restricted_discovery)<br/>• Ephemeral In-Memory Onion Keystores (Zero Disk Forensics)<br/>• Per-Contact Onion Services & IsolationToken<br/>• 514-Byte Tor Cell-Aligned HPAD Quantization<br/>• Murmur Cover Traffic Engine & Vault Offline Queue"]
    P2 --> P3["P3: Advanced Tor Protocols, Credibility & Benchmarks (Sprint 4)<br/>• Vanguards-Lite (Prop 333 Guard Discovery Defense)<br/>• Proof-of-Work Intro Defense (Prop 327 / Equi-X)<br/>• THREAT_MODEL.md & Empirical aura/benches/<br/>• Windows Bootstrap Stall & Memory Profiling"]
```

| Phase | Focus Area | Primary Deliverables | Status |
| :--- | :--- | :--- | :--- |
| **P0** | **Critical Security & DoS Gaps** | Plug sender spoofing, chunked bounded stream reads, calibrated Argon2id with AAD & `.bak`, honest terminology. | ✅ **Completed & Audited (107/107 Tests Passing)** |
| **P1** | **Forward Secrecy & ID v2** | Long-lived Noise_XX sessions via `snow`, 97B compact IDs ($\le 200$ chars grouped), HNFR frame transport. | ✅ **Completed & Audited (37/37 Unit & Stream Tests Passing)** |
| **P2** | **Unique Differentiators & Tor Hardening** | Canonical 97B Hermes ID (purge legacy), Tor Client Auth (`restricted_discovery`), ephemeral in-memory keys, per-contact onion isolation, 514B cell-aligned HPAD, Murmur cover engine, vault offline queue. | ✅ **Completed & Audited (121/121 Tests Passing)** |
| **P3** | **Advanced Tor Protocols & Credibility** | Vanguards-Lite (Prop 333), PoW DoS defenses (Prop 327 Equi-X), formal `THREAT_MODEL.md`, `aura/benches/`, Windows stall & memory investigations. | ✅ **Completed & Documented (Sprint 4)** |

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

## 🛡️ P1: Forward Secrecy & Hermes ID v2 (Sprint 2 - Completed & Audited)

### P1.1 Noise Protocol Session Layer (`snow` crate)
- [x] **Noise Protocol Selection:**
  - Added `snow = "0.9"` and `sha3 = "0.10"` to `aura/Cargo.toml`.
  - Configured `Noise_XX_25519_ChaChaPoly_BLAKE2s` in `aura/src/session.rs` for mutually authenticated, forward-secret sessions over Tor streams.
- [x] **Cross-Layer Identity Authentication:**
  - `sign_noise_static_key` & `verify_noise_static_key`: During Noise_XX handshake, the static Curve25519 Noise public key is signed using the sender's Sequoia OpenPGP identity key.
  - Recipient validates this signature against verified contacts during the handshake exchange (`NoiseInitiator::read_message_2` and `NoiseResponder::read_message_3`). Unknown signers and mismatched fingerprints are rejected before transition to transport mode.
- [x] **Long-Lived Session Framing & Stream Communication:**
  - Implemented `EstablishedSession::write_frame` and `EstablishedSession::read_frame` using `HNFR` wire framing, bucket padding (`HPAD`), and bounded 8 KiB chunk reads with chunk idle timeouts.
  - Implemented async stream handshake state machines: `handshake_as_initiator` and `handshake_as_responder`.
  - Wire frame types support `FRAME_TYPE_DATA` (0x00) for regular chat and `FRAME_TYPE_COVER` (0x01) for Murmur dummy frames.

### P1.2 Hermes ID v2 Specification (97 Bytes)
- [x] **97-Byte Binary Layout in `aura/src/hermes_id.rs`:**
  ```text
  payload = Version (1B: 0x02) || 
            Onion Ed25519 PubKey (32B) || 
            Tor Client-Auth PubKey (32B) || 
            Key Bundle Commitment (32B)
  ```
- [x] **Cryptographic Commitment Definition:**
  ```text
  bundle_commitment = SHA3-256("hermes-id-v2" || pgp_fingerprint || noise_static_pubkey || client_auth_pubkey)
  ```
- [x] **Encoding & Length Verification:**
  - RFC 4648 Base32 encoded + grouped in 8-char blocks + 4-byte CRC32 hex:
    `hermes:v2-<base32_blocks>-<crc32_hex>`
  - Exactly 194 characters grouped, safely fulfilling the $\le 200$ character constraint.
- [x] **Two-Way Invite Flow & Out-of-Band Fingerprint Verification:**
  - Implemented `bundle_commitment_fingerprint` and `HermesIdentityBundle::short_verification_code` producing a human-verifiable 6-digit code (`XXX-XXX`) for out-of-band verification.
- [x] **Backward Compatibility & Strict Version Rejection:**
  - `parse_hermes_id` seamlessly parses bare `.onion`, legacy v1 IDs (1), and v2 IDs (2), while strictly rejecting unsupported versions (> 2).

---

## ⚡ P2: Standout Differentiators & Advanced Tor Hardening (Sprint 3)

### P2.1 Canonical 97-Byte Hermes ID & Legacy Purge
- [x] **Purge Legacy v1 Baggage:**
  - Removed legacy v1 variable-length packing (embedding raw multi-hundred-byte PGP public keys).
  - Standardized the single canonical Hermes ID prefix: `hermes:<base32_blocks>-<crc32_hex>`.
  - Maintained bare `.onion` address fallback for direct CLI/developer testing.
- [x] **Tauri & UI Integration:**
  - Updated `format_hermes_id` in `pgp-ui/src-tauri/src/lib.rs` and `aura/src/hermes_id.rs` (`format_hermes_id_from_hex`) to emit the canonical 97-byte ID (Onion Ed25519 PubKey + Client-Auth PubKey + Bundle Commitment).
  - Pasting a Hermes ID automatically sets up the peer's onion address, client authorization key, and displays the 6-digit verification code (`XXX-XXX`).

### P2.2 Tor v3 Client Authorization (`restricted_discovery`)
- [x] **Spike: Verify Arti `restricted_discovery` Support:**
  - Create test verification `aura/examples/client_auth_spike.rs` testing `tor-hsservice` APIs for client authorization (stabilized in Arti 1.7.0).
  - **Pass criteria:** Authorized client key decrypts descriptor and connects; unauthorized client cannot decrypt descriptor (service appears non-existent to strangers and HSDir relays).
  - **Fallback:** Application-layer Noise handshake key drops if Arti client authorization is toggled off.

### P2.3 Ephemeral In-Memory Onion Keystores (Zero Disk Forensics)
- [x] **Vault-Backed Onion Identity Storage:**
  - Prevent plaintext onion service private keys from persisting in `arti/keystore` on the unencrypted filesystem.
  - Encrypt all long-term onion service keys inside the local Argon2id/XChaCha20-Poly1305 Vault (`AVLT` v2).
  - Inject keys into Arti's keystore in-memory only upon vault unlock (`ADD_ONION` semantics); zeroize and scrub from memory on vault lock or app shutdown.

### P2.4 Per-Contact Onion Services & Granular Circuit Isolation
- [x] **Granular Onion Service Generation:**
  - Generate a distinct onion service per contact to eliminate cross-contact correlation (Bob and Charlie see completely different onion addresses for Alice).
  - Instant contact revocation: deleting or blocking a contact immediately tears down that specific onion service without affecting other contacts.
- [x] **Strict Per-Contact Circuit Isolation:**
  - Assign a unique `arti_client::IsolationToken` to each contact.
  - Enforce `StreamPrefs::set_isolation(token)` on all outgoing streams so communication with Contact A never shares Tor guard, middle, or rendezvous circuits with Contact B.

### P2.5 514-Byte Tor Cell-Aligned `HPAD` Quantization
- [x] **Hardware-Level Packet Size Alignment:**
  - Standard Tor wire cells are fixed at 514 bytes (14B link header + 500B payload, of which 498 bytes are data).
  - Calibrate `HPAD` bucket padding in `aura/src/mesh_engine.rs` to exact multiples of 498 bytes:
    $$\text{Bucket}(n) \in \{498\text{ B}, 996\text{ B}, 1992\text{ B}, 3984\text{ B}, \dots\}$$
  - Prevents partially filled cells on the Tor link and defeats external packet-count and cell-burst traffic analysis.

### P2.6 "Murmur" Cover Traffic Engine
- [x] **Continuous Traffic-Analysis Mitigation:**
  - Implement periodic dummy frame transmission on active long-lived Noise sessions:
    - Interval: Randomized Poisson distribution (mean: 45s).
    - Payload: Genuine `HPAD` cell-aligned dummy frames (`FRAME_TYPE_COVER = 0x01`).
    - Receiver records jitter metrics and silently discards dummy payloads without disrupting conversation flow.

### P2.7 Vault-Backed Encrypted Outbound Offline Queue
- [x] **Encrypted Offline Storage:**
  - If a peer's onion service is unreachable, serialize outbound messages into `VaultQueueRecord` and persist **encrypted inside the local vault**, never in plaintext SQLite.
  - Background retry worker delivers queued messages when Tor network telemetry reports peer availability.

---

## 📊 P3: Advanced Tor Protocols, Credibility & Benchmarks (Sprint 4 - Completed)

### P3.1 Vanguards-Lite (Tor Proposal 333 / 292) Verification
- [x] **Verify `tor-guardmgr` Vanguards-Lite Configuration:**
  - Enabled `"vanguards"` feature on `arti-client` (enabling `tor-guardmgr/vanguards` and `tor-circmgr/vanguards`).
  - Confirmed `VanguardMode::Lite` (default mode 1) pins a pool of 4 Layer-2 middle guards with randomized lifetimes between 1 and 12 days.
  - Mitigates "Guard Discovery Attacks" by preventing malicious middle relays from mapping the client's home entry guard.

### P3.2 Proof-of-Work (PoW) Introduction Circuit Defense (Tor Proposal 327 / 342)
- [x] **Equi-X / HashX Proof-of-Work Integration:**
  - Enabled `"hs-pow-full"` feature on `arti-client` and `tor-hsservice`.
  - Configured `builder.enable_pow(true)` across primary and per-contact onion services in `aura/src/mesh_engine.rs`.
  - Validated configuration via `aura/examples/pow_intro_spike.rs`.
  - Protects onion services under botnet floods by requiring clients to solve dynamic memory-hard CPU puzzles before rendezvous allocation.

### P3.3 Threat Model Specification (`THREAT_MODEL.md`)
- [x] **Published Formal `THREAT_MODEL.md`:**
  - In-scope defenses: Passive ISP surveillance, malicious HSDir directory relays, rogue rendezvous points, 514B cell-count profiling, stolen laptop forensics, sender impersonation, Davis surreptitious forwarding, and introduction floods.
  - Concrete defense layering: Cell-aligned `HPAD`, `Murmur` Poisson cover traffic, `Noise_XX` ratchets, Tor `restricted_discovery`, ephemeral in-memory keystores, Vanguards-Lite, and Equi-X PoW.
  - Explicit non-claims: Compromised OS kernel with keyloggers, physical cold-boot DMA bus acquisition, and physical coercion.

### P3.4 Empirical Benchmarking Suite (`aura/benches/`)
- [x] **Criterion/Native Benchmarking Suite in `aura/benches/crypto_and_traffic_bench.rs`:**
  - Benchmark 1: 514-byte Tor cell-aligned quantization throughput.
  - Benchmark 2: `ReplayNonceCache` sliding-window insertion, lookup, and pruning under contention (50k iterations).
  - Benchmark 3: `Murmur` Poisson distribution interval sampling (200k samples).
  - Benchmark 4: Hermes ID v2 base32 grouping, commitment hashing, and 6-digit short code generation.
  - Benchmark 5: Noise static keypair generation and Sequoia OpenPGP cross-signing.
  - Benchmark 6: Calibrated Argon2id vault unlock derivation (64 MiB memory cost).

### P3.5 Performance & Reliability Investigations
- [x] **Investigation 1 (Windows Bootstrap Stall):** Published `wiki/Windows-Bootstrap-Stall-Investigation.md` isolating residential consensus download timeouts, Windows Defender socket interception, and adaptive progressive deadline patches.
- [x] **Investigation 2 (Desktop Memory Footprint):** Published `wiki/Memory-Profiling-&-Optimization.md` documenting current 165 MB working set and zero-heap stack buffer padding drain.
- [x] **Investigation 3 (Congestion Control):** Verified Tor Proposal 324 flow control settings and SO_KEEPALIVE socket keep-alives.

### P3.6 Upstream Arti Engagement
- [x] **Documented Upstream Consensus Retry Patch:** Documented adaptive retry logic in `patches/tor-dirclient/HERMES-PATCH.txt` ready for upstream Tor Project GitLab coordination.

---

## 🔬 Benchmark Comparison Matrix

| Project | Serverless? | Forward Secrecy | Metadata Defense | Cover Traffic | Client Auth | Identity Type |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Signal** | ❌ (Central AWS) | ✅ Double Ratchet + PQXDH | ⚠️ Sealed Sender | ❌ None | ❌ N/A | Phone / Username |
| **Briar** | ✅ (Tor + Mesh) | ✅ Bramble BTP Time-based | ⚠️ Tor Onion Only | ❌ None | ❌ None | 56-char Onion Key |
| **SimpleX** | ⚠️ (Relay Queues) | ✅ Double Ratchet | ✅ Unidirectional Queues | ❌ None | ❌ N/A | Zero Persistent IDs |
| **Cwtch** | ✅ (Tor Onion) | ⚠️ P2P / Ephemeral | ⚠️ Tor Onion Only | ❌ None | ❌ None | Onion Address + Profile |
| **Hermes (Target)** | **✅ (Pure Tor)** | **✅ Noise_XX (`snow`)** | **✅ 514B Tor Cell `HPAD`** | **✅ Murmur Engine** | **✅ Tor `restricted_discovery`** | **Canonical 97B Hermes ID** |
