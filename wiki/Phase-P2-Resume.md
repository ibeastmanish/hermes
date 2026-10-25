# Phase P2 (Sprint 3) Resume & Context Handoff Guide

This document captures the exact engineering context, completed milestones, architectural decisions, and next steps for **Hermes & Aura**. 

> **How to use this in a new chat session:** Copy the prompt block at the bottom of this file and paste it directly into your new assistant chat. The assistant will immediately understand the architecture, code state, and exact tasks to begin.

---

## 📍 1. Current Project State

- **Repository:** `pgp-software` (Hermes Desktop Client + Aura Privacy Engine)
- **Competitive Lane:** Serverless, Zero-Account, Tor-Native P2P Messaging & Encrypted Vault with Built-in Pluggable Transports, Tor Client Authorization, and Traffic-Analysis Resistance. (Rivals: **Cwtch, Briar, SimpleX Chat, Ricochet-Refresh**).
- **Sprint 1 (P0) Status:** ✅ **Completed & Audited (107/107 Tests Passing)**.
- **Sprint 2 (P1) Status:** ✅ **Completed & Audited (37/37 Unit & Stream Handshake Tests Passing)**.
- **Sprint 3 (P2) Status:** ✅ **Completed & Audited (121/121 Tests Passing)**. See [Phase-P3-Resume.md](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Phase-P3-Resume.md) for Sprint 4.

---

## 🛡️ 2. What Was Completed in Sprint 2 (Phase P1)

All changes are implemented in the production engine in `aura/src/`:

1. **97-Byte Hermes ID v2 Specification (`aura/src/hermes_id.rs`):**
   - Implemented binary layout: `version (0x02) || onion_pubkey (32B) || client_auth_pubkey (32B) || bundle_commitment (32B) = 97 Bytes`.
   - `bundle_commitment`: `SHA3-256("hermes-id-v2" || pgp_fp || noise_static_pub || client_auth_pub)`.
   - `format_hermes_id_v2`: Emits `hermes:v2-<base32_blocks>-<crc32_hex>` (194 characters grouped, safely $\le 200$).
   - `bundle_commitment_fingerprint` & `HermesIdentityBundle::short_verification_code`: Generates 6-digit verification codes (`XXX-XXX`) for out-of-band verification.
   - `parse_hermes_id`: Supports bare `.onion` fallbacks, legacy v1 IDs (version 1), and v2 compact IDs (version 2), while strictly rejecting unsupported versions (> 2).

2. **Noise Protocol Session Layer (`aura/src/session.rs`):**
   - Configured `Noise_XX_25519_ChaChaPoly_BLAKE2s` via `snow = "0.9"` for mutual authentication and forward secrecy.
   - Cross-layer authentication: Static Curve25519 Noise public keys are signed by the sender's Sequoia OpenPGP identity key and validated against verified contacts.
   - `NoiseInitiator` and `NoiseResponder` state machines enforce signature validity and transition into `EstablishedSession`.
   - `NoiseStaticKeypair` implements automatic zeroization on drop (`Zeroize`, `ZeroizeOnDrop`).

3. **Long-Lived Stream Framing & Asynchronous Handshake (`aura/src/session.rs`):**
   - Implemented `handshake_as_initiator` and `handshake_as_responder` running the 3-way handshake over any `AsyncRead + AsyncWrite` stream.
   - Frame protocol `HNFR`: `Magic(4B) + FrameType(1B) + EncLen(4B LE) + PaddedSize(4B LE) + Ciphertext + Padding`.
   - Supports `FRAME_TYPE_DATA` (0x00) and `FRAME_TYPE_COVER` (0x01) for Murmur cover traffic.
   - Enforces 30s chunk idle timeouts, size-scaled deadlines, and zero-heap padding draining.
   - Verified via in-memory stream unit test `test_async_stream_handshake_and_bidirectional_frames`.

---

## 🎯 3. What Needs to be Built in Sprint 3 (Phase P2)

Refer to [`task.md`](file:///c:/Users/yajath%20krushna/pgp-software/task.md) for full task specifications:

### Task P2.1: Canonical 97-Byte Hermes ID Default & Legacy Purge
- Purge legacy v1 variable-length packing (raw multi-hundred-byte PGP key).
- Make the 97-byte layout the single canonical default: `hermes:<base32_blocks>-<crc32_hex>`.
- Wire into `pgp-ui` so clicking "Copy Hermes ID" generates this compact, QR-friendly format.

### Task P2.2: Tor v3 Client Authorization Spike & Implementation (`restricted_discovery`)
- Verify Arti `tor-hsservice` APIs for `restricted_discovery` (stabilized in Arti 1.7.0).
- Encrypt descriptors with peer client-auth keys: unauthorized clients cannot decrypt descriptors or discover the service at HSDir relays.

### Task P2.3: Ephemeral In-Memory Onion Keystores (Zero Disk Forensics)
- Encrypt onion service keys inside the local Argon2id/XChaCha20-Poly1305 Vault (`AVLT` v2).
- Inject keys into Arti in-memory only on vault unlock (`ADD_ONION` semantics); purge on lock/exit to guarantee zero disk residue.

### Task P2.4: Per-Contact Onion Services & Granular Circuit Isolation
- Generate distinct onion service per contact to eliminate cross-contact correlation.
- Instant contact revocation: deleting a contact tears down that specific onion service.
- Strict stream isolation: assign unique `arti_client::IsolationToken` per contact with `StreamPrefs::set_isolation(token)` so circuits are never shared.

### Task P2.5: 514-Byte Tor Cell-Aligned `HPAD` Quantization
- Standard Tor wire cells carry 498 bytes of payload inside 514-byte cells.
- Calibrate `HPAD` bucket padding to exact multiples of 498 bytes ($498\text{ B}, 996\text{ B}, 1992\text{ B}, \dots$) to eliminate partial cell padding waste and defeat wire cell-count analysis.

### Task P2.6: "Murmur" Cover Traffic Engine
- Continuous Poisson-distributed dummy frame transmission (`FRAME_TYPE_COVER = 0x01`, mean: 45s) over long-lived Noise sessions.
- Receiver records jitter metrics and silently discards dummy payloads.

### Task P2.7: Vault-Backed Outbound Offline Queue
- Serialize undeliverable messages into `VaultQueueRecord` encrypted in the local vault.
- Background worker automatically flushes queue upon Tor reachability.

---

## 📋 4. Copy-Paste Prompt to Resume in Any New Chat

```text
We are developing the Aura Privacy Engine for Hermes (pgp-software repo).
Sprint 1 (P0: Sender auth, Stream DoS mitigations, Vault AAD & migration) and Sprint 2 (P1: Noise_XX PFS, 97-byte Hermes ID v2, long-lived framed sessions) are completely implemented, audited, and tested with 37/37 passing tests.

Please review task.md and wiki/Phase-P2-Resume.md, and proceed directly with Phase P2 (Sprint 3: Canonical 97B Hermes ID default, Tor Client Auth restricted_discovery, In-Memory Ephemeral Keystores, Per-Contact Onion & Circuit Isolation, 514B Cell-Aligned HPAD, Murmur Cover Traffic Engine, and Vault Outbound Queue).
Remember:
- Do NOT deploy large subagent swarms; execute the implementation directly.
- Do NOT commit or push any test files in aura/tests/ (keep git clean).
- Maintain documentation integrity and high cryptographic rigor.
```
