# Phase P2 (Sprint 3) Resume & Context Handoff Guide

This document captures the exact engineering context, completed milestones, architectural decisions, and next steps for **Hermes & Aura**. 

> **How to use this in a new chat session:** Copy the prompt block at the bottom of this file and paste it directly into your new assistant chat. The assistant will immediately understand the architecture, code state, and exact tasks to begin.

---

## 📍 1. Current Project State

- **Repository:** `pgp-software` (Hermes Desktop Client + Aura Privacy Engine)
- **Competitive Lane:** Serverless, Zero-Account, Tor-Native P2P Messaging & Encrypted Vault with Built-in Pluggable Transports, Tor Client Authorization, and Traffic-Analysis Resistance. (Rivals: **Cwtch, Briar, SimpleX Chat, Ricochet-Refresh**).
- **Sprint 1 (P0) Status:** ✅ **Completed & Audited (107/107 Tests Passing)**.
- **Sprint 2 (P1) Status:** ✅ **Completed & Audited (All Unit & Stream Handshake Tests Passing)**.
- **Sprint 3 (P2) Status:** 🟡 **Next Up (Ready to Execute)**.

---

## 🛡️ 2. What Was Completed in Sprint 2 (Phase P1)

All changes are implemented in the production engine in `aura/src/`:

1. **Hermes ID v2 (97 Bytes) & Commitment (`aura/src/hermes_id.rs`):**
   - Implemented binary layout: `version (0x02) || onion_pubkey (32B) || client_auth_pubkey (32B) || bundle_commitment (32B) = 97 Bytes`.
   - `bundle_commitment`: `SHA3-256("hermes-id-v2" || pgp_fp || noise_static_pub || client_auth_pub)`.
   - `format_hermes_id_v2`: Emits `hermes:v2-<base32_blocks>-<crc32_hex>` (194 characters grouped, safely $\le 200$).
   - `bundle_commitment_fingerprint` & `HermesIdentityBundle::short_verification_code`: Generates 6-digit verification codes (`XXX-XXX`) for out-of-band verification.
   - `parse_hermes_id`: Full backward-compatibility supporting legacy v1 IDs (version 1), compact v2 IDs (version 2), bare `.onion` fallbacks, and strictly rejecting unsupported versions (> 2).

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

### Task P2.1: Tor v3 Client Authorization Spike & Implementation
- Verify Arti `tor-hsservice` APIs for `restricted_discovery` (authorized client key connects; unauthorized client cannot locate/connect).
- Fallback: Application-layer static key drops in Noise handshake if Arti client auth is not yet stabilized in embedded mode.
- Generate per-contact onion services to prevent cross-contact presence tracking.

### Task P2.2: "Murmur" Cover Traffic Engine
- Implement randomized dummy frame transmission on active long-lived Noise sessions:
  - Interval: Poisson distribution (mean: 45s).
  - Payload: Genuine `HPAD` quantized dummy frames (`FRAME_TYPE_COVER = 0x01`).
  - Receiver records jitter metrics and silently discards dummy payloads without disrupting conversation flow.

### Task P2.3: Per-Contact Circuit Isolation in Arti
- Use `arti_client::IsolationToken` with `StreamPrefs::set_isolation`:
  ```rust
  let mut prefs = StreamPrefs::new();
  prefs.set_isolation(contact_isolation_token);
  let stream = client.connect_with_prefs((onion, 80), &prefs).await?;
  ```
- Ensures communication with Contact A never shares Tor guard, middle, or rendezvous circuits with Contact B.

### Task P2.4: Vault-Backed Outbound Offline Queue
- When peer onion service is offline/unreachable, serialize outbound messages into `VaultQueueRecord` and persist **encrypted inside the local vault**, never in plaintext SQLite.
- Background retry worker delivers queued messages when the peer comes back online.

---

## 📋 4. Copy-Paste Prompt to Resume in Any New Chat

```text
We are developing the Aura Privacy Engine for Hermes (pgp-software repo).
Sprint 1 (P0: Sender auth, Stream DoS mitigations, Vault AAD & migration) and Sprint 2 (P1: Noise_XX PFS, 97-byte Hermes ID v2, long-lived framed sessions) are completely implemented, audited, and tested with 37/37 passing tests.

Please review task.md and wiki/Phase-P2-Resume.md, and proceed directly with Phase P2 (Sprint 3: Tor Client Auth Spike, Murmur Cover Traffic Engine, Per-Contact Circuit Isolation, and Vault-Backed Offline Queue).
Remember:
- Do NOT deploy large subagent swarms; execute the implementation directly.
- Do NOT commit or push any test files in aura/tests/ (keep git clean).
- Maintain documentation integrity and high cryptographic rigor.
```
