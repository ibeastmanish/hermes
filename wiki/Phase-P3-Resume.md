# Phase P3 (Sprint 4) Resume & Context Handoff Guide

This document captures the exact engineering context, completed milestones, architectural decisions, and next steps for **Hermes & Aura**. 

> **How to use this in a new chat session:** Copy the prompt block at the bottom of this file and paste it directly into your new assistant chat. The assistant will immediately understand the architecture, code state, and exact tasks to begin.

---

## 📍 1. Current Project State

- **Repository:** `pgp-software` (Hermes Desktop Client + Aura Privacy Engine)
- **Competitive Lane:** Serverless, Zero-Account, Tor-Native P2P Messaging & Encrypted Vault with Built-in Pluggable Transports, Tor Client Authorization, and Traffic-Analysis Resistance. (Rivals: **Cwtch, Briar, SimpleX Chat, Ricochet-Refresh**).
- **Sprint 1 (P0) Status:** ✅ **Completed & Audited (107/107 Tests Passing)**.
- **Sprint 2 (P1) Status:** ✅ **Completed & Audited (37/37 Unit & Stream Handshake Tests Passing)**.
- **Sprint 3 (P2) Status:** ✅ **Completed & Audited (121/121 Unit & Integration Tests Passing)**.
- **Sprint 4 (P3) Status:** 🟡 **Next Up (Ready to Execute)**.

---

## 🛡️ 2. What Was Completed in Sprint 3 (Phase P2)

All changes are implemented and tested in the production engine in `aura/src/`:

1. **P2.1: Canonical 97-Byte Hermes ID Default & Legacy Purge (`aura/src/hermes_id.rs`):**
   - Standardized single canonical default `hermes:<base32_blocks>-<crc32_hex>`.
   - Purged legacy variable-length embedded raw PGP key formats.
   - Preserved bare `.onion` fallback for development.

2. **P2.2: Tor v3 Client Authorization (`restricted_discovery`) (`aura/src/mesh_engine.rs` & `aura/examples/client_auth_spike.rs`):**
   - Enabled `restricted-discovery` feature in `tor-hsservice`.
   - Verified via `aura/examples/client_auth_spike.rs`: authorized client keys decrypt descriptors; unauthorized clients are rejected at descriptor fetch.
   - Built application-layer Noise handshake signature fallback validation.

3. **P2.3: Ephemeral In-Memory Onion Keystores (`aura/src/mesh_engine.rs`):**
   - Added `export_onion_service_key_for_vault`, `inject_onion_service_key_from_vault`, and `purge_plaintext_onion_keystores`.
   - Onion keys are injected on vault unlock with strict owner-only permissions and purged/zeroized on lock/shutdown, leaving zero unencrypted key residue on disk.

4. **P2.4: Per-Contact Onion Services & Granular Circuit Isolation (`aura/src/mesh_engine.rs`):**
   - `start_contact_onion_service`: Launches distinct, dedicated onion services per contact with optional client auth, preventing cross-contact correlation.
   - `revoke_contact_onion_service`: Instant contact revocation that drops the onion service without affecting other contacts.
   - `get_or_create_isolation_token` & `send_direct_message_isolated`: Enforces `StreamPrefs::set_isolation(token)` on outgoing streams so contacts never share Tor guard, middle, or rendezvous circuits.

5. **P2.5: 514-Byte Tor Cell-Aligned `HPAD` Quantization (`aura/src/mesh_engine.rs`):**
   - Calibrated `calculate_padded_size` to exact multiples of 498 bytes (`TOR_CELL_DATA_LEN = 498`).
   - Standardized buckets: $\{498\text{ B}, 996\text{ B}, 1992\text{ B}, 3984\text{ B}, 7968\text{ B}, 15936\text{ B}, 31872\text{ B}, 63744\text{ B}, \dots\}$.
   - Eliminates partially filled cells on the Tor link and defeats wire packet-count/cell-burst analysis.

6. **P2.6: "Murmur" Cover Traffic Engine (`aura/src/session.rs`):**
   - Implemented `MurmurConfig`, `MurmurMetrics`, and `MurmurEngine`.
   - Autonomous Poisson inter-arrival interval sampling: $T = -\mu \ln(U)$ with mean 45s, clamped to $[15\text{ s}, 90\text{ s}]$.
   - Generates genuine 514B cell-aligned dummy frames (`FRAME_TYPE_COVER = 0x01`).
   - `handle_incoming_frame`: Updates jitter metrics and transparently discards dummy frames without disrupting chat.

7. **P2.7: Vault-Backed Encrypted Outbound Offline Queue (`aura/src/offline_queue.rs`):**
   - Implemented `VaultQueueRecord` and `OfflineMessageQueue`.
   - Encrypted with Argon2id + XChaCha20-Poly1305 with bound AAD header (`AVQ2`).
   - Progressive exponential backoff (15s, 30s, 60s, 120s, 300s, 600s, up to 1800s).
   - Atomic file commit via `.queue-tmp`.

---

## 🎯 3. What Needs to be Built in Sprint 4 (Phase P3)

Refer to [`task.md`](file:///c:/Users/yajath%20krushna/pgp-software/task.md) for full task specifications:

### Task P3.1: Vanguards-Lite (Tor Proposal 333 / 292) Verification
- Verify that `tor-guardmgr` pins Layer-2 middle guards to mitigate guard discovery attacks.

### Task P3.2: Proof-of-Work (PoW) Introduction Circuit Defense (Tor Proposal 327 / 342)
- Evaluate and configure Equi-X / HashX asymmetric PoW defenses for onion services.

### Task P3.3: Threat Model Specification (`THREAT_MODEL.md`)
- Formalize in-scope vs out-of-scope adversary models, attack trees, and defense boundaries.

### Task P3.4: Empirical Benchmarking Suite (`aura/benches/`)
- Set up Criterion benchmarks for bootstrap RTT, cell alignment throughput, and vault unlock derivation.

### Task P3.5: Performance & Reliability Investigations
- Investigate Windows residential consensus bootstrap timeouts and Tauri webview memory reduction.

---

## 📋 4. Copy-Paste Prompt to Resume in Any New Chat

```text
We are developing the Aura Privacy Engine for Hermes (pgp-software repo).
Sprint 1 (P0: Security fixes), Sprint 2 (P1: Noise_XX PFS & 97B Hermes ID), and Sprint 3 (P2: Tor Client Auth, In-Memory Keystores, Per-Contact Onion & Circuit Isolation, 514B Cell-Aligned HPAD, Murmur Cover Traffic, and Vault Outbound Queue) are completely implemented and audited with 121/121 passing tests.

Please review task.md and wiki/Phase-P3-Resume.md, and proceed directly with Phase P3 (Sprint 4: Vanguards-Lite, Proof-of-Work Intro Defense, THREAT_MODEL.md, aura/benches/, and Windows bootstrap investigations).
Remember:
- Do NOT deploy large subagent swarms; execute the implementation directly.
- Do NOT commit or push any test files in aura/tests/ (keep git clean).
- Maintain documentation integrity and high cryptographic rigor.
```
