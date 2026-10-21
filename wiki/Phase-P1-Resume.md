# Phase P1 (Sprint 2) Resume & Context Handoff Guide

This document captures the exact engineering context, completed milestones, architectural decisions, and next steps for **Hermes & Aura**. 

> **How to use this in a new chat session:** Copy the prompt block at the bottom of this file and paste it directly into your new assistant chat. The assistant will immediately understand the architecture, code state, and exact tasks to begin.

---

## 📍 1. Current Project State

- **Repository:** `pgp-software` (Hermes Desktop Client + Aura Privacy Engine)
- **Competitive Lane:** Serverless, Zero-Account, Tor-Native P2P Messaging & Encrypted Vault with Built-in Pluggable Transports, Tor Client Authorization, and Traffic-Analysis Resistance. (Rivals: **Cwtch, Briar, SimpleX Chat, Ricochet-Refresh**).
- **Sprint 1 (P0) Status:** ✅ **Completed & Audited (107/107 Tests Passing)**.
- **Sprint 2 (P1) Status:** 🟡 **Next Up (Ready to Execute)**.

---

## 🛡️ 2. What Was Completed in Sprint 1 (P0)

All changes are committed to the core production codebase in `aura/src/`:

1. **Sender Authentication (`aura/src/lib.rs`):**
   - Implemented `pack_authenticated_message`: canonical 60-byte binary envelope `[Recipient Fingerprint (32B) || Timestamp (8B u64 BE) || Nonce (16B) || Payload Len (4B u32 BE) || Payload]` signed with a detached OpenPGP signature and encrypted to the recipient.
   - Implemented `unpack_authenticated_message`: verifies recipient fingerprint matching (defeats message forwarding attacks), validates timestamp within 300s freshness window (defeats replay attacks), and strictly drops unverified senders.
2. **Stream DoS & Pre-allocation Hardening (`aura/src/mesh_engine.rs`):**
   - 32-permit concurrency semaphore (`stream_semaphore`) in `TorMeshNode` using non-blocking `try_acquire_owned()` to drop excess streams without thread stalls.
   - Replaced the 10 MB pre-allocation vector with bounded 8 KiB chunked reads bounded by `MAX_CHAT_MESSAGE_BYTES = 256 KiB`.
   - Dual-tier timeout: 30-second chunk idle timeout (`CHUNK_READ_TIMEOUT`) and dynamic overall deadline `30s + (payload_len / 50_000s)`.
   - Strict `HPAD` magic bytes frame validation (`PADDING_MAGIC = *b"HPAD"`); legacy unpadded fallback completely excised.
3. **Authenticated Vault Hardening & Safe Migration (`aura/src/lib.rs`):**
   - 60-byte unencrypted header layout (`AVLT` magic, v2, flags, `m_cost=65536` [64 MiB], `t_cost=3`, `p_cost=1`, salt, nonce).
   - Entire header authenticated as Authenticated Associated Data (AAD) in `XChaCha20Poly1305`.
   - Memory cost bounded ($64\text{ MiB} \le \text{m\_cost} \le 1\text{ GiB}$) before derivation.
   - 7-step atomic legacy v1 migration with `<path>.bak` safety until read-back verification succeeds.
4. **Memory Safety & Terminology Alignment:**
   - `MaskedMemory::unmask()` returns `Zeroizing<Vec<u8>>` to scrub plaintexts from heap memory on drop.
   - Purged all occurrences of "zero-knowledge" marketing terms across code and docs; classified accurately as in-memory XOR obfuscation.

---

## 🎯 3. What Needs to be Built in Sprint 2 (Phase P1)

Refer to [`task.md`](file:///c:/Users/yajath%20krushna/pgp-software/task.md) for full task trees:

### Task P1.1: Noise Protocol Session Layer (`snow` crate)
- **Objective:** Add session-level Perfect Forward Secrecy (PFS). Currently, messages use OpenPGP transport encryption; if long-term keys are compromised, historical messages could be decrypted.
- **Protocol:** `Noise_XX_25519_ChaChaPoly_BLAKE2s` via standard `snow = "0.9"` (skip `ring-accelerated` since ring lacks BLAKE2s).
- **Authentication:** The static Noise public key **must be signed by the sender's long-term PGP identity key** and verified during the handshake.
- **Session Architecture:** Shift from tearing down Tor streams per message to maintaining **long-lived per-contact sessions**.

### Task P1.2: 97-Byte Hermes ID v2
- **Binary Layout:** `Version (1B: 0x02) || Onion Ed25519 PubKey (32B) || Tor Client-Auth PubKey (32B) || Key Bundle Commitment (32B) = 97 Bytes`.
- **Commitment Definition:** `bundle_commitment = SHA3-256("hermes-id-v2" || pgp_fingerprint || noise_static_pubkey || client_auth_pubkey)`.
- **Encoding:** Base32 grouped with hyphens (`hermes:v2-...-<crc32_hex>`). Total length: $\approx 190$ characters ($\le 200$ chars grouped).
- **Two-Way Invite Flow:** Both peers exchange IDs out-of-band via QR code with short fingerprint comparison.
- **Backward Compatibility:** `parse_hermes_id` accepts legacy v1 IDs in read-only mode so existing saved contacts do not break.

---

## 📋 4. Copy-Paste Prompt to Resume in Any New Chat

```markdown
I am resuming development on Hermes & the Aura Privacy Engine in this workspace: c:\Users\yajath krushna\pgp-software.

Current status:
- Sprint 1 (P0) is COMPLETE and audited:
  * Sender authentication (sign-then-encrypt, anti-replay, anti-forwarding) implemented in aura/src/lib.rs.
  * Stream DoS protection (32-permit semaphore, 8 KiB bounded reads, dual-tier timeouts, strict HPAD) implemented in aura/src/mesh_engine.rs.
  * Hardened AVLT vault with 64 MiB Argon2id and AAD binding + legacy migration implemented in aura/src/lib.rs.
  * MaskedMemory zeroization on drop and terminology purges complete.
- Master roadmap is tracked in `task.md` at repo root.
- We are now ready to implement Phase P1 (Sprint 2):
  1. Task P1.1: Implement the Noise Protocol session layer over Tor streams using the `snow` crate (Noise_XX_25519_ChaChaPoly_BLAKE2s with static Noise keys signed by PGP identity keys) for long-lived per-contact sessions.
  2. Task P1.2: Implement 97-Byte Hermes ID v2 (Version + Onion PubKey + ClientAuth PubKey + Key Bundle Commitment <= 200 chars grouped) and read-only legacy v1 ID compatibility.

Please read `task.md` and `wiki/Phase-P1-Resume.md` to confirm the exact specifications, and let's begin Phase P1.
```
