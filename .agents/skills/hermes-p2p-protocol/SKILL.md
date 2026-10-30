---
name: hermes-p2p-protocol
description: >-
  Use this skill when developing, debugging, or extending Hermes peer-to-peer connection handshakes,
  Aura binary envelope framing, disappearing message synchronization, and chunked file transfer over Tor.
---

# Hermes P2P Protocol & File Transfer Guide

## Core Architecture
- **Transport**: Tor Onion Services (v3) managed by Aura Rust engine (`aura/`).
- **Framing**: Binary header (`HERM` magic bytes, session ID, payload length).
- **Crypto**: Sequoia PGP / CNG (Windows MSVC) with Ed25519 / Curve25519.
- **Frontend**: Tauri 2 + Vite + React (`pgp-ui`).

## Handshake State Machine
1. **User A (Initiator)**:
   - User inputs User B's Hermes ID (`<onion_pubkey_hash>`).
   - Sends `connect_request` containing User A's public key & display nickname.
   - State: `connecting` / "Waiting for peer to accept...".
2. **User B (Receiver)**:
   - Receives connection prompt modal.
   - On click "Connect" / "Accept", saves User A to contacts and sends `connect_accepted` with User B's public key.
   - State: `connected`.
3. **User A (Acknowledgment)**:
   - Receives `connect_accepted`, unwraps binary envelope, saves User B to contacts.
   - State unlocks chat box -> `connected`.

## File Upload Protocol Roadmap
- **Preparation**: Read file via Tauri filesystem/dialog plugin in 64 KB slices.
- **Transfer Header**: Send `file_transfer_init` (file name, mime type, total bytes, total chunks, sha256).
- **Chunk Stream**: Send `file_chunk` (transfer_id, chunk_index, payload_base64, chunk_hash).
- **Receipt & Reassembly**: Receiver tracks received bitmap; writes chunks to temporary file; verifies SHA-256; notifies UI.
