# Hermes P2P Architecture & Security Invariants

All agents operating in this repository must adhere to the following architectural invariants:

## 1. Dual-Layer Message Unwrapping (Aura Envelope + PGP Payload)
- Aura engine frames traffic with a binary envelope (`HERM` header, 32-byte session tokens, length prefix).
- The frontend (`pgp-ui`) and backend must never pass raw incoming transport buffers directly to `JSON.parse()`.
- Incoming payloads must always pass through binary envelope unwrapping (`extractEnvelopePayload`) to extract the inner ASCII armored PGP message or raw JSON before parsing.

## 2. P2P Handshake & Mutual Contact Invariant
- Connection handshakes use direct PGP encrypted payloads containing the initiator's public key (`connect_request`).
- When User B accepts, User B returns a direct PGP encrypted `connect_accepted` payload containing User B's public key.
- **Both User A and User B must persist the peer into `hermes_contacts`** upon handshake completion so subsequent encrypted messages, file chunks, and presence pings can be authenticated without state deadlocks.

## 3. Disappearing Messages Lifecycle
- Disappearing message timers (`timer_seconds`) are attached to message payloads per-message.
- Receivers must honor the sender's timer countdown starting upon decrypt/render.
- Expired messages must be purged from local IndexedDB / state without broadcasting cancellation receipts.

## 4. Chunked File Upload & Transfer Pipeline
- Files must be chunked (e.g., 64 KB chunks) with SHA-256 integrity verification per chunk and for the whole file.
- Large binary files must never be embedded directly into standard ephemeral chat messages; they must use the dedicated Aura transfer stream (`aura/src/transfer.rs`) or chunked PGP file envelopes.
