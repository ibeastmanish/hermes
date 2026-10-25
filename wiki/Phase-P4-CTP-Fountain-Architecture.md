# Phase P4: Chunked Transfer Protocol (CTP) & Multi-Circuit Fountain Architecture

**Target Subsystem:** `aura::transfer`  
**Protocol Version:** Hermes CTP v1  
**Architecture Date:** October 2026  
**Status:** Milestone 1 Complete (Unified Trait, Signed Manifest, Standard Engine & Cell Alignment)

---

## 1. Overview & Architectural Motivation

In peer-to-peer anonymous messaging over **Tor v3 Onion Services**, standard monolithic TCP stream transmission fails when transmitting large payloads (compressed archives, raw documents, high-resolution media) due to:
1. **Tor Stream Flow Control Windows (`STREAMWINDOW`):** Initial stream package window is capped at 500 cells ($500 \times 498\text{ B} \approx 249\text{ KiB}$). If unbuffered data is blasted across a 6-hop rendezvous circuit without application-level pacing, sender socket queues choke while waiting for `RELAY_SENDME` cells.
2. **Circuit Drops & High Jitter:** Intermediate onion relays dynamically renegotiate or tear down circuits. A single dropped cell destroys an unchunked TCP stream, forcing a 100% retransmission penalty.

The **Aura Transfer Engine** (`aura::transfer`) resolves this by establishing a modular, multi-tier transfer architecture built upon deterministic framing, pre-allocated disk sinks, and cryptographic manifest verification.

---

## 2. The 3-Mode Architecture

```mermaid
flowchart TD
    subgraph TransferEngine_Trait ["Unified Trait: TransferEngine"]
        Std["StandardEngine (Milestone 1 - Active)"]
        Tur["TurboEngine (Milestone 2 - Planned)"]
        Fou["FountainEngine (Milestone 2 - Planned)"]
    end

    Std -->|Single Circuit| S1["Sequential 64 KiB Chunks<br/>Stop-and-Wait ACKs<br/>0% Data Overhead"]
    Tur -->|2-3 Parallel Circuits| S2["Parallel Work-Stealing Chunks<br/>Bao-tree Slice Verification<br/>2-3x Speedup"]
    Fou -->|2-4 Parallel Circuits| S3["RaptorQ Rateless Fountain<br/>4-Cell Aligned Symbols (T=1960)<br/>Zero Tail Latency"]
```

| Transfer Mode | Circuit Topology | Protocol Primitive | Overhead | Primary Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **`Standard`** *(Active)* | Single Circuit | 64 KiB Chunks + Stop-and-Wait ACKs | **0% surplus** | High-security, minimal-metadata text, audio clips, and documents. |
| **`Turbo`** *(Planned)* | 2–3 Parallel Circuits | Parallel Work-Stealing Chunks | **~0% surplus** | High-throughput transfers over clean Tor circuits (2–3× speedup). |
| **`Fountain`** *(Planned)* | 2–4 Parallel Circuits | RaptorQ Rateless Symbols (RFC 6330) | **~3–8% surplus** | Unstable, flaky, or actively censored circuits; zero tail latency. |

---

## 3. Wire Protocol & Cell Alignment

### 3.1 4-Cell Aligned Fountain Frame ($T = 1960\text{ Bytes}$)
Tor relay cells provide **498 bytes** of payload space per 514-byte wire cell. CTP frames are geometrically calibrated to fill exact Tor cell multiples without trailing runt cells:

```
+---------------------------------------------------------------------------------------------------------+
|                                4-CELL ALIGNED RAPTORQ WIRE FRAME (1992 B)                               |
+---------------------------------------------------------------------------------------------------------+
| Type: 1B | TransferID: 8B | SBN: 1B | ESI: 3B | Symbol Payload T: 1960B | AEAD Tag: 16B | (Padding: 3B) |
+---------------------------------------------------------------------------------------------------------+
|   Tor Cell 1 (498 B)   |   Tor Cell 2 (498 B)   |   Tor Cell 3 (498 B)   |      Tor Cell 4 (498 B)      |
+---------------------------------------------------------------------------------------------------------+
```

### 3.2 Standard 64 KiB Chunk Frame Format (`HCTP`)
Standard mode transmits 64 KiB frames ($65,536\text{ bytes}$), translating to exactly 132 Tor cells ($132 \ll 500$). This stays comfortably within Tor's 500-cell stream window and triggers smooth `RELAY_SENDME` refills:

```
OFFSET (BYTES)  FIELD NAME       TYPE        DESCRIPTION
00 – 03         MAGIC            [u8; 4]     Protocol identifier: 0x48435450 ("HCTP")
04              FRAME_TYPE       u8          0x20 (FRAME_TYPE_DATA_CHUNK)
05 – 12         TRANSFER_ID      [u8; 8]     Unique 64-bit cryptographic transfer identifier
13 – 16         CHUNK_INDEX      u32 BE      Zero-based index of current chunk (0 <= i < N)
17 – 20         TOTAL_CHUNKS     u32 BE      Total count of chunks N
21 – 24         CHUNK_LEN        u32 BE      Length of chunk data slice (<= 65,536)
25 – 56         CHUNK_DIGEST     [u8; 32]    SHA3-256 integrity hash of chunk body
57 – EOF        CHUNK_DATA       [u8; len]   Data payload slice
```

---

## 4. Cryptographic Manifest (`HCMF`) & Verification

Before transmitting payload bytes, the sender generates and cryptographically signs a `TransferManifest`:

```rust
pub struct TransferManifest {
    pub transfer_id: [u8; 8],
    pub filename: String,
    pub file_len: u64,
    pub mime_type: String,
    pub mode: TransferMode,
    pub root_hash: [u8; 32],
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub chunk_hashes: Vec<[u8; 32]>,
    pub max_circuits: u8,
    pub sender_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}
```

### Verification Pipeline:
1. **Preimage Commitment:** The sender computes an unforgeable preimage covering transfer parameters and all chunk hashes.
2. **OpenPGP Detached Signature:** Signed with the sender's unlocked private key.
3. **Pre-Allocation & Path Traversal Shielding:** 
   * Filenames are sanitized via `sanitize_filename()` to neutralize path traversal (`../../`).
   * The destination disk file is created as `<target_dir>/<transfer_id>.tmp` and pre-allocated with `file.set_len(file_len)` to guarantee storage space and prevent file fragmentation.
4. **Chunk Invariant Verification:** Every chunk received is checked against `manifest.chunk_hashes[i]`. Corrupted chunks are immediately rejected, and a `FRAME_TYPE_CHUNK_NEED` frame is returned.
5. **Atomic Commit:** Once all chunks are written, the receiver recalculates the root digest of the completed file. If `computed_root == manifest.root_hash`, the temporary file is atomically renamed to `<target_dir>/<filename>`.

---

## 5. Security & Defensive Invariants

* **Bounded Memory Footprint:** The receiver streams chunks directly into pre-allocated disk offsets (`file.seek(offset)`). Peak volatile RAM is capped at a single chunk buffer ($64\text{ KiB}$).
* **Fail-Closed on Tampering:** Any signature failure, chunk digest mismatch, or whole-file root mismatch immediately deletes the `.tmp` staging file, ensuring unauthenticated or corrupted bytes never linger on disk.
* **Stop-and-Wait Backpressure:** The sender transmits Chunk $i$ and halts until `FRAME_TYPE_CHUNK_ACK(transfer_id, i)` is returned, completely eliminating stream buffer overflows and circuit queue collapse.
