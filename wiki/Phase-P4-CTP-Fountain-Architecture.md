# Phase P4: Chunked Transfer Protocol (CTP) & Multi-Circuit Fountain Architecture

**Target Subsystem:** `aura::transfer`  
**Protocol Version:** Hermes CTP v1  
**Architecture Date:** October 2026  
**Status:** Milestones 1, 2 & 3 Complete (Unified Trait, Signed Manifest, Standard Engine, Parallel TurboEngine, Rateless FountainEngine, CircuitScheduler, Tauri IPC Layer, and Obsidian Horizon Frontend UI)

---

## 1. Overview & Architectural Motivation

In peer-to-peer anonymous messaging over **Tor v3 Onion Services**, standard monolithic TCP stream transmission fails when transmitting large payloads (compressed archives, raw documents, high-resolution media) due to:
1. **Tor Stream Flow Control Windows (`STREAMWINDOW`):** Initial stream package window is capped at 500 cells ($500 \times 498\text{ B} \approx 249\text{ KiB}$). If unbuffered data is blasted across a 6-hop rendezvous circuit without application-level pacing, sender socket queues choke while waiting for `RELAY_SENDME` cells.
2. **Circuit Drops & High Jitter:** Intermediate onion relays dynamically renegotiate or tear down circuits. A single dropped cell destroys an unchunked TCP stream, forcing a 100% retransmission penalty.

The **Aura Transfer Engine** (`aura::transfer`) resolves this by establishing a modular, multi-tier transfer architecture built upon deterministic framing, pre-allocated disk sinks, parallel circuit scheduling, and cryptographic manifest verification.

---

## 2. The 3-Mode Architecture

```mermaid
flowchart TD
    subgraph TransferEngine_Trait ["Unified Trait: TransferEngine"]
        Std["StandardEngine (Single Circuit)"]
        Tur["TurboEngine (2-3 Parallel Circuits)"]
        Fou["FountainEngine (2-4 Parallel Circuits)"]
    end

    Std -->|Single Circuit| S1["Sequential 64 KiB Chunks<br/>Stop-and-Wait ACKs<br/>0% Data Overhead"]
    Tur -->|Work-Stealing Queue| S2["Parallel Work-Stealing Chunks<br/>Dynamic Circuit Failover<br/>2-3x Speedup (0% Surplus)"]
    Fou -->|Rateless Symbol Stream| S3["RaptorQ-Style Fountain Symbols<br/>4-Cell Aligned (T=1960B)<br/>Zero Tail Latency (~5% Surplus)"]
```

| Transfer Mode | Circuit Topology | Protocol Primitive | Overhead | Primary Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **`Standard`** *(Active)* | Single Circuit | 64 KiB Chunks + Stop-and-Wait ACKs | **0% surplus** | High-security, minimal-metadata text, audio clips, and documents. |
| **`Turbo`** *(Active)* | 2–3 Parallel Circuits | Parallel Work-Stealing Chunks | **0% surplus** | High-throughput transfers over clean Tor circuits (2–3× speedup). |
| **`Fountain`** *(Active)* | 2–4 Parallel Circuits | Rateless Fountain Symbols (RFC 6330 style) | **~5% surplus** | Unstable, flaky, or actively censored circuits; zero tail latency. |

---

## 3. Wire Protocol & Tor Cell Alignment

### 3.1 4-Cell Aligned Fountain Frame ($T = 1960\text{ Bytes}$)
Tor relay cells provide **498 bytes** of payload space per 514-byte wire cell ($4 \times 498 = 1992\text{ bytes}$). CTP Fountain frames are geometrically calibrated to fill exact Tor cell multiples without trailing runt cells:

```
+---------------------------------------------------------------------------------------------------------+
|                                4-CELL ALIGNED FOUNTAIN WIRE FRAME (1992 B)                              |
+---------------------------------------------------------------------------------------------------------+
| Type: 1B | TransferID: 8B | SBN: 1B | ESI: 3B | Symbol Payload T: 1960B | AEAD Tag: 16B | (Padding: 3B) |
+---------------------------------------------------------------------------------------------------------+
|   Tor Cell 1 (498 B)   |   Tor Cell 2 (498 B)   |   Tor Cell 3 (498 B)   |      Tor Cell 4 (498 B)      |
+---------------------------------------------------------------------------------------------------------+
```

### 3.2 Standard 64 KiB Chunk Frame Format (`HCTP`)
Standard and Turbo modes transmit 64 KiB frames ($65,536\text{ bytes}$), translating to exactly 132 Tor cells ($132 \ll 500$). This stays comfortably within Tor's 500-cell stream window and triggers smooth `RELAY_SENDME` refills:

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

## 4. Multi-Circuit Handshake & Join Protocol

When operating in `Turbo` or `Fountain` mode across multiple parallel Tor circuits:
1. **Primary Circuit (Circuit 0):** Dispatches the signed `TransferManifest` (`FRAME_TYPE_MANIFEST`) and awaits `FRAME_TYPE_MANIFEST_ACK`.
2. **Auxiliary Circuits (Circuits 1..N):** Connect to the remote onion service via independent `IsolationToken`s and send:
   ```
   [MAGIC (4B: HCTP) || TYPE (1B: 0x12) || TRANSFER_ID (8B) || CIRCUIT_INDEX (1B) || AUTH_TAG (16B)]
   ```
3. **Session Association:** The receiver validates `AUTH_TAG` (derived from the manifest's root hash), binds the incoming stream to the transfer session, and sends `FRAME_TYPE_CIRCUIT_JOIN_ACK`.

---

## 5. CircuitScheduler & Bandwidth-Delay Product (BDP) Limits

To prevent slow or stalled circuits from buffering in-flight data and causing head-of-line blocking:
* **Per-Circuit Metrics:** Tracks smoothed RTT ($\text{SRTT}$) via exponential moving average:
  $$\text{SRTT} \leftarrow 0.8 \times \text{SRTT} + 0.2 \times \text{RTT}$$
* **In-Flight BDP Cap:** Each circuit is capped at $\text{BDP}_{\text{max}} = 64\text{ KiB}$. If in-flight bytes exceed the cap, the scheduler pauses dispatch on that circuit until acknowledgments return.
* **Failover:** If 3 consecutive timeouts occur on a circuit, the scheduler marks it degraded (`is_healthy = false`), and surviving circuits take over its workload immediately.

---

## 6. TurboEngine: Work-Stealing Parallel Pipeline

* **Atomic Work Queue:** Chunk indices $0..N-1$ are queued in a thread-safe `Arc<Mutex<VecDeque<u32>>>`.
* **Worker Tasks:** A concurrent worker task runs on each active circuit stream, popping chunk indices from the queue.
* **Resilience to Dropped Circuits:** If a circuit encounters a network drop or timeout while transmitting Chunk $i$, it pushes index $i$ back to the **front** of the shared queue before exiting. The remaining healthy circuits immediately pick up Chunk $i$ and continue the transfer.
* **Direct Pre-Allocated Disk Writes:** The receiver pre-allocates `<target_dir>/<transfer_id>.tmp` via `file.set_len(file_len)` and writes incoming chunks directly to `offset = chunk_idx * chunk_size`. Concurrent writes on disjoint byte offsets execute without lock contention.

---

## 7. FountainEngine: Rateless Symbols & Two-Layer Verification

* **Symbol Size:** $T = 1960\text{ bytes}$ (exact 4-cell packed frame).
* **Systematic + Repair Symbols:** First $K = \lceil \text{file\_len} / T \rceil$ symbols are systematic source slices. Repair symbols ($ESI \ge K$) are generated via deterministic $\text{GF}(2)$ XOR combination masks seeded by `transfer_id ^ sbn ^ esi`.
* **Two-Layer Authentication:**
  1. **Layer 1 (Per-Symbol MAC):** Every symbol frame carries a 16-byte SHA3-256 MAC tag over `(transfer_id || sbn || esi || payload)`. Injected or corrupted symbols are dropped immediately before entering the decoder.
  2. **Layer 2 (Per-Block SHA3-256):** When $K$ symbols are received and decoded, the recovered block is checked against `manifest.chunk_hashes[sbn]`.
  3. **Whole-File Integrity:** Final verification against `manifest.root_hash` before atomic commit.
* **Zero Tail Latency:** If one circuit drops, no retransmission requests are needed. Surviving circuits continuously generate fresh ESIs until the receiver decodes the block and sends `FRAME_TYPE_BLOCK_DONE`.

---

## 8. Tauri IPC Command Layer (Milestone 3)

The following Tauri IPC commands bridge the UI frontend to the `aura::transfer` subsystem:

| Command | Signature | Description |
| :--- | :--- | :--- |
| `get_transfer_modes` | `() -> Vec<String>` | Returns available modes: `["STANDARD", "TURBO", "FOUNTAIN"]`. |
| `get_transfer_progress` | `(transfer_id?: String) -> Vec<TransferProgressDto>` | Queries active transfer progress by ID or returns all in-flight transfers. |
| `recv_file_transfer` | `(save_dir?: String) -> Result<String, String>` | Resolves, creates, and sets the sink directory for incoming peer files. |
| `send_file_transfer` | `(filePath, targetOnion, mode, circuits, passphrase, privKeyBytes) -> Result<TransferStatsDto, String>` | Dispatches file transmission across 1 to 4 isolated Tor circuits. |

---

## 9. Frontend Integration & User Interface (Milestone 3)

### 9.1 Preference Persistence (`prefs.js`)
* `hermes_transfer_mode`: Default mode selection (`standard`, `turbo`, `fountain`).
* `hermes_transfer_circuits`: Default circuit allocation (`1`, `2`, `3`, `4`).
* `hermes_download_dir`: Custom download destination folder.

### 9.2 Settings Panel (`Settings.jsx`)
* **Dedicated CTP Section:** Radio cards for `Standard (1 Circuit)`, `Turbo (2–3 Circuits)`, and `Fountain (2–4 Circuits)`.
* **Fountain Overhead Warning Callout:** Amber card detailing the ~5% data surplus for proactive rateless repair symbols and zero tail-latency guarantee.
* **Parallel Circuit Selector:** Live buttons (1 to 4 circuits) adhering to mode constraints.
* **Save Directory Configuration:** Input for default downloads folder.

### 9.3 Chat Thread & Attachment Controls (`SecureChat.jsx`)
* **Composer Paperclip Trigger:** Dedicated attachment button launching the glassmorphism CTP File Transfer Modal.
* **Transfer Modal:** Allows selecting file path, dynamically choosing transfer mode, selecting circuit count, and reviewing live overhead details.
* **Live Active Transfer Banner:** Emits real-time progress (`transfer-progress`), showing animated stripes, percentage, chunk index, transferred bytes, and active circuit count (`● 3 Circuits Active`).
* **Chat Message Ingestion:** Completed transfers automatically generate an event pill and insert a confirmation message into the thread with duration, speed, and mode.
