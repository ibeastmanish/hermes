# Concurrent Tor Transfer Protocol (CTP) & Fountain Architecture

This document specifies the **Concurrent Tor Transfer Protocol (CTP v1)** implemented in `aura::transfer`, detailing its chunked wire protocol, 4-cell aligned rateless fountain coding, parallel circuit scheduling, and signed manifest verification.

---

## 🚀 1. Overview & Architectural Motivation

Transmitting large payloads (compressed archives, raw binaries, high-resolution media) over peer-to-peer **Tor v3 Onion Services** poses distinct challenges that break standard TCP streaming:

1. **Tor Stream Flow Control Windows (`STREAMWINDOW`):** Tor enforces an initial stream package window capped at 500 cells ($500 \times 498\text{ B} \approx 249\text{ KiB}$). If unpaced data is streamed across a 6-hop rendezvous circuit, sender socket buffers congest while awaiting `RELAY_SENDME` control cells.
2. **Circuit Drops & High Jitter:** Intermediate onion relays dynamically renegotiate or tear down circuits. A single dropped TCP connection destroys an unchunked transmission, incurring a 100% retransmission penalty.
3. **Head-of-Line Blocking:** If multiple parallel streams share a single circuit, slow or stalled rendezvous relays degrade overall transfer velocity.

The **Aura Transfer Engine** (`aura::transfer`) resolves these constraints through a modular, 3-mode transfer pipeline with deterministic Tor cell alignment, parallel circuit scheduling, and cryptographic verification.

```mermaid
flowchart TD
    subgraph TransferEngine ["CTP Transfer Engine (aura::transfer)"]
        direction TB
        ModeSelect{"Transfer Mode Selection"}

        ModeSelect -->|Standard| Std["StandardEngine<br/>Single Circuit<br/>64 KiB Chunks + Stop-and-Wait ACKs<br/>0% Data Overhead"]
        ModeSelect -->|Turbo| Tur["TurboEngine<br/>2–3 Parallel Circuits<br/>Atomic Work-Stealing Queue<br/>Pre-Allocated File Sinks<br/>0% Data Overhead (2–3x Speed)"]
        ModeSelect -->|Fountain| Fou["FountainEngine<br/>2–4 Parallel Circuits<br/>4-Cell Aligned Rateless Symbols (T=1960B)<br/>Systematic + Repair Coding<br/>Zero Tail Latency (~5% Overhead)"]
    end

    subgraph TorNetwork ["Parallel Rendezvous Circuits"]
        C0["Circuit 0 (Primary)"]
        C1["Circuit 1 (Auxiliary)"]
        C2["Circuit 2 (Auxiliary)"]
        C3["Circuit 3 (Auxiliary)"]
    end

    Std --> C0
    Tur --> C0 & C1 & C2
    Fou --> C0 & C1 & C2 & C3
```

---

## 📊 2. The 3 Transfer Modes

| Transfer Mode | Circuit Topology | Protocol Mechanism | Overhead | Primary Use Case |
|---|---|---|---|---|
| **`Standard`** | Single Circuit | 64 KiB Chunks + Stop-and-Wait ACKs | **0% surplus** | High-security, low-bandwidth text, audio clips, and documents. |
| **`Turbo`** | 2–3 Parallel Circuits | Parallel Work-Stealing Chunks | **0% surplus** | High-throughput transfers over stable Tor circuits (2–3× speedup). |
| **`Fountain`** | 2–4 Parallel Circuits | Rateless Fountain Symbols (GF(2) Peeling + Elimination) | **~35–50% proactive surplus** | Flaky, high-latency, or censored connections; zero tail latency; survives losing 1 in 3 circuits (~33% symbol loss). |

---

## 📐 3. Wire Protocol & Tor Cell Alignment

### 3.1 4-Cell Aligned Fountain Frame ($T = 1960\text{ Bytes}$)
Tor relay cells provide **498 bytes** of usable payload space ($4 \times 498 = 1992\text{ bytes}$). CTP Fountain frames are geometrically calibrated to fill exact 4-cell multiples without trailing runt cells:

```
+---------------------------------------------------------------------------------------------------------+
|                                4-CELL ALIGNED FOUNTAIN WIRE FRAME (1992 B)                              |
+---------------------------------------------------------------------------------------------------------+
| Type: 1B | TransferID: 8B | SBN: 1B | ESI: 3B | Symbol Payload T: 1960B | AEAD Tag: 16B | (Padding: 3B) |
+---------------------------------------------------------------------------------------------------------+
|   Tor Cell 1 (498 B)   |   Tor Cell 2 (498 B)   |   Tor Cell 3 (498 B)   |      Tor Cell 4 (498 B)      |
+---------------------------------------------------------------------------------------------------------+
```

### Field Layout for Fountain Symbols

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Frame Type 1B |         Transfer ID (Bytes 0..6)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| XFER_ID (B7)  |    SBN (1B)   |          ESI (3 Bytes)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Symbol Payload T (1960 Bytes)               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   AEAD Authentication Tag (16 Bytes)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Padding (3 Bytes: 0x00, 0x00, 0x00)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 3.2 Standard 64 KiB Chunk Frame Format (`HCTP`)
Standard and Turbo modes transmit 64 KiB chunks ($65,536\text{ bytes}$), translating to exactly 132 Tor cells ($132 \ll 500$). This stays within Tor's 500-cell stream window and triggers smooth `RELAY_SENDME` window refills:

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

## 🤝 4. Multi-Circuit Handshake & Join Protocol

When operating in `Turbo` or `Fountain` mode across multiple parallel Tor circuits:

```mermaid
sequenceDiagram
    autonumber
    participant Sender as Sender (Aura Client)
    participant C0 as Circuit 0 (Primary)
    participant C1 as Circuit 1 (Auxiliary)
    participant Receiver as Receiver (Aura Client)

    Note over Sender: Step 1: Dispatch Signed Manifest
    Sender->>C0: FRAME_TYPE_MANIFEST (Signed with Ed25519)
    C0->>Receiver: Forward Manifest
    Receiver->>Receiver: Verify Signature & Pre-allocate Sink
    Receiver->>C0: FRAME_TYPE_MANIFEST_ACK
    C0-->>Sender: Manifest Confirmed

    Note over Sender: Step 2: Join Auxiliary Circuit 1
    Sender->>C1: FRAME_TYPE_CIRCUIT_JOIN (TransferID, CircuitIdx, AUTH_TAG)
    C1->>Receiver: Forward Join Request
    Receiver->>Receiver: Verify AUTH_TAG (Keyed HMAC via transfer_auth_key)
    Receiver->>C1: FRAME_TYPE_CIRCUIT_JOIN_ACK
    C1-->>Sender: Circuit 1 Joined

    Note over Sender,Receiver: Step 3: Concurrent Parallel Transmission Begins
    par Stream across C0
        Sender->>C0: Transmit Chunks / Symbols
    and Stream across C1
        Sender->>C1: Transmit Chunks / Symbols
    end
```

1. **Primary Circuit (Circuit 0):** Dispatches the signed `TransferManifest` (`FRAME_TYPE_MANIFEST`) and awaits `FRAME_TYPE_MANIFEST_ACK`.
2. **Auxiliary Circuits (Circuits 1..N):** Connect to the remote onion service using independent `IsolationToken`s and send:
   ```text
   [MAGIC (4B: HCTP) || TYPE (1B: 0x12) || TRANSFER_ID (8B) || CIRCUIT_INDEX (1B) || AUTH_TAG (16B)]
   ```
3. **Session Association:** The receiver validates `AUTH_TAG` (derived via `derive_transfer_auth_key` and `compute_circuit_join_tag` using the manifest signature and root hash), binding the incoming stream to the active transfer session with unguessable cryptographic authentication, and returns `FRAME_TYPE_CIRCUIT_JOIN_ACK`.

---

## ⚙️ 5. CircuitScheduler & Bandwidth-Delay Product (BDP) Limits

To prevent slow or stalled circuits from buffering in-flight data and causing head-of-line blocking:
* **Per-Circuit Metrics:** Tracks smoothed RTT ($\text{SRTT}$) via exponential moving average:
  $$\text{SRTT} \leftarrow 0.8 \times \text{SRTT} + 0.2 \times \text{RTT}$$
* **In-Flight BDP Cap:** Each circuit is capped at $\text{BDP}_{\text{max}} = 64\text{ KiB}$. If in-flight bytes exceed the cap, the scheduler pauses dispatch on that circuit until acknowledgments return.
* **Dynamic Failover:** If 3 consecutive timeouts occur on a circuit, the scheduler marks it degraded (`is_healthy = false`), and surviving circuits take over its workload immediately.

---

## ⚡ 6. TurboEngine: Work-Stealing Parallel Pipeline

```mermaid
flowchart TD
    File["Source File (e.g., 50 MiB)"] --> Chunks["Chunk Splitter (64 KiB Chunks)"]
    Chunks --> Queue["Atomic Work Queue<br/><code>Arc<Mutex<VecDeque<u32>>></code>"]

    subgraph Workers ["Parallel Circuit Workers"]
        W0["Worker 0 (Circuit 0)"]
        W1["Worker 1 (Circuit 1)"]
        W2["Worker 2 (Circuit 2)"]
    end

    Queue -->|Pop Next Index| W0
    Queue -->|Pop Next Index| W1
    Queue -->|Pop Next Index| W2

    W0 --> Stream0["Tor Circuit 0"]
    W1 --> Stream1["Tor Circuit 1"]
    W2 --> Stream2["Tor Circuit 2"]

    subgraph ReceiverSink ["Receiver Disk Sink"]
        Sink["Pre-Allocated File Sink<br/><code>file.set_len(total_bytes)</code>"]
        DirectWrite["Direct Disjoint Writes<br/><code>offset = idx * 64 KiB</code>"]
    end

    Stream0 --> DirectWrite
    Stream1 --> DirectWrite
    Stream2 --> DirectWrite
    DirectWrite --> Sink
```

* **Atomic Work Queue:** Chunk indices $0..N-1$ are queued in a thread-safe `Arc<Mutex<VecDeque<u32>>>`.
* **Worker Tasks:** A concurrent worker task runs on each active circuit stream, popping chunk indices from the queue.
* **Resilience to Dropped Circuits:** If a circuit encounters a network drop or timeout while transmitting Chunk $i$, it pushes index $i$ back to the **front** of the shared queue before exiting. The remaining healthy circuits immediately pick up Chunk $i$ and continue the transfer.
* **Direct Pre-Allocated Disk Writes:** The receiver pre-allocates `<target_dir>/<transfer_id>.tmp` via `file.set_len(file_len)` and writes incoming chunks directly to `offset = chunk_idx * chunk_size`. Concurrent writes on disjoint byte offsets execute without lock contention.

---

## 💧 7. FountainEngine: Rateless Symbols & GF(2) Decoder

* **Symbol Size:** $T = 1960\text{ bytes}$ (exact 4-cell packed frame).
* **Systematic + Repair Symbols:** The first $K = \lceil \text{file\_len} / T \rceil$ symbols are systematic source slices. Repair symbols ($ESI \ge K$) are generated via deterministic $\text{GF}(2)$ XOR combination masks seeded by `transfer_id ^ sbn ^ esi`.
* **Proactive Redundancy:** Transmits 50% proactive repair symbols by default, allowing the receiver to fully reconstruct the file even if 1 of 3 parallel Tor circuits abruptly dies (~33% symbol loss).
* **Two-Layer Authentication:**
  1. **Layer 1 (Keyed Per-Symbol MAC):** Every symbol frame carries a 16-byte HMAC/SHA3-256 tag computed with `transfer_auth_key` (derived from the manifest's non-malleable OpenPGP signature) over `(auth_key || transfer_id || sbn || esi || payload)`. Injected, unauthenticated, or corrupted symbols are dropped immediately before entering the decoder.
  2. **Layer 2 (GF(2) Peeling & Elimination Decoder):** Solves linear equations over GF(2) as symbols arrive. Systematic symbols are ingested in $O(1)$ time and peeled from pending repair equations. Once $K$ linearly independent symbols are received, the decoder completes without requesting retransmissions and acknowledges `FRAME_TYPE_MANIFEST_ACK` (`BLOCK_DONE`).
  3. **Whole-File Integrity:** Final verification against `manifest.root_hash` before atomic commit.
* **Zero Tail Latency:** Surviving circuits continuously generate fresh ESIs until the receiver decodes the block and sends the `BLOCK_DONE` completion signal.

---

## 🖥️ 8. Tauri IPC Bridge & Desktop UI Controls

### IPC Command Signatures

| Command | Signature | Description |
|---|---|---|
| `get_transfer_modes` | `() -> Vec<String>` | Returns available modes: `["STANDARD", "TURBO", "FOUNTAIN"]`. |
| `get_transfer_progress` | `(transfer_id?: String) -> Vec<TransferProgressDto>` | Queries active transfer progress by ID or returns all in-flight transfers. |
| `recv_file_transfer` | `(save_dir?: String) -> Result<String, String>` | Resolves, creates, and sets the sink directory for incoming peer files. |
| `send_file_transfer` | `(filePath, targetOnion, mode, circuits, passphrase, privKeyBytes) -> Result<TransferStatsDto, String>` | Dispatches file transmission across 1 to 4 isolated Tor circuits. |

### UI Integration in `SecureChat.jsx`:
* **Attachment Modal:** Dedicated paperclip button opens the glassmorphism CTP File Transfer Modal with dynamic mode selection and circuit sliders (1 to 4).
* **Live Progress Banner:** Emits real-time progress (`transfer-progress`), displaying animated stripes, percentage, chunk index, speed in KiB/s, and active circuit indicator (`● 3 Circuits Active`).
* **Chat Thread Confirmation:** Completed transfers automatically insert a confirmation message into the conversation thread detailing duration, transfer speed, and verified file digest.

---

## 🎯 Next Steps

* Review local storage security in **[Cryptographic Vault & Memory Guard](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Cryptographic-Vault-&-Memory-Guard.md)**.
* Consult formal adversary models in **[Security Architecture & Threat Model](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Security-Architecture-&-Threat-Model.md)**.
* See runnable integration examples in **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)**.
