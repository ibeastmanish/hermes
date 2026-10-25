# Wire Protocol, Traffic Padding & Murmur Cover Engine Specification

This document details the binary wire protocol, stream framing, Tor cell-aligned traffic padding, and Murmur cover traffic engine implemented in the **Aura Privacy Engine** (`aura::mesh_engine` and `aura::session`).

---

## 🌐 1. Transport Layer Overview

Hermes operates entirely on **Tor v3 Onion Services**. There is no central server, relay, or STUN/TURN traversal server.

* **Transport Port:** Virtual Tor onion port `80` (mapped to embedded Tor endpoints).
* **Rendezvous Circuits:** When Alice sends a message to Bob:
  1. Alice’s embedded Arti client queries the distributed hash table (HSDir) for Bob’s onion descriptor.
  2. If Bob has enabled `restricted_discovery`, Alice's client decrypts the descriptor using Bob's authorized client key.
  3. Alice establishes a 3-hop circuit to an agreed Rendezvous Point (RP) in the Tor network.
  4. Bob builds a 3-hop circuit to the same RP.
  5. The two circuits join, producing an end-to-end encrypted 6-hop path between peers.
* **Per-Contact Circuit Isolation:** Each contact is allocated a unique `arti_client::IsolationToken`, ensuring Alice's traffic with Bob never shares entry guards, middle relays, or rendezvous circuits with Charlie.
* **P2P Streams:** Each message exchange opens a dedicated Tor DataStream, sends framed bytes, and cleanly closes upon receipt (or operates in a long-lived Noise forward-secret session).

---

## 🛡️ 2. The Threat: Tor Wire Traffic Analysis

In standard end-to-end encrypted protocols, payload bytes are scrambled, but **message lengths and cell counts remain visible to observers**.

Tor breaks data streams into fixed **514-byte cells** (14-byte link header + 500-byte cell payload, of which 498 bytes are usable application relay data). An adversary observing traffic exiting an entry guard or rendezvous point can profile:
* **Cell Bursts & Packet Counts:** Even with simple padding, fractional cells reveal exact payload size boundaries.
* **Timing Profiling:** Inactivity allows adversaries to detect when users are typing, idle, or offline.

### The Aura Dual Defense:
1. **514-Byte Cell-Aligned `HPAD` Quantization:** Every packet is padded to exact multiples of 498 bytes ($\text{Bucket}(n) \in \{498\text{ B}, 996\text{ B}, 1992\text{ B}, 3984\text{ B}, \dots\}$), guaranteeing zero partially filled cells on the Tor link.
2. **"Murmur" Cover Traffic Engine:** Autonomous Poisson-distributed dummy frames continuously mask conversation flow and defeat timing analysis.

---

## 📐 3. The `HPAD` Binary Wire Framing

The wire format used by `aura::mesh_engine` is identified by the 4-byte magic ASCII sequence `HPAD`.

### Wire Frame Diagram

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Magic: "HPAD"                           |
|             (0x48, 0x50, 0x41, 0x44 in Big-Endian)            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Payload Length (Little-Endian)               |
|                       (u32: e.g. 150 bytes)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Padded Size (Little-Endian)                 |
|                      (u32: e.g. 498 bytes)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                    Actual Payload Bytes                       +
|                     (Payload Length bytes)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                    Random Padding Bytes                       +
|             (Padded Size - Payload Length bytes)              |
|              Generated via rand::rngs::OsRng                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Field Definitions

| Field | Size | Type | Description |
|---|---|---|---|
| **Magic** | 4 Bytes | ASCII `[u8; 4]` | Constant `*b"HPAD"` (`0x48, 0x50, 0x41, 0x44`). Identifies modern padded Hermes wire frames. |
| **Payload Length** | 4 Bytes | `u32` (Little-Endian) | The true unpadded byte length of the message payload. Bounded by `MAX_CHAT_MESSAGE_BYTES` (256 KiB). |
| **Padded Size** | 4 Bytes | `u32` (Little-Endian) | The total target byte length after padding (excluding the 12-byte header), calibrated to exact multiples of 498 bytes. |
| **Payload** | `N` Bytes | Binary Blob | The actual message (typically OpenPGP or Noise ciphertext). |
| **Padding** | `P` Bytes | CSPRNG Random | `P = Padded Size - Payload Length`. Filled with high-entropy bytes from `OsRng`. |

**Total Wire Footprint:** `12 + Padded Size` bytes.

---

## 🧮 4. 514-Byte Tor Cell-Aligned Quantization Algorithm

The discrete padded target size is calculated via `aura::mesh_engine::calculate_padded_size`:

```rust
pub const TOR_CELL_DATA_LEN: usize = 498;

pub fn calculate_padded_size(payload_len: usize) -> usize {
    const CELL: usize = TOR_CELL_DATA_LEN; // 498 bytes data per 514-byte Tor cell
    if payload_len <= CELL {
        CELL           // 498 B  (1 cell)
    } else if payload_len <= 2 * CELL {
        2 * CELL       // 996 B  (2 cells)
    } else if payload_len <= 4 * CELL {
        4 * CELL       // 1992 B (4 cells)
    } else if payload_len <= 8 * CELL {
        8 * CELL       // 3984 B (8 cells)
    } else if payload_len <= 16 * CELL {
        16 * CELL      // 7968 B (16 cells)
    } else if payload_len <= 32 * CELL {
        32 * CELL      // 15936 B (32 cells)
    } else if payload_len <= 64 * CELL {
        64 * CELL      // 31872 B (64 cells)
    } else if payload_len <= 128 * CELL {
        128 * CELL     // 63744 B (128 cells)
    } else if payload_len <= 256 * CELL {
        256 * CELL     // 127488 B (256 cells)
    } else if payload_len <= 512 * CELL {
        512 * CELL     // 254976 B (512 cells)
    } else {
        // Round up to next 512-cell (254,976 byte) bucket
        let bucket = 512 * CELL;
        ((payload_len + bucket - 1) / bucket) * bucket
    }
}
```

### Quantization Examples

| Actual Payload Size | Wire Padded Size | Tor Cells Transmitted | Observer Profiling |
|---|---|---|---|
| **14 bytes** ("Hello World") | **498 bytes** | Exactly 1 Tor Cell | Exact 1 cell link burst |
| **450 bytes** (Short chat) | **498 bytes** | Exactly 1 Tor Cell | Exact 1 cell link burst |
| **850 bytes** (Paragraph) | **996 bytes** | Exactly 2 Tor Cells | Exact 2 cells link burst |
| **1,800 bytes** (PGP message) | **1,992 bytes** | Exactly 4 Tor Cells | Exact 4 cells link burst |
| **12,500 bytes** (Small file) | **15,936 bytes** | Exactly 32 Tor Cells | Exact 32 cells link burst |
| **180,000 bytes** (Attachment) | **254,976 bytes** | Exactly 512 Tor Cells | Exact 512 cells link burst |

---

## 🕊️ 5. "Murmur" Cover Traffic Engine

To defeat traffic timing profiling across active connections, the **Murmur Cover Traffic Engine** (`aura::session::MurmurEngine`) continuously transmits dummy frames:

1. **Poisson Inter-Arrival Sampling:**
   $$T = -\mu \times \ln(U)$$
   where $\mu = 45\text{ s}$ (mean interval), $U \in (0, 1)$ uniform random, clamped to $[15\text{ s}, 90\text{ s}]$.
2. **Dummy Frame Structure:**
   - Emits genuine `HNFR` framed messages with `FRAME_TYPE_COVER = 0x01`.
   - Payload filled with cryptographically secure random bytes from CSPRNG.
   - Padded with standard 514-byte Tor cell-aligned padding.
3. **Transparent Receiver Discard:**
   - The recipient decodes the frame, updates arrival jitter metrics, and silently drops the dummy payload.
   - User conversation streams remain completely undisturbed while observers see continuous link activity.

---

## 🔒 6. Vault-Backed Encrypted Outbound Offline Queue

When peers are offline or their onion services are temporarily publishing descriptors, messages are stored in `aura::offline_queue::OfflineMessageQueue`:

* **Zero Plaintext Disk Footprint:** Messages are serialized into `VaultQueueRecord` and encrypted with **Argon2id + XChaCha20-Poly1305** (`AVQ2` vault format) before writing to disk.
* **Header AAD Binding:** The 45-byte unencrypted header (salt, nonce, version) is authenticated associated data; any tampering fails Poly1305 MAC.
* **Progressive Exponential Backoff:** Retries scale gracefully: 15s, 30s, 60s, 120s, 300s, 600s, up to 1800s.
* **Atomic File Commit:** Writes to `.queue-tmp` and renames atomically to prevent corrupted queues on unexpected power loss.

---

## ⏱️ 7. Protocol Constants & Limits

* **`MAX_CHAT_MESSAGE_BYTES` (`256 KiB`):** Chat messages capped at 256 KiB to strictly bound peak memory across 32 concurrent streams.
* **`CHUNK_IDLE_TIMEOUT` (`30s`):** Limits how long any single chunk read can stall, eliminating Slowloris socket exhaustion.
* **`PEER_CONNECT_TIMEOUT` (`120s`):** Tor hidden service descriptor lookup and rendezvous circuit establishment allowance.
* **`MAX_CONCURRENT_STREAMS` (`32`):** Non-blocking capacity semaphore sheds excess connection attempts instantly without memory allocation.
