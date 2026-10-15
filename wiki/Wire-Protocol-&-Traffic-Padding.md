# Wire Protocol & Traffic Padding Specification

This document details the binary wire protocol, stream framing, and discrete traffic padding algorithms implemented in the **Aura Privacy Engine** (`aura::mesh_engine`).

---

## 🌐 1. Transport Layer Overview

Hermes operates entirely on **Tor v3 Onion Services**. There is no central server, relay, or STUN/TURN traversal server.

* **Transport Port:** Port `80` (virtual Tor onion port; not an actual HTTP port).
* **Rendezvous Circuits:** When Alice sends a message to Bob:
  1. Alice’s embedded Arti client queries the distributed hash table (HSDir) for Bob’s onion descriptor.
  2. Alice establishes a 3-hop circuit to an agreed Rendezvous Point (RP) in the Tor network.
  3. Bob builds a 3-hop circuit to the same RP.
  4. The two circuits join, producing an end-to-end encrypted 6-hop path between peers.
* **P2P Streams:** Each message exchange opens a dedicated Tor DataStream, sends framed bytes, and cleanly closes upon receipt.

---

## 🛡️ 2. The Threat: Size & Timing Analysis

In a standard end-to-end encrypted protocol, payload bytes are scrambled, but **message lengths remain visible to observers**.

Even though Tor breaks data into 514-byte cells, an adversary observing the total volume of data exiting a guard node can perform **statistical traffic profiling**:
* A 40-byte payload indicates a simple "Yes/No" or typing acknowledgment.
* A 300-byte payload indicates a paragraph of text.
* Exact sizes enable correlation attacks across circuit exit/rendezvous points.

### The Aura Defense: Discrete Bucket Quantization
To defeat traffic fingerprinting, Aura enforces **discrete power-of-two size padding** using cryptographically secure random bytes. All payloads are quantized up to the next discrete size tier.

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
|                      (u32: e.g. 1024 bytes)                   |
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
| **Payload Length** | 4 Bytes | `u32` (Little-Endian) | The true unpadded byte length of the message payload. |
| **Padded Size** | 4 Bytes | `u32` (Little-Endian) | The total target byte length after padding (excluding the 12-byte header). |
| **Payload** | `N` Bytes | Binary Blob | The actual message (typically OpenPGP ciphertext). |
| **Padding** | `P` Bytes | CSPRNG Random | `P = Padded Size - Payload Length`. Filled with high-entropy bytes from `OsRng`. |

**Total Wire Footprint:** `12 + Padded Size` bytes.

---

## 🧮 4. Quantization Bucket Algorithm

The discrete padded target size is calculated via `aura::mesh_engine::calculate_padded_size`:

```rust
pub fn calculate_padded_size(payload_len: usize) -> usize {
    const KIB: usize = 1024;
    if payload_len <= 1 * KIB {
        1 * KIB
    } else if payload_len <= 4 * KIB {
        4 * KIB
    } else if payload_len <= 16 * KIB {
        16 * KIB
    } else if payload_len <= 64 * KIB {
        64 * KIB
    } else if payload_len <= 256 * KIB {
        256 * KIB
    } else if payload_len <= 1024 * KIB {
        1024 * KIB
    } else {
        // Large payloads: round up to next 512 KiB bucket
        let bucket = 512 * KIB;
        ((payload_len + bucket - 1) / bucket) * bucket
    }
}
```

### Quantization Examples

| Actual Payload Size | Wire Padded Size | Observers See |
|---|---|---|
| **14 bytes** ("Hello World") | **1,024 bytes** (1 KiB) | Exactly 1 KiB |
| **850 bytes** (Short chat) | **1,024 bytes** (1 KiB) | Exactly 1 KiB |
| **1,200 bytes** (PGP armored key) | **4,096 bytes** (4 KiB) | Exactly 4 KiB |
| **12,500 bytes** (Avatar image) | **16,384 bytes** (16 KiB) | Exactly 16 KiB |
| **180,000 bytes** (Compressed file) | **262,144 bytes** (256 KiB) | Exactly 256 KiB |
| **2.3 MiB** (Large file transfer) | **2.5 MiB** (Rounded to 512 KiB) | Exactly 2.5 MiB |

---

## 🔄 5. Backward Compatibility (Legacy Framing)

To ensure interoperability with legacy Hermes endpoints:
1. When receiving a stream, the engine reads the first 4 bytes.
2. If the first 4 bytes equal `HPAD`, it proceeds with padded frame decoding.
3. If the first 4 bytes do NOT equal `HPAD`, the engine interprets them as a legacy 4-byte little-endian message length and reads the payload directly.

---

## ⏱️ 6. Protocol Constants & Limits

* **`MAX_MESSAGE_BYTES` (`10 * 1024 * 1024` = 10 MiB):** Any incoming or outgoing message exceeding 10 MiB is rejected to prevent denial-of-service memory exhaustion.
* **`PEER_CONNECT_TIMEOUT` (`120s`):** Tor hidden service descriptor lookup and rendezvous circuit establishment can require up to 2 minutes on congested routes or when crossing high-latency bridges.
* **`PEER_READ_TIMEOUT` (`120s`):** Limits how long an established stream may wait for bytes before aborting, preventing stalled peer streams from consuming memory tasks.

---

## 🎯 Next Steps

* Learn how payloads inside the wire frames are encrypted and protected in **[Cryptographic Vault & Memory Guard](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Cryptographic-Vault-&-Memory-Guard.md)**.
