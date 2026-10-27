# Wire Protocol, Traffic Padding & Murmur Cover Engine

This document details the binary wire protocol, stream framing, Tor cell-aligned traffic padding, zero-heap stack drain architecture, and the Murmur cover traffic engine implemented in the **Aura Privacy Engine** (`aura::mesh_engine` and `aura::session`).

---

## 🌐 1. Transport Layer Overview

Hermes operates entirely over **Tor v3 Onion Services**. There are no centralized signaling servers, STUN/TURN relays, or intermediate third parties:
* **Decentralized Rendezvous Circuits:** All peer sessions execute across an authenticated 6-hop Tor rendezvous circuit (3 hops from Alice to the Rendezvous Point, 3 hops from Bob to the Rendezvous Point).
* **Per-Contact Circuit Isolation:** Each contact is bound to a dedicated `arti_client::IsolationToken`. Circuits, guards, and rendezvous points are never shared or multiplexed across different contacts.
* **Cell Quantization:** To defeat traffic analysis, every transmitted frame is geometrically aligned to the underlying cell structure of the Tor transport protocol.

---

## 🛡️ 2. The Threat: Tor Wire Traffic Analysis

In standard end-to-end encrypted protocols, payload contents are encrypted, but **packet lengths and inter-arrival timing remain visible to network observers**.

Tor packages data into fixed **514-byte cells**:
* **Link Cell Header:** 14 bytes (Circuit ID + Command).
* **Relay Cell Payload:** 500 bytes.
* **Relay Payload Header:** 2 bytes (Relay command + Recognised + Stream ID + Digest + Length).
* **Usable Application Data:** Exactly **498 bytes**.

```
+-----------------------------------------------------------------------+
|                         514-BYTE TOR RELAY CELL                       |
+------------------------------------+----------------------------------+
| Link Header (14B) | Relay Hdr (2B) |     Usable Relay Data (498B)     |
+------------------------------------+----------------------------------+
```

### Attack Vectors:
1. **Packet Size Profiling:** An observer monitoring entry guard links can determine the exact size of messages based on the number of Tor cells transmitted. Fractional cells reveal whether a message is a short confirmation, a sentence, or a document.
2. **Timing & Inter-Arrival Profiling:** Inactivity periods allow adversaries to correlate when users are actively typing, reading, or idle.

### The Aura Dual Defense:
1. **514-Byte Cell-Aligned `HPAD` Quantization:** Every packet is padded with cryptographically secure random bytes to exact multiples of 498 bytes ($\text{Bucket}(n) \in \{498\text{ B}, 996\text{ B}, 1992\text{ B}, \dots\}$), guaranteeing zero trailing runt cells.
2. **Murmur Cover Traffic Engine:** Autonomous Poisson-distributed dummy frames continuously mask conversation flow and defeat timing analysis.

---

## 📐 3. The `HPAD` Binary Wire Framing

The wire protocol in `aura::mesh_engine` is identified by the 4-byte magic ASCII sequence `HPAD`:

```mermaid
packet-beta
0-31: "Magic: 'HPAD' (0x48, 0x50, 0x41, 0x44)"
32-63: "Payload Length (u32 LE)"
64-95: "Padded Size (u32 LE)"
96-127: "Payload Bytes (0..Payload Length)"
128-159: "CSPRNG Random Padding (0..Padded Size - Payload Length)"
```

### Wire Frame Structure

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

| Field | Length | Type | Description |
|---|---|---|---|
| **Magic** | 4 Bytes | ASCII `[u8; 4]` | Constant `*b"HPAD"`. Identifies genuine cell-aligned frames. |
| **Payload Length** | 4 Bytes | `u32` (Little-Endian) | True byte length of unpadded payload. Bounded by `MAX_CHAT_MESSAGE_BYTES` (256 KiB). |
| **Padded Size** | 4 Bytes | `u32` (Little-Endian) | Target byte length after padding (excluding 12-byte header), calibrated to exact multiples of 498 bytes. |
| **Payload** | `N` Bytes | Binary Blob | The application ciphertext (Noise_XX or Sequoia OpenPGP). |
| **Padding** | `P` Bytes | CSPRNG Random | High-entropy random bytes from `OsRng` ($P = \text{Padded Size} - \text{Payload Length}$). |

---

## 🧮 4. 514-Byte Tor Cell-Aligned Quantization Algorithm

The target padded size is computed via `aura::mesh_engine::calculate_padded_size`:

```rust
pub const TOR_CELL_DATA_LEN: usize = 498;

pub fn calculate_padded_size(payload_len: usize) -> usize {
    const CELL: usize = TOR_CELL_DATA_LEN; // 498 bytes usable per Tor cell
    if payload_len <= CELL {
        CELL           // 498 B   (Exactly 1 cell)
    } else if payload_len <= 2 * CELL {
        2 * CELL       // 996 B   (Exactly 2 cells)
    } else if payload_len <= 4 * CELL {
        4 * CELL       // 1992 B  (Exactly 4 cells)
    } else if payload_len <= 8 * CELL {
        8 * CELL       // 3984 B  (Exactly 8 cells)
    } else if payload_len <= 16 * CELL {
        16 * CELL      // 7968 B  (Exactly 16 cells)
    } else if payload_len <= 32 * CELL {
        32 * CELL      // 15936 B (Exactly 32 cells)
    } else if payload_len <= 64 * CELL {
        64 * CELL      // 31872 B (Exactly 64 cells)
    } else if payload_len <= 128 * CELL {
        128 * CELL     // 63744 B (Exactly 128 cells)
    } else if payload_len <= 256 * CELL {
        256 * CELL     // 127488 B (Exactly 256 cells)
    } else if payload_len <= 512 * CELL {
        512 * CELL     // 254976 B (Exactly 512 cells)
    } else {
        let bucket = 512 * CELL;
        ((payload_len + bucket - 1) / bucket) * bucket
    }
}
```

### Quantization Mapping

| Payload Size | Padded Wire Size | Transmitted Tor Cells | Observed Link Pattern |
|---|---|---|---|
| **14 B** ("Hello") | **498 B** | Exactly 1 Tor Cell | 1 cell burst |
| **320 B** (Short text) | **498 B** | Exactly 1 Tor Cell | 1 cell burst |
| **850 B** (Long message) | **996 B** | Exactly 2 Tor Cells | 2 cells burst |
| **1.8 KiB** (PGP message) | **1,992 B** | Exactly 4 Tor Cells | 4 cells burst |
| **14 KiB** (Signed bundle) | **15,936 B** | Exactly 32 Tor Cells | 32 cells burst |
| **200 KiB** (Embedded image) | **254,976 B** | Exactly 512 Tor Cells | 512 cells burst |

---

## ⚡ 5. Zero-Heap Stack Drain Architecture & DoS Mitigations

To defend against resource exhaustion and heap-based denial-of-service attacks:

```mermaid
flowchart TD
    Ingress["Incoming Stream from Tor"] --> PermitCheck{"Semaphore Available?<br/>(Max 128 Permits)"}

    PermitCheck -->|No Permits| DropStream["Drop Stream Instantly<br/>(Zero Heap Allocation)"]
    PermitCheck -->|Permit Acquired| StackHeader["Read 12-Byte Header onto Stack<br/>(5s Dual-Tier Header Timeout)"]

    StackHeader --> MagicCheck{"Magic == 'HPAD'?"}
    MagicCheck -->|Invalid / Timeout| DropStream

    MagicCheck -->|Valid| SizeCheck{"Payload Len <= 256 KiB?"}
    SizeCheck -->|Exceeded| DrainAndDrop["Stack Drain Remaining Bytes<br/>Zero Dynamic Allocation<br/>Drop Connection"]
    
    SizeCheck -->|Valid| IngressQueue{"Pending Queue < 5?"}
    IngressQueue -->|Full| DropStream
    IngressQueue -->|Available| UserPrompt["Queue for User Authorization<br/>(Accept / Decline)"]

    style DropStream fill:#491217,stroke:#ba181b,stroke-width:2px,color:#fff
    style DrainAndDrop fill:#491217,stroke:#ba181b,stroke-width:2px,color:#fff
    style UserPrompt fill:#1b4332,stroke:#2d6a4f,stroke-width:2px,color:#fff
```

1. **128-Permit Ingress Semaphore & 5s Header Timeout:** Aura caps active concurrent streams to 128 using a `tokio::sync::Semaphore`. To strictly prevent slowloris connection-starvation attacks, the initial 12-byte header (`[HPAD || payload_len || padded_size]`) must arrive within 5 seconds (`HEADER_READ_TIMEOUT`). Probers that fail to transmit the complete header within 5s are dropped immediately, freeing permits for legitimate peers.
2. **Stack-Allocated Frame Validation:** Initial frame inspection reads the 12-byte header into a fixed stack array (`[u8; 12]`). If magic bytes are invalid or length exceeds `MAX_CHAT_MESSAGE_BYTES` (256 KiB), the stream is dropped immediately.
3. **Zero-Heap Drain:** Malicious or malformed streams are drained using fixed stack buffers (`[u8; 4096]`) to prevent TCP window stalls while discarding data without heap memory growth.
4. **Bounded Request Queue (Max 5 Pending):** Connection requests from unrecognized peers are capped at 5 pending items, preventing connection request floods.

---

## 🕊️ 6. Murmur Cover Traffic Engine

To defeat traffic timing profiling across active connections, the **Murmur Cover Traffic Engine** (`aura::session::MurmurEngine`) continuously transmits dummy frames:

```mermaid
sequenceDiagram
    autonumber
    participant Alice as Alice (Aura Node)
    participant RP as Rendezvous Point
    participant Bob as Bob (Aura Node)

    Note over Alice,Bob: Active Noise Session Established

    Alice->>Bob: Genuine Chat Message (498B cell-aligned)
    Note over Alice: Schedule next Murmur interval: Poisson(λ = 45s)
    
    Note over Alice: Interval expires (e.g. 38s of conversational silence)
    Alice->>Bob: Murmur Dummy Frame (FRAME_TYPE_COVER = 0x01, 498B)
    Note over Bob: Parse frame -> Recognize COVER type -> Update jitter metrics -> Drop payload

    Note over Alice: Schedule next Murmur interval: Poisson(λ = 45s)
    Alice->>Bob: Genuine Message (996B cell-aligned)
```

### Mathematical Scheduling:
Murmur calculates inter-arrival delays using continuous inverse-CDF sampling from a truncated exponential distribution over $[a, b] = [15\text{ s}, 90\text{ s}]$:

$$T = -\mu \times \ln\left(e^{-a/\mu} - U(e^{-a/\mu} - e^{-b/\mu})\right)$$

* **Mean Interval ($\mu$):** 45 seconds.
* **Random Variate ($U$):** Uniformly distributed $U \in (0, 1)$ generated via CSPRNG.
* **Continuous Density:** Unlike naive clamping (which causes artificial spikes at boundary endpoints and leaks a statistical fingerprint), smooth inverse-CDF sampling yields zero boundary mass and a strictly continuous distribution across $[15\text{ s}, 90\text{ s}]$.

### Dummy Frame Characteristics:
* Carries genuine `HNFR` framing with `FRAME_TYPE_COVER = 0x01`.
* Filled with cryptographically secure random bytes from CSPRNG.
* Cell-aligned to 498 bytes.
* Indistinguishable from genuine encrypted messages to external relays and link observers.
* The recipient node automatically discards cover frames without triggering notifications or UI updates.

---

## 🔒 7. Anti-Replay & Anti-Forwarding Guarantees

Every message transmitted over Hermes incorporates end-to-end anti-replay protections:
1. **Monotonic Message Counters:** Each session maintains an incrementing 64-bit sequence counter. Messages received out-of-order or with duplicate sequence IDs are rejected.
2. **Ephemeral Session Salts:** Handshakes negotiate fresh 32-byte session keys; frames from prior sessions cannot be replayed into active sessions.
3. **AEAD Integrity (Poly1305 / HMAC-SHA256):** Any frame tampering fails authentication and immediately drops the connection.

---

## 🎯 Next Steps

* Explore file transmission mechanics in **[CTP & Fountain Transfer Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/CTP-Fountain-Transfer-Architecture.md)**.
* Learn about local key storage and anti-forensics in **[Cryptographic Vault & Memory Guard](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Cryptographic-Vault-&-Memory-Guard.md)**.
* Review adversary threat models in **[Security Architecture & Threat Model](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Security-Architecture-&-Threat-Model.md)**.
