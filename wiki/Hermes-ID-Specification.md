# Hermes ID Specification & Shielded Addressing

This document defines the **Hermes ID** URI scheme, binary layout, Base32 encoding, CRC32 checksum verification, and Restricted Discovery mechanism implemented in `aura::hermes_id`.

---

## 🎯 1. Architectural Motivation: Eliminating HSDir Metadata Leaks

In traditional Tor v3 hidden services, an onion address consists of the base32 representation of an Ed25519 public key (e.g., `2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion`). When a node publishes its service, it uploads an unencrypted descriptor containing its introduction points to the **Hidden Service Directory (HSDir)** relays in the Tor distributed hash ring.

### The Threat of Bare `.onion` Addresses:
1. **HSDir Directory Harvesting:** Any rogue or compromised HSDir relay can passively harvest public onion addresses stored in its local directory slot. Malicious relay operators observe:
   * The existence and active online/offline schedule of the onion service.
   * Changes in introduction points over time.
   * Traffic patterns indicating when conversations begin.
2. **Key Spoofing & Coordination Mismatch:** Asking users to independently exchange a 56-character `.onion` address and an OpenPGP public key block creates an unauthenticated channel where MITM attackers can swap either component without immediate detection.

### The Hermes ID Solution:
Hermes ID bundles the Tor network address, stealth client authentication key, and cryptographic identity commitment into a single **97-byte compact handle**. By incorporating **Restricted Discovery (Layer-2 Descriptor Encryption)**, HSDir relays only ever receive encrypted ciphertext blobs.

```mermaid
flowchart TD
    subgraph BareOnion ["Traditional Bare .onion Architecture (Vulnerable)"]
        direction TB
        NodeA["Host Node"] -->|Publishes Unencrypted Descriptor| HSDirA["Rogue HSDir Relays"]
        HSDirA -->|Harvests Onion Address| Leak["Metadata Leaked:<br/>* Hostname Known<br/>* Uptime & Status Harvested<br/>* Introduction Points Probed"]
        PeerA["Connecting Peer"] -->|Connects without Client-Auth| NodeA
    end

    subgraph HermesIDArch ["Hermes ID Shielded Architecture (Zero Metadata Leak)"]
        direction TB
        NodeB["Host Node"] -->|Encrypts Descriptor with Client-Auth Key| HSDirB["Tor HSDir Relays"]
        HSDirB -->|Sees Only Encrypted Blob| Blind["HSDir Relays Blinded:<br/>* Cannot Decrypt Descriptor<br/>* Cannot Discover Intro Points<br/>* Zero Metadata Harvested"]
        PeerB["Connecting Peer<br/>(Holds 97B Hermes ID)"] -->|Decrypts via Client-Auth Key| NodeB
    end

    style Leak fill:#491217,stroke:#ba181b,stroke-width:2px,color:#fff
    style Blind fill:#1b4332,stroke:#2d6a4f,stroke-width:2px,color:#fff
```

---

## 📐 2. String Format & URI Scheme

A Hermes ID is represented as a URI prefixed with `hermes:`, followed by a Base32-encoded 97-byte binary payload grouped into blocks of 8 characters separated by hyphens (`-`), terminating with an 8-character CRC32 hexadecimal checksum:

```text
hermes:<8_char_block>-<8_char_block>-...-<8_char_block>-<crc32_hex>
```

### Example Canonical Hermes ID:
```text
hermes:aljgxtqk-xaxoyczz-qjsje5uv-kve7fbnd-p7gf6yjd-mgtrdzie-lemuqwgm-ibelgpka-oqcupc56-2vda7khg-3ko3we7p-hsx3nxiw-2ejfzkyr-xezpyyff-6dhlx4fm-ud2hpuag-4m2acnoj-u6lcuegq-7sw7opz3-whvq-77bd4eb2
```

* **Total String Length:** Approximately 190 characters (strictly $\le 200$ characters).
* **Display Ergonomics:** The hyphen grouping prevents visual fatigue, allows easy double-click selection, and fits cleanly within desktop chat UIs and standard QR code density limits.

---

## 🧩 3. Binary Payload Structure (97 Bytes)

Before Base32 encoding, the cryptographic parameters are packed into an exact 97-byte binary layout:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Version (1B)  |                                               |
+-+-+-+-+-+-+-+-+       Tor v3 Onion Public Key                 +
|                       (32 Bytes, Ed25519)                     |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+               Client-Auth Public Key (Restricted Discovery)    +
|                       (32 Bytes, X25519)                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Cross-Layer Bundle Commitment                +
|                       (32 Bytes, SHA3-256)                    |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Field Definitions

| Field | Offset | Length | Type | Description |
|---|---|---|---|---|
| **Version** | `0` | 1 Byte | `u8` | Format version identifier (`0x02` or `0x01`). |
| **Onion Public Key** | `1..32` | 32 Bytes | `[u8; 32]` | The raw 32-byte Ed25519 public key of the host's Tor v3 hidden service (from which the 56-character `.onion` address is mathematically derived). |
| **Client-Auth Key** | `33..64` | 32 Bytes | `[u8; 32]` | The X25519 public key required to decrypt the Layer-2 hidden service descriptor on HSDir directory relays. |
| **Bundle Commitment** | `65..96` | 32 Bytes | `[u8; 32]` | SHA3-256 cryptographic commitment binding the PGP identity fingerprint, Noise static public key, and client-auth key. |

---

## 🔏 4. Cross-Layer Commitment Hash & Verification

To guarantee that an adversary cannot alter any sub-component of a peer's identity, Aura binds the application and transport layers via a 32-byte SHA3-256 bundle commitment:

$$\text{Commitment} = \text{SHA3-256}\Big(\mathtt{"hermes\text{-}id\text{-}v2"} \parallel \text{PGP\_Fingerprint} \parallel \text{Noise\_Static\_PubKey} \parallel \text{Client\_Auth\_PubKey}\Big)$$

### Short Verification Code & 64-bit SAS Token
To enable out-of-band verification over voice, printed paper, or physical meeting:
1. **Human-Friendly 6-Digit Code:**
```rust
pub fn bundle_commitment_fingerprint(commitment: &[u8; 32]) -> String {
    let val = u32::from_be_bytes([commitment[0], commitment[1], commitment[2], commitment[3]]) % 1_000_000;
    format!("{:03}-{:03}", val / 1000, val % 1000)
}
```
2. **High-Entropy 64-Bit SAS Token (Grind-Resistant):**
To completely eliminate birthday or brute-force key-grinding risks ($2^{64}$ work factor), Aura provides `bundle_commitment_sas`:
```rust
pub fn bundle_commitment_sas(commitment: &[u8; 32]) -> String {
    let hex_str = hex::encode(&commitment[0..8]);
    format!("{}-{}-{}-{}", &hex_str[0..4], &hex_str[4..8], &hex_str[8..12], &hex_str[12..16])
}
```
If Alice and Bob compare their 64-bit SAS tokens and they match, both users are cryptographically guaranteed that no man-in-the-middle has altered their keys.

### Curve25519 Key Derivation
All client-authorization keys and Noise static keys bound within Hermes ID are mathematically valid Curve25519 points (`[u8; 32]`) derived via clamped scalars (`derive_curve25519_keypair`) or generated with CSPRNG. Their private keys are strictly retained, enabling real Tor v3 `restricted_discovery` across both default and per-contact hidden services.

---

## 🔍 5. CRC32 Checksum Validation

To protect against transcription errors, clipboard corruption, or truncated QR scans, an 8-character hexadecimal CRC32 checksum is appended to every Hermes ID:

$$\text{Polynomial: } \mathtt{0xEDB88320}$$

* **Verification Rule:** When parsing, if the CRC32 computed across the decoded 97-byte payload does not match the trailing hexadecimal token, parsing **fails immediately**. The client aborts before initiating any Tor circuit lookups, saving network bandwidth and eliminating connection timeouts.

---

## 💻 6. Dual-Mode Connection Architecture & UI Ergonomics

Hermes accommodates both maximal-security shielded interactions and open inter-compatibility:

```mermaid
flowchart TD
    subgraph UI_Presentation ["User Interface Presentation (pgp-ui)"]
        HermesCard["Primary Contact Display<br/><b>Shielded Hermes ID</b><br/>(hermes:aljgxtqk-...)"]
        DrawerBtn["Advanced Connection Details<br/>(Expandable Drawer)"]
        AdvancedView["Bare .onion Address:<br/><code>2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion</code><br/>+ Armored OpenPGP Public Key Block"]

        HermesCard --> DrawerBtn
        DrawerBtn --> AdvancedView
    end

    subgraph ConnectionHandling ["Ingress Connection Gatekeeper"]
        Incoming["Incoming Rendezvous Stream"]
        Semaphore["32-Permit DoS Semaphore"]
        QueueLimit{"Pending Queue < 5?"}
        DropSilent["Drop Silently (Shed Load)"]
        UserPrompt["Prompt User:<br/>Accept or Decline Connection"]
        AllowSession["Initiate Noise_XX Handshake"]

        Incoming --> Semaphore
        Semaphore --> QueueLimit
        QueueLimit -->|No| DropSilent
        QueueLimit -->|Yes| UserPrompt
        UserPrompt -->|Accept| AllowSession
        UserPrompt -->|Decline| DropSilent
    end
```

### 1. Default Mode: Shielded Hermes ID
* Features the canonical 97-byte Hermes ID prominently as the user's primary identity.
* Enforces Layer-2 descriptor encryption on Tor HSDir nodes.
* Guarantees zero metadata exposure on directory relays.

### 2. Advanced Connection Details Drawer
* For interoperability with external Tor software or manual identity auditing, an expandable **Advanced Connection Details** section allows users to view and copy their raw 56-character `.onion` address and OpenPGP public key block.
* Clarifies that connecting via bare `.onion` bypasses Restricted Discovery, exposing the hidden service descriptor to Tor directory nodes.

### 3. Anti-Flood Connection Request Queue
* **Bounded Ingress:** Incoming connection requests from unknown peers are bounded by a strict 5-request capacity queue.
* **Accept / Decline Authorization:** Unknown peers cannot flood the local node with chat messages or file transfers; connections remain suspended until the user explicitly accepts or declines the incoming request.

---

## 🛠️ 7. Rust Encoding & Decoding API

```rust
use anyhow::Result;
use aura::hermes_id::{create_hermes_id_from_pgp, parse_hermes_id};

fn main() -> Result<()> {
    let onion_address = "2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion";
    let pgp_pubkey_bytes = std::fs::read("alice_public.pgp")?;

    // 1. Generate canonical 97-byte Hermes ID with Restricted Discovery
    let hermes_id = create_hermes_id_from_pgp(onion_address, &pgp_pubkey_bytes, None, None)?;
    println!("[+] Generated Shielded Hermes ID:\n{}", hermes_id);

    // 2. Parse and validate peer Hermes ID
    let bundle = parse_hermes_id(&hermes_id)?;
    println!("[+] Validated Peer Identity:");
    println!("    Derived Onion:  {}", bundle.onion);
    println!("    Client-Auth Key: {:?}", bundle.client_auth_pub_key_hex);
    println!("    Verification:   {:?}", bundle.short_verification_code());

    Ok(())
}
```

---

## 🎯 Next Steps

* Learn how wire frames are cell-aligned in **[Wire Protocol & Traffic Padding](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Wire-Protocol-&-Traffic-Padding.md)**.
* Understand the multi-circuit transfer pipeline in **[CTP & Fountain Transfer Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/CTP-Fountain-Transfer-Architecture.md)**.
* Explore the underlying security model in **[Security Architecture & Threat Model](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Security-Architecture-&-Threat-Model.md)**.
