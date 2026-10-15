# Hermes ID Specification

This document defines the **Hermes ID** URI scheme, binary layout, Base32 encoding, and CRC32 checksum verification implemented in `aura::hermes_id`.

---

## 🎯 1. Motivation

To establish an end-to-end encrypted session in Hermes, a client requires two pieces of cryptographic information from a prospective peer:
1. **Network Address:** A 56-character v3 Tor Onion service hostname (`<hs_id>.onion`).
2. **Cryptographic Identity:** An OpenPGP public key certificate used to sign and encrypt application data.

Asking users to independently copy, paste, and verify both a 56-character string and a multiline PGP armored public key is error-prone and degrades usability. Standard Bech32m has a 90-character limit and cannot encapsulate binary public keys.

**Hermes ID** solves this by bundling both items into a single, verifiable, URL-safe string.

---

## 📐 2. String Format Specification

A Hermes ID is represented as a URI prefixed with `hermes:` followed by a Base32-encoded payload and an 8-character CRC32 hexadecimal checksum separated by a hyphen (`-`):

```text
hermes:<base32_encoded_payload>-<crc32_hex>
```

*Example Format:*
```text
hermes:aeaqeaz2gk5...qaa-a1b2c3d4
```

---

## 🧩 3. Binary Payload Structure

Before Base32 encoding, the binary payload is packed into contiguous bytes:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Version (1B)  | Onion Len(1B) |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                     Onion Address String                      |
|                  (Onion Len bytes, ASCII)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Raw PGP Public Key Bytes                    +
|                      (Remainder of bytes)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Field Definitions

| Field | Length | Type | Description |
|---|---|---|---|
| **Version** | 1 Byte | `u8` | Format version identifier (currently `1`). |
| **Onion Len** | 1 Byte | `u8` | Byte length of the `.onion` address string (e.g., 62 for `...onion`). |
| **Onion String** | `N` Bytes | ASCII String | The full, lowercase `.onion` address. |
| **PGP Public Key** | Remainder | Binary | The raw OpenPGP public key bytes (from `cert.to_vec()`). |

---

## 🔤 4. Base32 Encoding Scheme

The packed binary payload is encoded using standard **RFC 4648 Base32** (lowercase):
```text
Alphabet: abcdefghijklmnopqrstuvwxyz234567
```

Padding characters (`=`) are omitted to keep the string compact and clean for copy-paste operations.

---

## 🔍 5. CRC32 Checksum Validation

To protect against truncation, transcription errors, or corrupted QR codes, a **CRC32 checksum** is computed across the unencoded binary payload using the standard polynomial:

$$\text{Polynomial: } \mathtt{0xEDB88320}$$

* **Algorithm:**
  1. Initialize `crc = 0xFFFFFFFF`.
  2. For each byte in binary payload, update CRC.
  3. Finalize: `!crc`.
  4. Format the resulting `u32` as an 8-character lowercase hexadecimal string (`format!("{:08x}", crc)`).
* **Validation:** When parsing, if the CRC32 of the decoded Base32 payload does not match the checksum in the string, decoding is aborted immediately.

---

## 💻 6. Rust Usage Example

```rust
use anyhow::Result;
use aura::hermes_id::{format_hermes_id, parse_hermes_id};

fn main() -> Result<()> {
    let onion_address = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53yd.onion";
    let pub_key_hex = "990145a8f..."; // Hex-encoded OpenPGP public key

    // 1. Pack into unified Hermes ID handle
    let hermes_id = format_hermes_id(onion_address, pub_key_hex)?;
    println!("[+] Generated Hermes ID:\n{}", hermes_id);

    // 2. Parse and validate Hermes ID
    let bundle = parse_hermes_id(&hermes_id)?;
    println!("[+] Successfully decoded Hermes ID:");
    println!("    Version: {}", bundle.version);
    println!("    Onion:   {}", bundle.onion);
    println!("    PubKey:  {} characters", bundle.pub_key_hex.unwrap().len());

    // 3. Verify that bit corruption is rejected
    let corrupted_id = format!("{}x", &hermes_id[..hermes_id.len() - 1]);
    assert!(parse_hermes_id(&corrupted_id).is_err());
    println!("[+] Corruption check verified: invalid checksum rejected.");

    Ok(())
}
```

---

## 🎯 Next Steps

* Return to the **[Wiki Home](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Home.md)**.
* Explore the **[Developer Integration Guide](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Developer-Integration-Guide.md)** to see how to build apps using this identity system.
