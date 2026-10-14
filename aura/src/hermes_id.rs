use anyhow::{anyhow, bail, Result};

/// Represents an unpacked Hermes Identity containing both the Tor Onion address
/// and the PGP Public Key.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HermesIdentityBundle {
    pub onion: String,
    pub pub_key_hex: Option<String>,
    pub version: u8,
}

const HERMES_PREFIX: &str = "hermes:";
const HERMES_ID_VERSION: u8 = 1;

/// Simple CRC32 checksum for Hermes ID integrity validation.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (!((crc & 1) == 0)) as u32;
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(mask)));
        }
    }
    !crc
}

// RFC 4648 Base32 alphabet (lowercase)
const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u64 = 0;
    let mut bits_left = 0;

    for &b in data {
        buffer = (buffer << 8) | u64::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let index = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[index] as char);
        }
    }

    if bits_left > 0 {
        let index = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[index] as char);
    }

    out
}

fn base32_decode(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u64 = 0;
    let mut bits_left = 0;

    for ch in s.chars() {
        let val = match ch {
            'a'..='z' => (ch as u8) - b'a',
            'A'..='Z' => (ch as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => bail!("Invalid Base32 character in Hermes ID: '{ch}'"),
        };

        buffer = (buffer << 5) | u64::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    Ok(out)
}

/// Encodes an onion address and PGP public key (hex) into a unified Hermes ID string.
/// Format: `hermes:<base32_blocks>-<crc32_hex>`
pub fn format_hermes_id(onion: &str, pub_key_hex: &str) -> Result<String> {
    let clean_onion = onion.trim().to_lowercase();
    if !clean_onion.ends_with(".onion") {
        bail!("Invalid onion address (must end with .onion)");
    }

    let pub_key_bytes = hex::decode(pub_key_hex.trim())
        .map_err(|e| anyhow!("Invalid PGP public key hex: {e}"))?;

    let mut payload = Vec::new();
    payload.push(HERMES_ID_VERSION);

    // Onion string length and bytes
    let onion_bytes = clean_onion.as_bytes();
    if onion_bytes.len() > 255 {
        bail!("Onion address too long");
    }
    payload.push(onion_bytes.len() as u8);
    payload.extend_from_slice(onion_bytes);

    // Public key bytes
    if pub_key_bytes.len() > 65535 {
        bail!("Public key too large");
    }
    payload.extend_from_slice(&(pub_key_bytes.len() as u16).to_be_bytes());
    payload.extend_from_slice(&pub_key_bytes);

    // Calculate checksum
    let check = crc32(&payload);
    let encoded_body = base32_encode(&payload);

    // Group into blocks of 8 for readability
    let mut grouped = String::new();
    for (i, ch) in encoded_body.chars().enumerate() {
        if i > 0 && i % 8 == 0 {
            grouped.push('-');
        }
        grouped.push(ch);
    }

    Ok(format!("{HERMES_PREFIX}{grouped}-{check:08x}"))
}

/// Parses a Hermes ID or fallback bare .onion address.
pub fn parse_hermes_id(input: &str) -> Result<HermesIdentityBundle> {
    let trimmed = input.trim();

    // Direct onion address fallback
    if trimmed.ends_with(".onion") && !trimmed.contains(':') {
        return Ok(HermesIdentityBundle {
            onion: trimmed.to_lowercase(),
            pub_key_hex: None,
            version: HERMES_ID_VERSION,
        });
    }

    let without_prefix = trimmed
        .strip_prefix(HERMES_PREFIX)
        .or_else(|| trimmed.strip_prefix("hermes://"))
        .unwrap_or(trimmed);

    // Split body and checksum (last token after final hyphen)
    let last_hyphen = without_prefix
        .rfind('-')
        .ok_or_else(|| anyhow!("Malformed Hermes ID: missing checksum delimiter"))?;

    let body_part = &without_prefix[..last_hyphen];
    let check_part = &without_prefix[last_hyphen + 1..];

    let expected_check = u32::from_str_radix(check_part, 16)
        .map_err(|_| anyhow!("Invalid checksum format in Hermes ID"))?;

    let clean_base32: String = body_part.chars().filter(|c| *c != '-').collect();
    let raw_payload = base32_decode(&clean_base32)?;

    let actual_check = crc32(&raw_payload);
    if actual_check != expected_check {
        bail!("Hermes ID checksum mismatch (ID may be corrupted or mistyped)");
    }

    if raw_payload.len() < 4 {
        bail!("Hermes ID payload too short");
    }

    let version = raw_payload[0];
    let onion_len = raw_payload[1] as usize;
    if raw_payload.len() < 2 + onion_len + 2 {
        bail!("Hermes ID payload corrupted");
    }

    let onion = String::from_utf8(raw_payload[2..2 + onion_len].to_vec())
        .map_err(|_| anyhow!("Invalid UTF-8 onion string in Hermes ID"))?;

    let key_len_offset = 2 + onion_len;
    let key_len = u16::from_be_bytes([raw_payload[key_len_offset], raw_payload[key_len_offset + 1]]) as usize;

    let key_bytes_offset = key_len_offset + 2;
    if raw_payload.len() < key_bytes_offset + key_len {
        bail!("Hermes ID public key truncated");
    }

    let pub_key_raw = &raw_payload[key_bytes_offset..key_bytes_offset + key_len];
    let pub_key_hex = hex::encode(pub_key_raw);

    Ok(HermesIdentityBundle {
        onion,
        pub_key_hex: Some(pub_key_hex),
        version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hermes_id_roundtrip() {
        let onion = "v7w62s6zkwj7x3m6qy4x3q2x2q2x2q2x2q2x2q2x2q2x2q2x2q2x2q2d.onion";
        let pub_key = "9901beefcafedeadbeefcafedeadbeefcafedeadbeefcafedeadbeefcafedead";
        
        let formatted = format_hermes_id(onion, pub_key).expect("Formatting failed");
        assert!(formatted.starts_with("hermes:"));

        let parsed = parse_hermes_id(&formatted).expect("Parsing failed");
        assert_eq!(parsed.onion, onion);
        assert_eq!(parsed.pub_key_hex.as_deref(), Some(pub_key));
    }

    #[test]
    fn test_plain_onion_fallback() {
        let onion = "example234567890abcdef.onion";
        let parsed = parse_hermes_id(onion).expect("Parsing bare onion failed");
        assert_eq!(parsed.onion, onion);
        assert!(parsed.pub_key_hex.is_none());
    }
}
