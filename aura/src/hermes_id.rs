use anyhow::{anyhow, bail, Result};
use sha3::{Digest, Sha3_256};

/// Represents an unpacked Hermes Identity containing Tor Onion address,
/// optional PGP public key, optional Client-Auth key, and commitment hash.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HermesIdentityBundle {
    pub onion: String,
    pub pub_key_hex: Option<String>,
    pub client_auth_pub_key_hex: Option<String>,
    pub commitment_hex: Option<String>,
    pub version: u8,
}

impl HermesIdentityBundle {
    /// Returns a short 6-digit verification code ("XXX-XXX") derived from the bundle commitment
    /// for out-of-band verification between peers.
    pub fn short_verification_code(&self) -> Option<String> {
        self.commitment_hex.as_ref().and_then(|h| {
            let bytes = hex::decode(h).ok()?;
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(bundle_commitment_fingerprint(&arr))
            } else {
                None
            }
        })
    }
}

const HERMES_PREFIX: &str = "hermes:";
pub const HERMES_ID_VERSION: u8 = 2;
pub const HERMES_ID_PAYLOAD_LEN: usize = 97;

// Backward-compatibility aliases
pub const HERMES_ID_V2_VERSION: u8 = HERMES_ID_VERSION;
pub const HERMES_ID_V2_PAYLOAD_LEN: usize = HERMES_ID_PAYLOAD_LEN;

/// Simple CRC32 checksum for Hermes ID integrity validation.
pub fn crc32(data: &[u8]) -> u32 {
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

pub fn base32_encode(data: &[u8]) -> String {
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

pub fn base32_decode(s: &str) -> Result<Vec<u8>> {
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

/// Derives the 32-byte Ed25519 public key from a 56-character v3 `.onion` address.
pub fn onion_pubkey_from_address(onion: &str) -> Result<[u8; 32]> {
    let clean = onion.trim().to_lowercase();
    let host = clean.strip_suffix(".onion").unwrap_or(&clean);
    if host.len() != 56 {
        bail!("Invalid onion address length: expected 56 characters, got {}", host.len());
    }
    let decoded = base32_decode(host)?;
    if decoded.len() < 32 {
        bail!("Decoded onion address too short");
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&decoded[0..32]);
    Ok(pk)
}

/// Computes a standard 56-character Tor v3 `.onion` address from a 32-byte Ed25519 public key.
/// Follows the official Tor v3 specification: base32(pubkey[32] || checksum[2] || version[1]) + ".onion".
pub fn onion_address_from_pubkey(pubkey: &[u8; 32]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(pubkey);
    hasher.update(&[0x03]);
    let hash = hasher.finalize();

    let mut raw = [0u8; 35];
    raw[0..32].copy_from_slice(pubkey);
    raw[32..34].copy_from_slice(&hash[0..2]);
    raw[34] = 0x03;

    format!("{}.onion", base32_encode(&raw))
}

/// Computes the 32-byte cryptographic bundle commitment hash using SHA3-256.
/// Formula: SHA3-256("hermes-id-v2" || onion_pk || pgp_fingerprint || noise_static_pubkey || client_auth_pubkey)
pub fn compute_bundle_commitment(
    onion_pk: &[u8; 32],
    pgp_fingerprint: &[u8],
    noise_static_pubkey: &[u8; 32],
    client_auth_pubkey: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"hermes-id-v2");
    hasher.update(onion_pk);
    hasher.update(pgp_fingerprint);
    hasher.update(noise_static_pubkey);
    hasher.update(client_auth_pubkey);
    let hash = hasher.finalize();
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&hash);
    commitment
}

/// Formats a 32-byte bundle commitment into a short human-verifiable 6-digit code ("XXX-XXX")
/// for basic out-of-band verification between peers.
pub fn bundle_commitment_fingerprint(commitment: &[u8; 32]) -> String {
    let val = u32::from_be_bytes([commitment[0], commitment[1], commitment[2], commitment[3]]) % 1_000_000;
    format!("{:03}-{:03}", val / 1000, val % 1000)
}

/// Formats a 32-byte bundle commitment into a high-entropy 64-bit Short Authentication String
/// ("XXXX-XXXX-XXXX-XXXX") providing 64 bits of security against brute-force grinding attacks.
pub fn bundle_commitment_sas(commitment: &[u8; 32]) -> String {
    let hex_str = hex::encode(&commitment[0..8]);
    format!("{}-{}-{}-{}", &hex_str[0..4], &hex_str[4..8], &hex_str[8..12], &hex_str[12..16])
}

/// Generates a fresh random Curve25519 keypair using OS CSPRNG (`OsRng`).
pub fn generate_curve25519_keypair() -> ([u8; 32], [u8; 32]) {
    use rand::RngCore;
    use tor_llcrypto::pk::curve25519::{PublicKey as Curve25519PublicKey, StaticSecret};
    use zeroize::Zeroize;

    let mut raw_scalar = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw_scalar);
    let secret = StaticSecret::from(raw_scalar);
    raw_scalar.zeroize();
    let public = Curve25519PublicKey::from(&secret);
    (*secret.as_bytes(), *public.as_bytes())
}

/// Encodes an onion address, Tor client-auth public key, and bundle commitment hash
/// into the canonical 97-byte Hermes ID string.
/// Format: `hermes:<base32_blocks>-<crc32_hex>`
/// Total grouped length: ~190 characters (strictly <= 200 characters).
pub fn format_hermes_id(
    onion: &str,
    client_auth_pubkey: &[u8; 32],
    bundle_commitment: &[u8; 32],
) -> Result<String> {
    let onion_pk = onion_pubkey_from_address(onion)?;

    let mut payload = Vec::with_capacity(HERMES_ID_PAYLOAD_LEN);
    payload.push(HERMES_ID_VERSION);
    payload.extend_from_slice(&onion_pk);
    payload.extend_from_slice(client_auth_pubkey);
    payload.extend_from_slice(bundle_commitment);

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

/// Convenience function that computes the bundle commitment from identities and formats the Hermes ID.
pub fn create_hermes_id(
    onion: &str,
    pgp_fingerprint: &[u8],
    noise_static_pubkey: &[u8; 32],
    client_auth_pubkey: &[u8; 32],
) -> Result<String> {
    let onion_pk = onion_pubkey_from_address(onion)?;
    let commitment = compute_bundle_commitment(&onion_pk, pgp_fingerprint, noise_static_pubkey, client_auth_pubkey);
    format_hermes_id(onion, client_auth_pubkey, &commitment)
}

/// Computes the canonical 97-byte Hermes ID directly from PGP public key bytes and onion address.
/// Uses explicit node Curve25519 public keys when supplied, or fresh CSPRNG Curve25519 keys when omitted
/// (never derives keys deterministically from public PGP fingerprints).
pub fn create_hermes_id_from_pgp(
    onion: &str,
    pgp_pubkey_bytes: &[u8],
    client_auth_opt: Option<&[u8; 32]>,
    noise_pub_opt: Option<&[u8; 32]>,
) -> Result<String> {
    let pgp_fp = crate::public_key_fingerprint(&crate::PublicKey { bytes: pgp_pubkey_bytes.to_vec() })?;

    let client_auth: [u8; 32] = match client_auth_opt {
        Some(k) => *k,
        None => {
            let (_sk, pk) = generate_curve25519_keypair();
            pk
        }
    };

    let noise_pub: [u8; 32] = match noise_pub_opt {
        Some(k) => *k,
        None => {
            let (_sk, pk) = generate_curve25519_keypair();
            pk
        }
    };

    create_hermes_id(onion, &pgp_fp, &noise_pub, &client_auth)
}

/// Convenience function that takes a PGP public key hex string and onion address
/// to format the canonical 97-byte Hermes ID.
pub fn format_hermes_id_from_hex(onion: &str, pub_key_hex: &str) -> Result<String> {
    let pub_key_bytes = hex::decode(pub_key_hex.trim())
        .map_err(|e| anyhow!("Invalid PGP public key hex: {e}"))?;
    create_hermes_id_from_pgp(onion, &pub_key_bytes, None, None)
}

/// Backward-compatibility alias for format_hermes_id.
pub fn format_hermes_id_v2(
    onion: &str,
    client_auth_pubkey: &[u8; 32],
    bundle_commitment: &[u8; 32],
) -> Result<String> {
    format_hermes_id(onion, client_auth_pubkey, bundle_commitment)
}

/// Parses a canonical Hermes ID string or fallback bare `.onion` address.
pub fn parse_hermes_id(input: &str) -> Result<HermesIdentityBundle> {
    let trimmed = input.trim();

    // Direct onion address fallback
    if trimmed.ends_with(".onion") && !trimmed.contains(':') {
        return Ok(HermesIdentityBundle {
            onion: trimmed.to_lowercase(),
            pub_key_hex: None,
            client_auth_pub_key_hex: None,
            commitment_hex: None,
            version: HERMES_ID_VERSION,
        });
    }

    let without_prefix = if let Some(rest) = trimmed.strip_prefix("hermes:v2-") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("hermes://v2-") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix(HERMES_PREFIX) {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("hermes://") {
        rest
    } else {
        trimmed
    };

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

    if raw_payload.is_empty() {
        bail!("Hermes ID payload empty");
    }

    let version = raw_payload[0];
    if version != HERMES_ID_VERSION {
        bail!("Unsupported Hermes ID version: {version}");
    }

    if raw_payload.len() != HERMES_ID_PAYLOAD_LEN {
        bail!(
            "Hermes ID payload invalid length: expected {} bytes, got {}",
            HERMES_ID_PAYLOAD_LEN,
            raw_payload.len()
        );
    }

    let mut onion_pk = [0u8; 32];
    onion_pk.copy_from_slice(&raw_payload[1..33]);
    let onion = onion_address_from_pubkey(&onion_pk);

    let client_auth_hex = hex::encode(&raw_payload[33..65]);
    let commitment_hex = hex::encode(&raw_payload[65..97]);

    Ok(HermesIdentityBundle {
        onion,
        pub_key_hex: None,
        client_auth_pub_key_hex: Some(client_auth_hex),
        commitment_hex: Some(commitment_hex),
        version: HERMES_ID_VERSION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_onion_pubkey_roundtrip() {
        let pubkey = [42u8; 32];
        let onion = onion_address_from_pubkey(&pubkey);
        assert!(onion.ends_with(".onion"));
        assert_eq!(onion.len(), 62); // 56 chars + ".onion"
        let extracted_pk = onion_pubkey_from_address(&onion).expect("Extracting pubkey failed");
        assert_eq!(extracted_pk, pubkey);
    }

    #[test]
    fn test_canonical_hermes_id_roundtrip() {
        let onion_pk = [0x55u8; 32];
        let onion = onion_address_from_pubkey(&onion_pk);
        let client_auth = [0x77u8; 32];
        let commitment = [0x99u8; 32];

        let id_str = format_hermes_id(&onion, &client_auth, &commitment).expect("format failed");
        assert!(id_str.starts_with("hermes:"));
        assert!(
            id_str.len() <= 200,
            "ID length exceeds 200 character grouped constraint: {}",
            id_str.len()
        );

        let parsed = parse_hermes_id(&id_str).expect("parse failed");
        assert_eq!(parsed.onion, onion);
        assert_eq!(parsed.version, HERMES_ID_VERSION);
        assert_eq!(parsed.client_auth_pub_key_hex.as_deref(), Some(hex::encode(client_auth).as_str()));
        assert_eq!(parsed.commitment_hex.as_deref(), Some(hex::encode(commitment).as_str()));
        assert!(parsed.pub_key_hex.is_none());

        let verification_code = parsed.short_verification_code().expect("Verification code present");
        assert_eq!(verification_code.len(), 7); // "XXX-XXX"
        assert_eq!(verification_code, bundle_commitment_fingerprint(&commitment));

        let sas_code = bundle_commitment_sas(&commitment);
        assert_eq!(sas_code.len(), 19); // 16 hex chars + 3 hyphens
    }

    #[test]
    fn test_create_hermes_id_helper() {
        let onion_pk = [0x88u8; 32];
        let onion = onion_address_from_pubkey(&onion_pk);
        let pgp_fp = [0x11u8; 32];
        let noise_pk = [0x22u8; 32];
        let client_auth = [0x33u8; 32];

        let id_str = create_hermes_id(&onion, &pgp_fp, &noise_pk, &client_auth).unwrap();
        assert!(id_str.starts_with("hermes:"));

        let parsed = parse_hermes_id(&id_str).unwrap();
        assert_eq!(parsed.onion, onion);
        assert_eq!(parsed.version, HERMES_ID_VERSION);
        assert_eq!(parsed.client_auth_pub_key_hex.as_deref(), Some(hex::encode(client_auth).as_str()));

        let expected_commitment = compute_bundle_commitment(&onion_pk, &pgp_fp, &noise_pk, &client_auth);
        assert_eq!(parsed.commitment_hex.as_deref(), Some(hex::encode(expected_commitment).as_str()));
    }

    #[test]
    fn test_bundle_commitment_reproducible() {
        let onion_pk = [0x01u8; 32];
        let pgp_fp = [0x11u8; 32];
        let noise_pk = [0x22u8; 32];
        let client_auth = [0x33u8; 32];

        let c1 = compute_bundle_commitment(&onion_pk, &pgp_fp, &noise_pk, &client_auth);
        let c2 = compute_bundle_commitment(&onion_pk, &pgp_fp, &noise_pk, &client_auth);
        assert_eq!(c1, c2);

        let client_auth_alt = [0x44u8; 32];
        let c3 = compute_bundle_commitment(&onion_pk, &pgp_fp, &noise_pk, &client_auth_alt);
        assert_ne!(c1, c3);

        // Changing onion_pk must invalidate the commitment to prevent rendezvous substitution
        let onion_alt = [0x99u8; 32];
        let c4 = compute_bundle_commitment(&onion_alt, &pgp_fp, &noise_pk, &client_auth);
        assert_ne!(c1, c4);

        // Generating Hermes ID without explicit keys uses CSPRNG rather than deterministic PGP derivation
        let id_pub = [0x55u8; 32];
        let id = crate::create_identity("p", "csprng@hermes.test", "ecc").unwrap();
        let onion = onion_address_from_pubkey(&id_pub);
        let h1 = create_hermes_id_from_pgp(&onion, &id.public_key.bytes, None, None).unwrap();
        let h2 = create_hermes_id_from_pgp(&onion, &id.public_key.bytes, None, None).unwrap();
        assert_ne!(h1, h2, "Unbound Curve25519 keys must come from CSPRNG, not deterministic PGP FP");
    }

    #[test]
    fn test_parse_rejects_unsupported_version() {
        // Build payload with version 3
        let raw = vec![3u8; 97];
        let check = crc32(&raw);
        let encoded = base32_encode(&raw);
        let bad_id = format!("hermes:{encoded}-{check:08x}");
        let err = parse_hermes_id(&bad_id).unwrap_err();
        assert!(err.to_string().contains("Unsupported Hermes ID version: 3"));
    }

    #[test]
    fn test_plain_onion_fallback() {
        let onion = "example234567890abcdef.onion";
        let parsed = parse_hermes_id(onion).expect("Parsing bare onion failed");
        assert_eq!(parsed.onion, onion);
        assert!(parsed.pub_key_hex.is_none());
        assert_eq!(parsed.version, HERMES_ID_VERSION);
    }
}
