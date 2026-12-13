use anyhow::Result;
use rand::RngCore;
use sequoia_openpgp::cert::prelude::*;
use sequoia_openpgp::crypto::Password;
use sequoia_openpgp::serialize::SerializeInto;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{LazyLock, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod mesh_engine;
pub mod geoip;
pub mod hermes_id;
pub mod memory_guard;
pub mod session;
pub mod offline_queue;
pub mod transfer;
pub mod licensing;

pub use hex;
pub use memory_guard::{protect_process, MaskedMemory};
pub use rand;
pub use zeroize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub bytes: Vec<u8>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateKey {
    pub bytes: Vec<u8>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    #[zeroize(skip)]
    pub public_key: PublicKey,
    masked_key: MaskedMemory,
}

impl Identity {
    /// Constructs an `Identity`, XOR-masking the OpenPGP private key bytes and zeroizing the caller's owned copy.
    pub fn new(public_key: PublicKey, mut private_key: PrivateKey) -> Self {
        let masked_key = MaskedMemory::new(&private_key.bytes);
        private_key.zeroize();
        Self {
            public_key,
            masked_key,
        }
    }

    /// Constructs an `Identity` by masking a borrowed private key reference.
    pub fn from_keys(public_key: PublicKey, private_key: &PrivateKey) -> Self {
        let masked_key = MaskedMemory::new(&private_key.bytes);
        Self {
            public_key,
            masked_key,
        }
    }

    /// Unmasks the private key into a temporary `Zeroizing<PrivateKey>` wiped on drop.
    pub fn unmask_private_key(&self) -> Zeroizing<PrivateKey> {
        let mut unmasked = self.masked_key.unmask();
        let moved = std::mem::take(&mut *unmasked);
        Zeroizing::new(PrivateKey { bytes: moved })
    }
}

/// Creates a new OpenPGP identity, its secret keys protected by `passphrase`.
/// Returns a new Identity struct containing the public key and XOR-masked private key.
/// `algo` selects the key suite: "rsa" (RSA-4096), "nist" (NIST P-384), anything else Cv25519.
pub fn create_identity(passphrase: &str, user_id: &str, algo: &str) -> Result<Identity> {
    let password = Password::from(passphrase);

    let suite = match algo {
        "rsa" => CipherSuite::RSA4k,
        "nist" => CipherSuite::P384,
        _ => CipherSuite::Cv25519,
    };

    let (cert, _) = CertBuilder::new()
        .add_userid(user_id)
        .set_cipher_suite(suite)
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .set_password(Some(password))
        .generate()?;

    let private_bytes = Zeroizing::new(cert.as_tsk().to_vec()?);
    let public_bytes = cert.to_vec()?;

    let masked_key = MaskedMemory::new(&private_bytes);
    Ok(Identity {
        public_key: PublicKey { bytes: public_bytes },
        masked_key,
    })
}

/// Extracts the public key from an OpenPGP private key (TSK).
pub fn extract_public_key_from_private(privkey: &PrivateKey) -> Result<PublicKey> {
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;
    let cert = Cert::from_bytes(&privkey.bytes)?;
    let pub_bytes = cert.to_vec()?;
    Ok(PublicKey { bytes: pub_bytes })
}

/// Encrypts a file at `in_path`, writes ciphertext to `out_path` using given recipients' public keys.
pub fn encrypt_file(in_path: &Path, out_path: &Path, recipients_pubkeys: &[PublicKey]) -> Result<()> {
    use sequoia_openpgp::serialize::stream::{Message, Encryptor, LiteralWriter};
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::policy::StandardPolicy;
    use std::fs::File;

    ensure_distinct(in_path, out_path)?;
    let p = &StandardPolicy::new();
    let mut certs = Vec::new();
    for pk in recipients_pubkeys {
        certs.push(Cert::from_bytes(&pk.bytes)?);
    }
    let mut in_file = File::open(in_path)?;

    let mut sink = File::create(out_path)?;
    let message = Message::new(&mut sink);

    let mut recipients = Vec::new();
    for cert in &certs {
        for ka in cert.keys().with_policy(p, None).supported().for_transport_encryption() {
            recipients.push(ka.clone());
        }
    }

    if recipients.is_empty() {
        anyhow::bail!("The recipient key has no usable encryption subkey");
    }
    let message = Encryptor::for_recipients(message, recipients).build()?;
    let mut writer = LiteralWriter::new(message).build()?;
    std::io::copy(&mut in_file, &mut writer)?;
    writer.finalize()?;

    Ok(())
}

enum KeyUse {
    Sign,
    Decrypt,
}

/// Find the secret subkey for `usage` and unlock it with `passphrase` (ignored for unprotected keys).
fn unlock_keypair(private_key: &PrivateKey, passphrase: &str, usage: KeyUse) -> Result<sequoia_openpgp::crypto::KeyPair> {
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::policy::StandardPolicy;

    let p = &StandardPolicy::new();
    let cert = Cert::from_bytes(&private_key.bytes)?;
    let keys = cert.keys().with_policy(p, None).secret().supported();
    let candidates: Vec<_> = match usage {
        KeyUse::Sign => keys.for_signing().collect(),
        KeyUse::Decrypt => keys.for_transport_encryption().collect(),
    };
    for ka in candidates {
        let mut key = ka.key().clone();
        if key.secret().is_encrypted() {
            let key_ref = key.clone();
            key.secret_mut()
                .decrypt_in_place(&key_ref, &Password::from(passphrase))
                .map_err(|_| anyhow::anyhow!("Wrong passphrase for this identity's private key"))?;
        }
        if let Ok(kp) = key.into_keypair() {
            return Ok(kp);
        }
    }
    match usage {
        KeyUse::Sign => anyhow::bail!("This identity has no usable signing key"),
        KeyUse::Decrypt => anyhow::bail!("This identity has no usable decryption key"),
    }
}

/// Refuse to read and write the same file: creating the output would truncate the input first.
fn ensure_distinct(in_path: &Path, out_path: &Path) -> Result<()> {
    let same = match (in_path.canonicalize(), out_path.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => in_path == out_path,
    };
    if same {
        anyhow::bail!("Input and output must be different files");
    }
    Ok(())
}

struct DecryptHelper {
    keypair: sequoia_openpgp::crypto::KeyPair,
}

impl sequoia_openpgp::parse::stream::DecryptionHelper for DecryptHelper {
    fn decrypt(
        &mut self,
        pkesks: &[sequoia_openpgp::packet::PKESK],
        _skesks: &[sequoia_openpgp::packet::SKESK],
        sym_algo: Option<sequoia_openpgp::types::SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<sequoia_openpgp::types::SymmetricAlgorithm>, &sequoia_openpgp::crypto::SessionKey) -> bool,
    ) -> sequoia_openpgp::Result<Option<sequoia_openpgp::cert::Cert>> {
        for pkesk in pkesks {
            if let Some((algo, session_key)) = pkesk.decrypt(&mut self.keypair, sym_algo) {
                if decrypt(algo, &session_key) {
                    return Ok(None);
                }
            }
        }
        anyhow::bail!("This message was not encrypted to your key")
    }
}

impl sequoia_openpgp::parse::stream::VerificationHelper for DecryptHelper {
    fn get_certs(&mut self, _ids: &[sequoia_openpgp::KeyHandle]) -> sequoia_openpgp::Result<Vec<sequoia_openpgp::cert::Cert>> {
        Ok(Vec::new()) // Signature verification ignored for simple decryption
    }

    fn check(&mut self, _structure: sequoia_openpgp::parse::stream::MessageStructure) -> sequoia_openpgp::Result<()> {
        Ok(())
    }
}

/// Encrypts an in-memory message using given recipients' public keys.
pub fn encrypt_message(payload: &[u8], recipients_pubkeys: &[PublicKey]) -> Result<Vec<u8>> {
    use sequoia_openpgp::serialize::stream::{Message, Encryptor, LiteralWriter};
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::policy::StandardPolicy;

    let p = &StandardPolicy::new();
    let mut certs = Vec::new();
    for pk in recipients_pubkeys {
        certs.push(Cert::from_bytes(&pk.bytes)?);
    }

    let mut sink = Vec::new();
    let message = Message::new(&mut sink);

    let mut recipients = Vec::new();
    for cert in &certs {
        for ka in cert.keys().with_policy(p, None).supported().for_transport_encryption() {
            recipients.push(ka.clone());
        }
    }

    if recipients.is_empty() {
        anyhow::bail!("The recipient key has no usable encryption subkey");
    }
    let message = Encryptor::for_recipients(message, recipients).build()?;
    let mut writer = LiteralWriter::new(message).build()?;
    std::io::copy(&mut std::io::Cursor::new(payload), &mut writer)?;
    writer.finalize()?;

    Ok(sink)
}

/// Decrypts an in-memory message using a private key.
pub fn decrypt_message(payload: &[u8], private_key: &PrivateKey, passphrase: &str) -> Result<Vec<u8>> {
    use sequoia_openpgp::parse::stream::DecryptorBuilder;
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::policy::StandardPolicy;

    let p = &StandardPolicy::new();
    let keypair = unlock_keypair(private_key, passphrase, KeyUse::Decrypt)?;
    let helper = DecryptHelper { keypair };

    let mut decryptor = DecryptorBuilder::from_bytes(payload)?.with_policy(p, None, helper)?;

    let mut out_sink = Vec::new();
    std::io::copy(&mut decryptor, &mut out_sink)?;

    Ok(out_sink)
}

/// Decrypts a file at `in_path` using a private key, writes plaintext to `out_path`.
pub fn decrypt_file(in_path: &Path, out_path: &Path, private_key: &PrivateKey, passphrase: &str) -> Result<()> {
    use sequoia_openpgp::parse::stream::DecryptorBuilder;
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::policy::StandardPolicy;
    use std::fs::File;

    ensure_distinct(in_path, out_path)?;

    let p = &StandardPolicy::new();
    let keypair = unlock_keypair(private_key, passphrase, KeyUse::Decrypt)?;
    let helper = DecryptHelper { keypair };

    let in_file = File::open(in_path)?;
    let mut decryptor = DecryptorBuilder::from_reader(in_file)?.with_policy(p, None, helper)?;

    let mut out_file = File::create(out_path)?;
    if let Err(e) = std::io::copy(&mut decryptor, &mut out_file) {
        // Never leave unauthenticated partial plaintext behind.
        drop(out_file);
        let _ = std::fs::remove_file(out_path);
        return Err(e.into());
    }

    Ok(())
}


/// Signs a message (or file) with a private key. Returns signature bytes.
pub fn sign_message(message: &[u8], private_key: &PrivateKey, passphrase: &str) -> Result<Vec<u8>> {
    use sequoia_openpgp::serialize::stream::{Message, Signer};
    use std::io::Write;

    let keypair = unlock_keypair(private_key, passphrase, KeyUse::Sign)?;

    let mut sink = Vec::new();
    {
        let msg = Message::new(&mut sink);
        let mut signer = Signer::new(msg, keypair)?.detached().build()?;
        signer.write_all(message)?;
        signer.finalize()?;
    }

    Ok(sink)
}

struct VerifyHelper {
    cert: sequoia_openpgp::cert::Cert,
}

impl sequoia_openpgp::parse::stream::VerificationHelper for VerifyHelper {
    fn get_certs(&mut self, _ids: &[sequoia_openpgp::KeyHandle]) -> sequoia_openpgp::Result<Vec<sequoia_openpgp::cert::Cert>> {
        Ok(vec![self.cert.clone()])
    }

    fn check(&mut self, structure: sequoia_openpgp::parse::stream::MessageStructure) -> sequoia_openpgp::Result<()> {
        let mut valid = false;
        for layer in structure.into_iter() {
            if let sequoia_openpgp::parse::stream::MessageLayer::SignatureGroup { results } = layer {
                if results.into_iter().any(|r| r.is_ok()) {
                    valid = true;
                }
            }
        }
        if valid {
            Ok(())
        } else {
            anyhow::bail!("Signature verification failed")
        }
    }
}

/// Verifies `message` + `signature` with a public key. Returns true if valid.
pub fn verify_message(message: &[u8], signature: &[u8], public_key: &PublicKey) -> Result<bool> {
    use sequoia_openpgp::parse::stream::DetachedVerifierBuilder;
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;
    use sequoia_openpgp::policy::StandardPolicy;

    let p = &StandardPolicy::new();
    let cert = Cert::from_bytes(&public_key.bytes)?;
    let helper = VerifyHelper { cert };

    let mut verifier = DetachedVerifierBuilder::from_bytes(signature)?
        .with_policy(p, None, helper)?;
    verifier.verify_bytes(message)?;

    Ok(true)
}

/// Extracts and normalizes the OpenPGP certificate fingerprint to a 32-byte cryptographic identifier.
///
/// If the native certificate fingerprint is 32 bytes (V5/V6 OpenPGP, SHA-256), it is used directly.
/// If the fingerprint is 20 bytes (V4 OpenPGP, SHA-1), it is hashed via SHA3-256 with domain separation
/// to produce a uniform 32-byte collision-resistant identifier without predictable trailing zeros.
pub fn cert_fingerprint_32(cert: &sequoia_openpgp::Cert) -> [u8; 32] {
    let binding = cert.fingerprint();
    let raw = binding.as_bytes();
    if raw.len() == 32 {
        let mut fp = [0u8; 32];
        fp.copy_from_slice(raw);
        fp
    } else {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(b"hermes-openpgp-fp32-v2:");
        hasher.update(raw);
        let digest = hasher.finalize();
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&digest);
        fp
    }
}

/// Extracts and normalizes the fingerprint of a PublicKey to 32 bytes.
pub fn public_key_fingerprint(public_key: &PublicKey) -> Result<[u8; 32]> {
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;
    let cert = Cert::from_bytes(&public_key.bytes)?;
    Ok(cert_fingerprint_32(&cert))
}

/// Constant-time slice comparison to prevent timing side channels on cryptographic identifiers.
#[inline(never)]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    diff == 0
}

/// Signs an envelope binding recipient fingerprint, timestamp, nonce, and payload,
/// bundles it with the detached signature, and encrypts the bundle to the recipient.
///
/// Envelope: `[Recipient PGP Fingerprint (32B) || Timestamp (8B u64 BE) || Nonce (16B) || Payload Len (4B u32 BE) || Payload]`
/// Bundle:   `[Sig Len (4B u32 BE) || Detached Signature (SB) || Envelope (60+NB)]`
/// Ciphertext: OpenPGP encryption of Bundle addressed to `recipient_public_key`.
pub fn pack_authenticated_message(
    payload: &[u8],
    recipient_public_key: &PublicKey,
    sender_private_key: &PrivateKey,
    sender_passphrase: &str,
) -> Result<Vec<u8>> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("System time error: {e}"))?
        .as_secs();
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    pack_authenticated_message_inner(
        payload,
        recipient_public_key,
        sender_private_key,
        sender_passphrase,
        timestamp,
        nonce,
    )
}

/// Internal/configurable variant of `pack_authenticated_message` permitting custom timestamps
/// and nonces for testing (e.g., verifying anti-replay skew rejection).
pub fn pack_authenticated_message_inner(
    payload: &[u8],
    recipient_public_key: &PublicKey,
    sender_private_key: &PrivateKey,
    sender_passphrase: &str,
    timestamp: u64,
    nonce: [u8; 16],
) -> Result<Vec<u8>> {
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;

    // 1. Extract recipient fingerprint (32 bytes normalized)
    let recipient_cert = Cert::from_bytes(&recipient_public_key.bytes)?;
    let recipient_fp = cert_fingerprint_32(&recipient_cert);

    // 2. Build envelope: [Recipient FP (32B) || Timestamp (8B u64 BE) || Nonce (16B) || Payload Len (4B u32 BE) || Payload]
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| anyhow::anyhow!("Payload exceeds maximum u32 length"))?;
    let mut envelope = Zeroizing::new(Vec::with_capacity(60 + payload.len()));
    envelope.extend_from_slice(&recipient_fp);
    envelope.extend_from_slice(&timestamp.to_be_bytes());
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&payload_len.to_be_bytes());
    envelope.extend_from_slice(payload);

    // 3. Detached signature over the envelope
    let signature = sign_message(&envelope, sender_private_key, sender_passphrase)?;
    let sig_len = u32::try_from(signature.len())
        .map_err(|_| anyhow::anyhow!("Signature exceeds maximum u32 length"))?;

    // 4. Bundle: [Sig Len (4B u32 BE) || Detached Signature (SB) || Envelope (60+NB)]
    let mut bundle = Zeroizing::new(Vec::with_capacity(4 + signature.len() + envelope.len()));
    bundle.extend_from_slice(&sig_len.to_be_bytes());
    bundle.extend_from_slice(&signature);
    bundle.extend_from_slice(&envelope);

    // 5. Encrypt bundle to recipient public key
    let ciphertext = encrypt_message(&bundle, std::slice::from_ref(recipient_public_key))?;
    Ok(ciphertext)
}

/// Thread-safe in-memory sliding replay nonce cache for anti-replay defense.
/// Tracks nonces observed within the +/- 300s freshness window.
pub struct ReplayNonceCache {
    seen: HashMap<[u8; 16], u64>,
}

impl Default for ReplayNonceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayNonceCache {
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
        }
    }

    /// Prunes expired nonces and checks whether the given nonce has already been seen.
    /// If not seen, records it with the message's timestamp.
    pub fn check_and_record(&mut self, nonce: [u8; 16], timestamp: u64, now: u64) -> Result<()> {
        self.prune(now);
        if self.seen.contains_key(&nonce) {
            anyhow::bail!("Replayed message: nonce already seen within freshness window");
        }
        self.seen.insert(nonce, timestamp);
        Ok(())
    }

    /// Fast lookup to check if a nonce is currently present in the cache without mutating.
    pub fn contains(&self, nonce: &[u8; 16]) -> bool {
        self.seen.contains_key(nonce)
    }

    /// Prunes entries with timestamps older than the freshness cutoff (now - 300s).
    pub fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(300);
        self.seen.retain(|_, &mut ts| ts >= cutoff);
    }

    /// Clears all entries from the cache (primarily for test resets).
    pub fn clear(&mut self) {
        self.seen.clear();
    }
}

pub static GLOBAL_REPLAY_CACHE: LazyLock<RwLock<ReplayNonceCache>> =
    LazyLock::new(|| RwLock::new(ReplayNonceCache::new()));

/// Resets the global in-memory replay cache.
pub fn reset_replay_cache() {
    let mut cache = match GLOBAL_REPLAY_CACHE.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    cache.clear();
}

/// Decrypts an authenticated message bundle, validates the envelope recipient fingerprint matches
/// the recipient identity, validates freshness within a 300-second skew window, drops replayed
/// envelope nonces, verifies the detached signature against known verified contacts, and returns
/// the verified sender public key and payload.
///
/// Drops the message immediately if sender is unknown or signature verification fails.
pub fn unpack_authenticated_message(
    ciphertext: &[u8],
    recipient_identity: &Identity,
    recipient_passphrase: &str,
    verified_contacts: &[PublicKey],
) -> Result<(PublicKey, Vec<u8>)> {
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;

    // 1. Decrypt outer bundle
    let privkey = recipient_identity.unmask_private_key();
    let bundle = Zeroizing::new(decrypt_message(
        ciphertext,
        &privkey,
        recipient_passphrase,
    )?);

    // 2. Validate bundle bounds and extract signature and envelope
    if bundle.len() < 4 + 60 {
        anyhow::bail!("Bundle too short: corrupt or malformed message");
    }
    let sig_len = u32::from_be_bytes([bundle[0], bundle[1], bundle[2], bundle[3]]) as usize;
    if bundle.len() < 4 + sig_len + 60 {
        anyhow::bail!("Bundle truncated: signature length exceeds message bounds");
    }
    let signature = &bundle[4..4 + sig_len];
    let envelope = &bundle[4 + sig_len..];

    // 3. Parse envelope fields
    if envelope.len() < 60 {
        anyhow::bail!("Envelope too short: malformed envelope header");
    }
    let env_recipient_fp = &envelope[0..32];
    let timestamp = u64::from_be_bytes(envelope[32..40].try_into().unwrap());
    let nonce: [u8; 16] = envelope[40..56].try_into().unwrap();
    let payload_len = u32::from_be_bytes(envelope[56..60].try_into().unwrap()) as usize;

    if envelope.len() != 60 + payload_len {
        anyhow::bail!(
            "Envelope payload length mismatch: expected {}, got {}",
            payload_len,
            envelope.len().saturating_sub(60)
        );
    }
    let payload = &envelope[60..60 + payload_len];

    // 4. Check 1 (Anti-Forwarding): Verify recipient_fp matches recipient identity
    let recipient_cert = Cert::from_bytes(&recipient_identity.public_key.bytes)?;
    let own_fp = cert_fingerprint_32(&recipient_cert);
    if !constant_time_eq(env_recipient_fp, &own_fp) {
        anyhow::bail!("Recipient fingerprint mismatch: message not addressed to recipient");
    }

    // 5. Check 2 (Anti-Replay Skew): Verify timestamp is within 300s skew of current system time
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("System time error: {e}"))?
        .as_secs();

    let is_skewed = if timestamp > now {
        timestamp - now > 300
    } else {
        now - timestamp > 300
    };

    if is_skewed {
        anyhow::bail!("Message timestamp outside acceptable 300s skew window");
    }

    // 6. Check 2.1 (Anti-Replay Fast Read): Drop early if nonce already observed
    let already_seen = match GLOBAL_REPLAY_CACHE.read() {
        Ok(guard) => guard.contains(&nonce),
        Err(poisoned) => poisoned.into_inner().contains(&nonce),
    };
    if already_seen {
        anyhow::bail!("Replayed message: nonce already seen within freshness window");
    }

    // 7. Check 3 (Sender Authentication): Verify signature against verified_contacts
    if verified_contacts.is_empty() {
        anyhow::bail!("Sender unknown or signature verification failed");
    }

    let mut verified_sender = None;
    for contact in verified_contacts {
        if let Ok(true) = verify_message(envelope, signature, contact) {
            verified_sender = Some(contact.clone());
            break;
        }
    }

    let sender = match verified_sender {
        Some(sender) => sender,
        None => anyhow::bail!("Sender unknown or signature verification failed"),
    };

    // 8. Check 4 (Anti-Replay Commit): Record nonce under write lock
    let mut cache = match GLOBAL_REPLAY_CACHE.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    cache.check_and_record(nonce, timestamp, now)?;

    Ok((sender, payload.to_vec()))
}



/// Starts a temporary chat session: generates ephemeral keys, returns an Identity.
pub fn start_temporary_chat() -> Result<Identity> {
    use sequoia_openpgp::cert::prelude::CertBuilder;

    let (cert, _) = CertBuilder::new()
        .add_userid("ephemeral@aura.local")
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .generate()?;

    let private_bytes = Zeroizing::new(cert.as_tsk().to_vec()?);
    let public_bytes = cert.to_vec()?;

    let masked_key = MaskedMemory::new(&private_bytes);
    Ok(Identity {
        public_key: PublicKey { bytes: public_bytes },
        masked_key,
    })
}

use argon2::Argon2;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::Rng;

// --- Vault Constants ---
pub const VAULT_MAGIC: &[u8; 4] = b"AVLT";
pub const VAULT_VERSION_V2: u16 = 2;
pub const VAULT_FLAGS_NONE: u16 = 0;
pub const VAULT_HEADER_LEN: usize = 60;

pub const VAULT_MIN_M_COST: u32 = 64 * 1024;     // 64 MiB = 65,536 KiB
pub const VAULT_MAX_M_COST: u32 = 1024 * 1024;   // 1 GiB = 1,048,576 KiB
pub const VAULT_MIN_T_COST: u32 = 1;
pub const VAULT_MAX_T_COST: u32 = 10;
pub const VAULT_MIN_P_COST: u32 = 1;
pub const VAULT_MAX_P_COST: u32 = 4;
pub const VAULT_DEFAULT_M_COST: u32 = 64 * 1024; // 64 MiB
pub const VAULT_DEFAULT_T_COST: u32 = 3;
pub const VAULT_DEFAULT_P_COST: u32 = 1;

/// Parses an identity from serialized plaintext:
/// `[pub_len (4B LE) || pub_bytes || priv_len (4B LE) || priv_bytes]`.
fn parse_vault_identity(plaintext: &[u8]) -> Result<Identity> {
    if plaintext.len() < 8 {
        anyhow::bail!("Corrupt vault data");
    }
    let pub_len =
        u32::from_le_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
    if plaintext.len() < 4 + pub_len + 4 {
        anyhow::bail!("Corrupt vault data");
    }
    let pub_bytes = plaintext[4..4 + pub_len].to_vec();

    let priv_len_start = 4 + pub_len;
    let priv_len = u32::from_le_bytes([
        plaintext[priv_len_start],
        plaintext[priv_len_start + 1],
        plaintext[priv_len_start + 2],
        plaintext[priv_len_start + 3],
    ]) as usize;
    if plaintext.len() != priv_len_start + 4 + priv_len {
        anyhow::bail!("Corrupt vault data");
    }
    let priv_bytes = Zeroizing::new(
        plaintext[priv_len_start + 4..priv_len_start + 4 + priv_len].to_vec(),
    );

    let masked_key = MaskedMemory::new(&priv_bytes);
    Ok(Identity {
        public_key: PublicKey { bytes: pub_bytes },
        masked_key,
    })
}

/// Saves an identity to an authenticated v2 encrypted vault.
///
/// Vault v2 layout (all integers in little-endian):
/// - Header (60 bytes, unencrypted, authenticated as AAD):
///   - Magic: 4 bytes (`b"AVLT"`)
///   - Version: 2 bytes (`2u16`)
///   - Flags: 2 bytes (`0u16`)
///   - m_cost: 4 bytes (`65536u32` KiB = 64 MiB)
///   - t_cost: 4 bytes (`3u32`)
///   - p_cost: 4 bytes (`1u32`)
///   - Salt: 16 bytes
///   - Nonce: 24 bytes (`XNonce`)
/// - Ciphertext: XChaCha20Poly1305 encrypted payload with 60-byte header as AAD.
/// Persists contacts and blocked-peer JSON encrypted under AVLT v2 (Argon2id + XChaCha20-Poly1305).
pub fn save_encrypted_contacts(contacts_json: &[u8], passphrase: &str, path: &Path) -> Result<()> {
    if passphrase.is_empty() {
        anyhow::bail!("A non-empty passphrase is required to encrypt contacts storage");
    }
    save_avlt_v2_blob(contacts_json, passphrase, path)
}

/// Loads and decrypts AVLT v2 encrypted contacts and blocked-peer JSON from disk.
pub fn load_encrypted_contacts(passphrase: &str, path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    if !path.is_file() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    if passphrase.is_empty() {
        anyhow::bail!("Passphrase is required to unlock encrypted contacts storage");
    }
    load_avlt_v2_blob(passphrase, path)
}

pub fn save_avlt_v2_blob(plaintext: &[u8], passphrase: &str, path: &Path) -> Result<()> {
    use std::io::Write;

    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill(&mut salt_bytes);
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill(&mut nonce_bytes);

    let mut header = Vec::with_capacity(VAULT_HEADER_LEN);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&VAULT_VERSION_V2.to_le_bytes());
    header.extend_from_slice(&VAULT_FLAGS_NONE.to_le_bytes());
    header.extend_from_slice(&VAULT_DEFAULT_M_COST.to_le_bytes());
    header.extend_from_slice(&VAULT_DEFAULT_T_COST.to_le_bytes());
    header.extend_from_slice(&VAULT_DEFAULT_P_COST.to_le_bytes());
    header.extend_from_slice(&salt_bytes);
    header.extend_from_slice(&nonce_bytes);

    let params = argon2::Params::new(
        VAULT_DEFAULT_M_COST,
        VAULT_DEFAULT_T_COST,
        VAULT_DEFAULT_P_COST,
        Some(32),
    )
    .map_err(|e| anyhow::anyhow!("Argon2 params error: {e}"))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt_bytes, &mut *key_bytes)
        .map_err(|e| anyhow::anyhow!("Argon2 derivation error: {e}"))?;

    let cipher = XChaCha20Poly1305::new(&(*key_bytes).into());
    let nonce = XNonce::from(nonce_bytes);
    let payload = Payload {
        msg: plaintext,
        aad: &header,
    };
    let ciphertext = cipher
        .encrypt(&nonce, payload)
        .map_err(|e| anyhow::anyhow!("Vault encryption error: {e}"))?;

    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp_path = path.with_extension("vault-tmp");
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out_file = options.open(&tmp_path)?;
        out_file.write_all(&header)?;
        out_file.write_all(&ciphertext)?;
        out_file.sync_all()?;
    }
    std::fs::rename(&tmp_path, path)?;

    Ok(())
}

pub fn load_avlt_v2_blob(passphrase: &str, path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let raw_bytes = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("Could not open vault {}: {e}", path.display()))?;

    if !raw_bytes.starts_with(VAULT_MAGIC) {
        anyhow::bail!("Corrupt vault data: missing AVLT magic header");
    }
    if raw_bytes.len() < VAULT_HEADER_LEN {
        anyhow::bail!("Corrupt v2 vault header");
    }
    let header = &raw_bytes[..VAULT_HEADER_LEN];
    let version = u16::from_le_bytes(header[4..6].try_into().unwrap());
    if version != VAULT_VERSION_V2 {
        anyhow::bail!("Unsupported vault version: {version}");
    }
    let _flags = u16::from_le_bytes(header[6..8].try_into().unwrap());
    let m_cost = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let t_cost = u32::from_le_bytes(header[12..16].try_into().unwrap());
    let p_cost = u32::from_le_bytes(header[16..20].try_into().unwrap());

    if !(VAULT_MIN_M_COST..=VAULT_MAX_M_COST).contains(&m_cost) {
        anyhow::bail!(
            "Vault m_cost {} KiB is outside allowable bounds [64 MiB, 1 GiB]",
            m_cost
        );
    }
    if !(VAULT_MIN_T_COST..=VAULT_MAX_T_COST).contains(&t_cost) {
        anyhow::bail!(
            "Vault t_cost {} is outside allowable bounds [1, 10]",
            t_cost
        );
    }
    if !(VAULT_MIN_P_COST..=VAULT_MAX_P_COST).contains(&p_cost) {
        anyhow::bail!(
            "Vault p_cost {} is outside allowable bounds [1, 4]",
            p_cost
        );
    }

    let salt_bytes: [u8; 16] = header[20..36].try_into().unwrap();
    let nonce_bytes: [u8; 24] = header[36..60].try_into().unwrap();
    let ciphertext = &raw_bytes[VAULT_HEADER_LEN..];

    let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("Invalid Argon2 parameters: {e}"))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt_bytes, &mut *key_bytes)
        .map_err(|e| anyhow::anyhow!("Argon2 derivation error: {e}"))?;

    let cipher = XChaCha20Poly1305::new(&(*key_bytes).into());
    let nonce = XNonce::from(nonce_bytes);
    let payload = Payload {
        msg: ciphertext,
        aad: header,
    };
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(&nonce, payload)
            .map_err(|_| anyhow::anyhow!("Wrong passphrase or corrupt vault"))?,
    );
    Ok(plaintext)
}

pub fn save_identity_to_vault(identity: &Identity, passphrase: &str, path: &Path) -> Result<()> {
    // 1. Serialize the identity using temporary Zeroizing buffer
    let privkey = identity.unmask_private_key();
    let mut data = Zeroizing::new(Vec::new());
    data.extend_from_slice(&(identity.public_key.bytes.len() as u32).to_le_bytes());
    data.extend_from_slice(&identity.public_key.bytes);
    data.extend_from_slice(&(privkey.bytes.len() as u32).to_le_bytes());
    data.extend_from_slice(&privkey.bytes);

    save_avlt_v2_blob(&data, passphrase, path)
}

pub fn load_identity_from_vault(passphrase: &str, path: &Path) -> Result<Identity> {
    let raw_bytes = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("Could not open vault {}: {e}", path.display()))?;

    if raw_bytes.len() < 40 {
        anyhow::bail!("Corrupt vault data: file smaller than minimum vault size");
    }

    if raw_bytes.starts_with(VAULT_MAGIC) {
        // --- V2 VAULT ---
        let plaintext = load_avlt_v2_blob(passphrase, path)?;
        parse_vault_identity(&plaintext)
    } else {
        // --- LEGACY V1 MIGRATION ---
        let salt_bytes: [u8; 16] = raw_bytes[0..16].try_into().unwrap();
        let nonce_bytes: [u8; 24] = raw_bytes[16..40].try_into().unwrap();
        let ciphertext = &raw_bytes[40..];

        let mut key_bytes = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(passphrase.as_bytes(), &salt_bytes, &mut *key_bytes)
            .map_err(|e| anyhow::anyhow!("Argon2 error: {e}"))?;

        let cipher = XChaCha20Poly1305::new(&(*key_bytes).into());
        let nonce = XNonce::from(nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(&nonce, ciphertext)
                .map_err(|_| anyhow::anyhow!("Wrong passphrase or corrupt vault"))?,
        );

        let identity = parse_vault_identity(&plaintext)?;

        // Decryption verified in memory! Execute atomic migration:
        // Step 1: Copy legacy file to <path>.bak
        let bak_path = path.with_extension("bak");
        std::fs::copy(path, &bak_path)
            .map_err(|e| anyhow::anyhow!("Failed to create vault backup: {e}"))?;

        // Step 2: Re-encrypt to v2 format with calibrated parameters and AAD via save_identity_to_vault
        if let Err(e) = save_identity_to_vault(&identity, passphrase, path) {
            let _ = std::fs::copy(&bak_path, path);
            anyhow::bail!("Failed to migrate vault to v2 format: {e}");
        }

        // Step 3: Verify newly written v2 vault by reading back and decrypting with load_identity_from_vault
        match load_identity_from_vault(passphrase, path) {
            Ok(verified)
                if verified.public_key.bytes == identity.public_key.bytes
                    && verified.unmask_private_key().bytes == identity.unmask_private_key().bytes =>
            {
                // Step 4: If verified, remove <path>.bak
                let _ = std::fs::remove_file(&bak_path);
                Ok(identity)
            }
            Ok(_) => {
                // Verification failed: mismatch. Restore from backup.
                let _ = std::fs::copy(&bak_path, path);
                anyhow::bail!("Verification failed: data mismatch after migration");
            }
            Err(e) => {
                // Verification failed: decryption error. Restore from backup.
                let _ = std::fs::copy(&bak_path, path);
                anyhow::bail!("Verification failed on newly migrated vault: {e}");
            }
        }
    }
}

/// Creates a 48-byte Master Lock verification record: 16-byte OS CSPRNG salt + 32-byte Argon2id hash.
/// Uses calibrated Argon2id parameters (64 MiB RAM, 3 iterations) to resist GPU/ASIC offline attacks.
pub fn create_app_lock_record(password: &str) -> Result<Vec<u8>> {
    use rand::RngCore;
    if password.is_empty() {
        anyhow::bail!("Master lock password cannot be empty");
    }
    let mut salt = Zeroizing::new([0u8; 16]);
    rand::rngs::OsRng.fill_bytes(&mut *salt);
    let mut hash_bytes = Zeroizing::new([0u8; 32]);
    let params = argon2::Params::new(
        VAULT_DEFAULT_M_COST,
        VAULT_DEFAULT_T_COST,
        VAULT_DEFAULT_P_COST,
        Some(32),
    )
    .map_err(|e| anyhow::anyhow!("Argon2 params error: {e}"))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    argon2
        .hash_password_into(password.as_bytes(), &*salt, &mut *hash_bytes)
        .map_err(|e| anyhow::anyhow!("Argon2 error: {e}"))?;

    let mut record = Vec::with_capacity(48);
    record.extend_from_slice(&*salt);
    record.extend_from_slice(&*hash_bytes);
    Ok(record)
}

/// Verifies a password against an exact 48-byte Master Lock record using constant-time comparison.
pub fn verify_app_lock_record(password: &str, record: &[u8]) -> Result<bool> {
    if password.is_empty() || record.len() != 48 {
        return Ok(false);
    }
    let salt = &record[0..16];
    let expected_hash = &record[16..48];

    let mut actual_hash = Zeroizing::new([0u8; 32]);
    // Check calibrated Argon2id first
    if let Ok(params) = argon2::Params::new(
        VAULT_DEFAULT_M_COST,
        VAULT_DEFAULT_T_COST,
        VAULT_DEFAULT_P_COST,
        Some(32),
    ) {
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        if argon2.hash_password_into(password.as_bytes(), salt, &mut *actual_hash).is_ok()
            && constant_time_eq(&*actual_hash, expected_hash)
        {
            return Ok(true);
        }
    }

    // Fallback verification for legacy records generated with Argon2::default()
    if Argon2::default().hash_password_into(password.as_bytes(), salt, &mut *actual_hash).is_ok() {
        return Ok(constant_time_eq(&*actual_hash, expected_hash));
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aura-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn extract_err<T>(res: Result<T>) -> String {
        match res {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected Err, got Ok"),
        }
    }

    #[test]
    fn sign_verify_encrypt_decrypt_round_trip() {
        let id = create_identity("pass", "alice", "ecc").unwrap();
        let sig = sign_message(b"hello", &id.unmask_private_key(), "pass").unwrap();
        assert!(verify_message(b"hello", &sig, &id.public_key).unwrap());
        assert!(verify_message(b"tampered", &sig, &id.public_key).is_err());

        let ct = encrypt_message(b"secret", &[PublicKey { bytes: id.public_key.bytes.clone() }]).unwrap();
        assert_eq!(decrypt_message(&ct, &id.unmask_private_key(), "pass").unwrap(), b"secret");
        assert!(decrypt_message(&ct, &id.unmask_private_key(), "wrong").is_err());

        let other = start_temporary_chat().unwrap();
        assert!(decrypt_message(&ct, &other.unmask_private_key(), "").is_err());
    }

    #[test]
    fn file_round_trip_and_same_path_guard() {
        let dir = temp_dir("files");
        let (plain, enc, dec) = (dir.join("a.txt"), dir.join("a.gpg"), dir.join("a.out"));
        std::fs::write(&plain, b"file body").unwrap();
        let id = start_temporary_chat().unwrap();
        encrypt_file(&plain, &enc, &[PublicKey { bytes: id.public_key.bytes.clone() }]).unwrap();
        decrypt_file(&enc, &dec, &id.unmask_private_key(), "").unwrap();
        assert_eq!(std::fs::read(&dec).unwrap(), b"file body");

        assert!(encrypt_file(&plain, &plain, &[PublicKey { bytes: id.public_key.bytes.clone() }]).is_err());
        assert_eq!(std::fs::read(&plain).unwrap(), b"file body");

        let other = start_temporary_chat().unwrap();
        let bad = dir.join("bad.out");
        assert!(decrypt_file(&enc, &bad, &other.unmask_private_key(), "").is_err());
        assert!(!bad.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn vault_round_trip() {
        let dir = temp_dir("vault");
        let path = dir.join("sub").join("id.vault");
        let id = create_identity("pw", "bob", "ecc").unwrap();
        save_identity_to_vault(&id, "pw", &path).unwrap();
        let loaded = load_identity_from_vault("pw", &path).unwrap();
        assert_eq!(loaded.public_key.bytes, id.public_key.bytes);
        assert_eq!(loaded.unmask_private_key().bytes, id.unmask_private_key().bytes);
        assert!(load_identity_from_vault("nope", &path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_vault_v2_header_bounds_and_tamper_detection() {
        let dir = temp_dir("vault-v2-bounds");
        let path = dir.join("id.vault");
        let id = create_identity("correct_pass", "alice", "ecc").unwrap();

        // 1. Save identity and verify header structure on disk
        save_identity_to_vault(&id, "correct_pass", &path).unwrap();
        let file_bytes = std::fs::read(&path).unwrap();

        assert!(file_bytes.len() >= VAULT_HEADER_LEN);
        assert_eq!(&file_bytes[0..4], VAULT_MAGIC);
        let version = u16::from_le_bytes(file_bytes[4..6].try_into().unwrap());
        assert_eq!(version, VAULT_VERSION_V2);
        let flags = u16::from_le_bytes(file_bytes[6..8].try_into().unwrap());
        assert_eq!(flags, VAULT_FLAGS_NONE);
        let m_cost = u32::from_le_bytes(file_bytes[8..12].try_into().unwrap());
        assert_eq!(m_cost, VAULT_DEFAULT_M_COST);
        let t_cost = u32::from_le_bytes(file_bytes[12..16].try_into().unwrap());
        assert_eq!(t_cost, VAULT_DEFAULT_T_COST);
        let p_cost = u32::from_le_bytes(file_bytes[16..20].try_into().unwrap());
        assert_eq!(p_cost, VAULT_DEFAULT_P_COST);

        // 2. Normal load succeeds
        let loaded = load_identity_from_vault("correct_pass", &path).unwrap();
        assert_eq!(loaded.public_key.bytes, id.public_key.bytes);
        assert_eq!(loaded.unmask_private_key().bytes, id.unmask_private_key().bytes);

        // 3. Tamper test: flip 1 bit in header nonce -> load fails MAC verification
        let mut tampered_nonce = file_bytes.clone();
        tampered_nonce[40] ^= 0x01; // inside nonce (bytes 36..60)
        let tampered_nonce_path = dir.join("tampered_nonce.vault");
        std::fs::write(&tampered_nonce_path, &tampered_nonce).unwrap();
        let res = load_identity_from_vault("correct_pass", &tampered_nonce_path);
        assert!(res.is_err());
        assert_eq!(
            extract_err(res),
            "Wrong passphrase or corrupt vault"
        );

        // Tamper test: modify header m_cost within allowable bounds (e.g. 70000 KiB) -> AAD mismatch produces MAC failure
        let mut tampered_m_cost = file_bytes.clone();
        tampered_m_cost[8..12].copy_from_slice(&(70_000u32).to_le_bytes());
        let tampered_m_cost_path = dir.join("tampered_m_cost.vault");
        std::fs::write(&tampered_m_cost_path, &tampered_m_cost).unwrap();
        let res = load_identity_from_vault("correct_pass", &tampered_m_cost_path);
        assert!(res.is_err());
        assert_eq!(
            extract_err(res),
            "Wrong passphrase or corrupt vault"
        );

        // Tamper test: modify header t_cost -> AAD mismatch produces MAC failure
        let mut tampered_t_cost = file_bytes.clone();
        tampered_t_cost[12..16].copy_from_slice(&(4u32).to_le_bytes());
        let tampered_t_cost_path = dir.join("tampered_t_cost.vault");
        std::fs::write(&tampered_t_cost_path, &tampered_t_cost).unwrap();
        let res = load_identity_from_vault("correct_pass", &tampered_t_cost_path);
        assert!(res.is_err());
        assert_eq!(
            extract_err(res),
            "Wrong passphrase or corrupt vault"
        );

        // 4. Memory bound test: m_cost = 32768 (32 MiB, below VAULT_MIN_M_COST)
        let mut low_m_cost = file_bytes.clone();
        low_m_cost[8..12].copy_from_slice(&(32 * 1024u32).to_le_bytes());
        let low_path = dir.join("low_m_cost.vault");
        std::fs::write(&low_path, &low_m_cost).unwrap();
        let res = load_identity_from_vault("correct_pass", &low_path);
        assert!(res.is_err());
        let err = extract_err(res);
        assert!(
            err.contains("outside allowable bounds"),
            "Expected bounds error, got: {err}"
        );

        // 5. Memory bound test: m_cost = 2 * 1024 * 1024 (2 GiB, above VAULT_MAX_M_COST)
        let mut high_m_cost = file_bytes.clone();
        high_m_cost[8..12].copy_from_slice(&(2 * 1024 * 1024u32).to_le_bytes());
        let high_path = dir.join("high_m_cost.vault");
        std::fs::write(&high_path, &high_m_cost).unwrap();
        let res = load_identity_from_vault("correct_pass", &high_path);
        assert!(res.is_err());
        let err = extract_err(res);
        assert!(
            err.contains("outside allowable bounds"),
            "Expected bounds error, got: {err}"
        );

        // 6. Truncation and version tests
        let truncated_v2 = file_bytes[..50].to_vec(); // < 60B
        let trunc_path = dir.join("trunc.vault");
        std::fs::write(&trunc_path, &truncated_v2).unwrap();
        let res = load_identity_from_vault("correct_pass", &trunc_path);
        assert!(res.is_err());
        assert!(extract_err(res).contains("Corrupt v2 vault header"));

        let mut unsupported_ver = file_bytes.clone();
        unsupported_ver[4..6].copy_from_slice(&(99u16).to_le_bytes());
        let unver_path = dir.join("unver.vault");
        std::fs::write(&unver_path, &unsupported_ver).unwrap();
        let res = load_identity_from_vault("correct_pass", &unver_path);
        assert!(res.is_err());
        assert!(extract_err(res).contains("Unsupported vault version"));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_legacy_v1_vault_migration() {
        let dir = temp_dir("vault-v1-migration");
        let path = dir.join("legacy.vault");
        let bak_path = path.with_extension("bak");
        let id = create_identity("legacy_passphrase", "charlie", "ecc").unwrap();

        // Synthesize mock legacy v1 file: [16B salt || 24B nonce || ciphertext]
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&(id.public_key.bytes.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&id.public_key.bytes);
        plaintext.extend_from_slice(&(id.unmask_private_key().bytes.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&id.unmask_private_key().bytes);

        let salt = [0x77u8; 16]; // guaranteed not b"AVLT"
        let nonce = [0x88u8; 24];
        let mut key_bytes = [0u8; 32];
        Argon2::default()
            .hash_password_into(b"legacy_passphrase", &salt, &mut key_bytes)
            .unwrap();

        let cipher = XChaCha20Poly1305::new((&key_bytes).into());
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce), plaintext.as_slice())
            .unwrap();

        let mut v1_file_data = Vec::new();
        v1_file_data.extend_from_slice(&salt);
        v1_file_data.extend_from_slice(&nonce);
        v1_file_data.extend_from_slice(&ciphertext);
        std::fs::write(&path, &v1_file_data).unwrap();

        // 1. Attempt to load with WRONG passphrase
        let err_res = load_identity_from_vault("wrong_passphrase", &path);
        assert!(err_res.is_err());
        assert_eq!(
            extract_err(err_res),
            "Wrong passphrase or corrupt vault"
        );
        // Ensure file is untouched legacy format and no .bak was created
        let untouched_bytes = std::fs::read(&path).unwrap();
        assert_eq!(untouched_bytes, v1_file_data);
        assert!(!bak_path.exists(), "Backup file must not be created on failed decryption");

        // 2. Load with CORRECT passphrase -> triggers 7-step atomic migration to v2
        let migrated_id = load_identity_from_vault("legacy_passphrase", &path).unwrap();
        assert_eq!(migrated_id.public_key.bytes, id.public_key.bytes);
        assert_eq!(migrated_id.unmask_private_key().bytes, id.unmask_private_key().bytes);

        // 3. Inspect migrated file on disk: must now be v2 format
        let disk_bytes = std::fs::read(&path).unwrap();
        assert!(disk_bytes.len() >= VAULT_HEADER_LEN);
        assert_eq!(&disk_bytes[0..4], VAULT_MAGIC);
        let version = u16::from_le_bytes(disk_bytes[4..6].try_into().unwrap());
        assert_eq!(version, VAULT_VERSION_V2);
        let m_cost = u32::from_le_bytes(disk_bytes[8..12].try_into().unwrap());
        assert_eq!(m_cost, VAULT_DEFAULT_M_COST);

        // 4. Ensure backup file was cleanly removed after successful verification
        assert!(!bak_path.exists(), "Backup file must be removed after successful migration");

        // 5. Subsequent load reads cleanly as v2
        let reloaded_id = load_identity_from_vault("legacy_passphrase", &path).unwrap();
        assert_eq!(reloaded_id.public_key.bytes, id.public_key.bytes);
        assert_eq!(reloaded_id.unmask_private_key().bytes, id.unmask_private_key().bytes);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_masked_memory_unmask_zeroizing() {
        let secret = b"super_sensitive_key_material_12345";
        let masked = MaskedMemory::new(secret);

        // Ensure memory is obfuscated internally
        assert_ne!(masked.masked_data, secret);
        assert_eq!(masked.masked_data.len(), secret.len());
        assert_eq!(masked.mask.len(), secret.len());

        // Unmask and verify return type is Zeroizing<Vec<u8>> and matches plaintext
        let unmasked: Zeroizing<Vec<u8>> = masked.unmask();
        assert_eq!(&*unmasked, secret);
        assert_eq!(unmasked.as_slice(), secret);
    }

    #[test]
    fn test_pack_unpack_authenticated_message_roundtrip() {
        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let bob = create_identity("bob_pw", "bob@aura.local", "ecc").unwrap();

        let payload = b"Hello Bob, this is a confidential and authenticated message from Alice.";
        let ciphertext = pack_authenticated_message(
            payload,
            &bob.public_key,
            &alice.unmask_private_key(),
            "alice_pw",
        ).unwrap();

        let verified_contacts = vec![alice.public_key.clone()];
        let (sender_pubkey, unpacked_payload) = unpack_authenticated_message(
            &ciphertext,
            &bob,
            "bob_pw",
            &verified_contacts,
        ).unwrap();

        assert_eq!(sender_pubkey, alice.public_key);
        assert_eq!(unpacked_payload, payload);
    }

    #[test]
    fn test_unpack_rejects_forged_sender() {
        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let bob = create_identity("bob_pw", "bob@aura.local", "ecc").unwrap();
        let eve = create_identity("eve_pw", "eve@aura.local", "ecc").unwrap();

        let payload = b"Hello Bob, this is definitely Alice (forged by Eve).";
        // Eve signs with Eve's key, but encrypts to Bob
        let ciphertext = pack_authenticated_message(
            payload,
            &bob.public_key,
            &eve.unmask_private_key(),
            "eve_pw",
        ).unwrap();

        // Bob only trusts Alice
        let verified_contacts = vec![alice.public_key.clone()];
        let result = unpack_authenticated_message(
            &ciphertext,
            &bob,
            "bob_pw",
            &verified_contacts,
        );

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Sender unknown or signature verification failed"),
            "Expected sender unknown error, got: {err}"
        );
    }

    #[test]
    fn test_unpack_rejects_forwarded_message() {
        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let bob = create_identity("bob_pw", "bob@aura.local", "ecc").unwrap();
        let eve = create_identity("eve_pw", "eve@aura.local", "ecc").unwrap();

        let payload = b"Hey Eve, this message is meant only for you!";
        // Alice sends signed & encrypted message addressed to Eve
        let ciphertext_to_eve = pack_authenticated_message(
            payload,
            &eve.public_key,
            &alice.unmask_private_key(),
            "alice_pw",
        ).unwrap();

        // Eve decrypts the bundle intended for Eve
        let decrypted_bundle = decrypt_message(&ciphertext_to_eve, &eve.unmask_private_key(), "eve_pw").unwrap();

        // Eve forwards/replays Alice's signed bundle to Bob by re-encrypting it to Bob's public key
        let forwarded_ciphertext = encrypt_message(&decrypted_bundle, &[bob.public_key.clone()]).unwrap();

        // Bob attempts to unpack. Bob trusts Alice as a verified contact.
        let verified_contacts = vec![alice.public_key.clone()];
        let result = unpack_authenticated_message(
            &forwarded_ciphertext,
            &bob,
            "bob_pw",
            &verified_contacts,
        );

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Recipient fingerprint mismatch: message not addressed to recipient"),
            "Expected fingerprint mismatch error, got: {err}"
        );
    }

    #[test]
    fn test_unpack_rejects_skewed_timestamp() {
        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let bob = create_identity("bob_pw", "bob@aura.local", "ecc").unwrap();

        let payload = b"Replay test payload";
        let nonce = [42u8; 16];

        // 1. Timestamp 350 seconds in the past (> 300s skew)
        let now_past = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let past_timestamp = now_past - 350;
        let ciphertext_past = pack_authenticated_message_inner(
            payload,
            &bob.public_key,
            &alice.unmask_private_key(),
            "alice_pw",
            past_timestamp,
            nonce,
        ).unwrap();

        let verified_contacts = vec![alice.public_key.clone()];
        let res_past = unpack_authenticated_message(
            &ciphertext_past,
            &bob,
            "bob_pw",
            &verified_contacts,
        );
        assert!(res_past.is_err());
        let err_past = res_past.unwrap_err().to_string();
        assert!(
            err_past.contains("Message timestamp outside acceptable 300s skew window"),
            "Expected skew error for past timestamp, got: {err_past}"
        );

        // 2. Timestamp 350 seconds in the future (> 300s skew)
        let now_future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let future_timestamp = now_future + 350;
        let ciphertext_future = pack_authenticated_message_inner(
            payload,
            &bob.public_key,
            &alice.unmask_private_key(),
            "alice_pw",
            future_timestamp,
            nonce,
        ).unwrap();

        let res_future = unpack_authenticated_message(
            &ciphertext_future,
            &bob,
            "bob_pw",
            &verified_contacts,
        );
        assert!(res_future.is_err());
        let err_future = res_future.unwrap_err().to_string();
        assert!(
            err_future.contains("Message timestamp outside acceptable 300s skew window"),
            "Expected skew error for future timestamp, got: {err_future}"
        );

        // 3. Timestamp within acceptable skew window (now - 100s)
        let now_valid = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let valid_timestamp = now_valid - 100;
        let ciphertext_valid = pack_authenticated_message_inner(
            payload,
            &bob.public_key,
            &alice.unmask_private_key(),
            "alice_pw",
            valid_timestamp,
            nonce,
        ).unwrap();

        let (sender_pk, unpacked) = unpack_authenticated_message(
            &ciphertext_valid,
            &bob,
            "bob_pw",
            &verified_contacts,
        ).unwrap();
        assert_eq!(sender_pk, alice.public_key);
        assert_eq!(unpacked, payload);
    }

    #[test]
    fn test_unpack_rejects_tampered_payload() {
        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let bob = create_identity("bob_pw", "bob@aura.local", "ecc").unwrap();

        let payload = b"Original pristine payload message from Alice.";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let nonce = [7u8; 16];

        // Construct original envelope
        use sequoia_openpgp::cert::Cert;
        use sequoia_openpgp::parse::Parse;
        let bob_cert = Cert::from_bytes(&bob.public_key.bytes).unwrap();
        let bob_fp = cert_fingerprint_32(&bob_cert);

        let mut envelope = Vec::new();
        envelope.extend_from_slice(&bob_fp);
        envelope.extend_from_slice(&now.to_be_bytes());
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        envelope.extend_from_slice(payload);

        // Sign the pristine envelope with Alice's key
        let signature = sign_message(&envelope, &alice.unmask_private_key(), "alice_pw").unwrap();

        // Tamper with 1 byte of the envelope's payload
        let mut tampered_envelope = envelope.clone();
        let last_idx = tampered_envelope.len() - 1;
        tampered_envelope[last_idx] ^= 0x01; // flip 1 bit

        // Bundle Alice's valid signature with the tampered envelope
        let mut bundle = Vec::new();
        let sig_len = signature.len() as u32;
        bundle.extend_from_slice(&sig_len.to_be_bytes());
        bundle.extend_from_slice(&signature);
        bundle.extend_from_slice(&tampered_envelope);

        // Encrypt the bundle to Bob
        let ciphertext = encrypt_message(&bundle, &[bob.public_key.clone()]).unwrap();

        // Bob attempts to unpack
        let verified_contacts = vec![alice.public_key.clone()];
        let result = unpack_authenticated_message(
            &ciphertext,
            &bob,
            "bob_pw",
            &verified_contacts,
        );

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Sender unknown or signature verification failed"),
            "Expected signature verification failure, got: {err}"
        );
    }

    #[test]
    fn test_cert_fingerprint_32_and_public_key_fingerprint() {
        use sequoia_openpgp::cert::Cert;
        use sequoia_openpgp::parse::Parse;

        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let cert = Cert::from_bytes(&alice.public_key.bytes).unwrap();

        let fp1 = cert_fingerprint_32(&cert);
        let fp2 = public_key_fingerprint(&alice.public_key).unwrap();

        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 32);
        // Fingerprint should not be all zeros
        assert_ne!(fp1, [0u8; 32]);
    }

    #[test]
    fn test_unpack_rejects_empty_contacts() {
        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let bob = create_identity("bob_pw", "bob@aura.local", "ecc").unwrap();

        let payload = b"Message to Bob";
        let ciphertext = pack_authenticated_message(
            payload,
            &bob.public_key,
            &alice.unmask_private_key(),
            "alice_pw",
        ).unwrap();

        let result = unpack_authenticated_message(
            &ciphertext,
            &bob,
            "bob_pw",
            &[], // empty verified contacts
        );

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Sender unknown or signature verification failed"));
    }

    #[test]
    fn test_encrypted_contacts_store_roundtrip() {
        let dir = temp_dir("contacts-avlt");
        let path = dir.join("hermes_contacts.avlt");
        let payload = br#"{"contacts":[{"id":"1","alias":"Alice","onion":"alice.onion"}],"blocked":[]}"#;

        assert!(save_encrypted_contacts(payload, "", &path).is_err());
        save_encrypted_contacts(payload, "strong_contacts_pass", &path).unwrap();

        let disk = std::fs::read(&path).unwrap();
        assert!(disk.starts_with(VAULT_MAGIC));
        assert!(!disk.windows(5).any(|w| w == b"Alice"));

        assert!(load_encrypted_contacts("wrong_pass", &path).is_err());
        let decrypted = load_encrypted_contacts("strong_contacts_pass", &path).unwrap();
        assert_eq!(decrypted.as_slice(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_app_lock_record_strict_bounds_and_tamper() {
        assert!(create_app_lock_record("").is_err());
        let rec = create_app_lock_record("correct-horse-lock").unwrap();
        assert_eq!(rec.len(), 48);
        assert!(verify_app_lock_record("correct-horse-lock", &rec).unwrap());
        assert!(!verify_app_lock_record("wrong-pass", &rec).unwrap());
        assert!(!verify_app_lock_record("", &rec).unwrap());

        let mut extended = rec.clone();
        extended.push(0x00);
        assert!(!verify_app_lock_record("correct-horse-lock", &extended).unwrap());
        assert!(!verify_app_lock_record("correct-horse-lock", &rec[..47]).unwrap());

        let mut flipped = rec;
        flipped[20] ^= 0x01;
        assert!(!verify_app_lock_record("correct-horse-lock", &flipped).unwrap());
    }

    #[test]
    fn test_identity_masks_private_key_in_memory() {
        let id = create_identity("mem-guard-pw", "guard@aura.local", "ecc").unwrap();
        let priv_copy = id.unmask_private_key();
        assert!(!priv_copy.bytes.is_empty());
        assert_ne!(id.masked_key.masked_data, priv_copy.bytes);
        assert_eq!(id.masked_key.masked_data.len(), priv_copy.bytes.len());
    }
}

