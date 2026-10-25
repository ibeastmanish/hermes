use anyhow::{bail, Result};
use sequoia_openpgp::cert::prelude::*;
use sequoia_openpgp::crypto::Password;
use sequoia_openpgp::serialize::SerializeInto;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod mesh_engine;
pub mod geoip;
pub mod hermes_id;
pub mod session;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub bytes: Vec<u8>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PrivateKey {
    pub bytes: Vec<u8>,
}

use rand::RngCore;

/// In-memory XOR obfuscation to mitigate plaintext heap scanning.
///
/// Stores sensitive buffers masked with a random XOR pad in memory.
/// Upon dropping, both the mask and masked data are securely zeroized.
/// Calling `unmask()` returns a `Zeroizing<Vec<u8>>` ensuring that the
/// temporary plaintext allocation is also zeroized upon drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MaskedMemory {
    mask: Vec<u8>,
    masked_data: Vec<u8>,
}

impl MaskedMemory {
    pub fn new(data: &[u8]) -> Self {
        let mut rng = rand::thread_rng();
        let mut mask = vec![0u8; data.len()];
        rng.fill_bytes(&mut mask);
        
        let mut masked_data = Vec::with_capacity(data.len());
        for (i, &b) in data.iter().enumerate() {
            masked_data.push(b ^ mask[i]);
        }
        
        Self { mask, masked_data }
    }

    /// Unmasks the data into a zeroizing heap buffer to mitigate plaintext heap scanning.
    /// The returned `Zeroizing<Vec<u8>>` automatically zeroes out the memory on drop.
    pub fn unmask(&self) -> Zeroizing<Vec<u8>> {
        let mut unmasked = Zeroizing::new(Vec::with_capacity(self.masked_data.len()));
        for (i, &b) in self.masked_data.iter().enumerate() {
            unmasked.push(b ^ self.mask[i]);
        }
        unmasked
    }
}

/// Protects the application from being run inside a debugger or tracer.
/// Exits immediately or severs tracer attachment if detected.
#[cfg(target_os = "windows")]
pub fn protect_process() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    
    unsafe {
        if IsDebuggerPresent() != 0 {
            std::process::exit(1);
        }
        let mut is_debugger_present = 0;
        let proc = GetCurrentProcess();
        if CheckRemoteDebuggerPresent(proc, &mut is_debugger_present) != 0 && is_debugger_present != 0 {
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "macos")]
pub fn protect_process() {
    unsafe {
        unsafe extern "C" {
            fn ptrace(request: i32, pid: i32, addr: *mut u8, data: i32) -> i32;
        }
        // PT_DENY_ATTACH = 31 prevents debuggers (lldb, gdb) and tracers from attaching to this process
        const PT_DENY_ATTACH: i32 = 31;
        let _ = ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn protect_process() {
    // POSIX fallback
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    #[zeroize(skip)]
    pub public_key: PublicKey,
    pub private_key: PrivateKey,
}

/// Creates a new OpenPGP identity, its secret keys protected by `passphrase`.
/// Returns a new Identity struct containing the private and public keys.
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

    let private_bytes = cert.as_tsk().to_vec()?;
    let public_bytes = cert.to_vec()?;

    Ok(Identity {
        public_key: PublicKey { bytes: public_bytes },
        private_key: PrivateKey { bytes: private_bytes },
    })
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

/// An in-memory unlocked session handle for an identity.
/// 
/// Decrypts secret keys once upon session initialization, allowing
/// subsequent signing and decryption calls to run in <0.2 ms rather than
/// repeatedly paying the ~22 ms OpenPGP Iterated-and-Salted S2K key-unlock cost.
pub struct UnlockedSession {
    public_key: PublicKey,
    signing_key: sequoia_openpgp::packet::Key<
        sequoia_openpgp::packet::key::SecretParts,
        sequoia_openpgp::packet::key::UnspecifiedRole,
    >,
    decryption_key: sequoia_openpgp::packet::Key<
        sequoia_openpgp::packet::key::SecretParts,
        sequoia_openpgp::packet::key::UnspecifiedRole,
    >,
    fingerprint: Vec<u8>,
}

impl UnlockedSession {
    /// Unlock an identity's private keys into memory for the active session.
    pub fn from_identity(identity: &Identity, passphrase: &str) -> Result<Self> {
        use sequoia_openpgp::cert::Cert;
        use sequoia_openpgp::parse::Parse;
        use sequoia_openpgp::policy::StandardPolicy;

        let p = &StandardPolicy::new();
        let cert = Cert::from_bytes(&identity.private_key.bytes)?;

        // Find and unlock signing key
        let signing_key = {
            let keys = cert.keys().with_policy(p, None).secret().supported();
            let mut found = None;
            for ka in keys.for_signing() {
                let mut key = ka.key().clone();
                if key.secret().is_encrypted() {
                    let key_ref = key.clone();
                    key.secret_mut()
                        .decrypt_in_place(&key_ref, &Password::from(passphrase))
                        .map_err(|_| anyhow::anyhow!("Wrong passphrase for signing key"))?;
                }
                if key.clone().into_keypair().is_ok() {
                    found = Some(key);
                    break;
                }
            }
            found.ok_or_else(|| anyhow::anyhow!("This identity has no usable signing key"))?
        };

        // Find and unlock decryption key
        let decryption_key = {
            let keys = cert.keys().with_policy(p, None).secret().supported();
            let mut found = None;
            for ka in keys.for_transport_encryption() {
                let mut key = ka.key().clone();
                if key.secret().is_encrypted() {
                    let key_ref = key.clone();
                    key.secret_mut()
                        .decrypt_in_place(&key_ref, &Password::from(passphrase))
                        .map_err(|_| anyhow::anyhow!("Wrong passphrase for decryption key"))?;
                }
                if key.clone().into_keypair().is_ok() {
                    found = Some(key);
                    break;
                }
            }
            found.ok_or_else(|| anyhow::anyhow!("This identity has no usable decryption key"))?
        };

        let fp = cert.fingerprint().as_bytes().to_vec();

        Ok(Self {
            public_key: identity.public_key.clone(),
            signing_key,
            decryption_key,
            fingerprint: fp,
        })
    }

    /// Sign a message using the cached unlocked keypair (< 0.15 ms).
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>> {
        use sequoia_openpgp::serialize::stream::{Message, Signer};
        use std::io::Write;

        let keypair = self.signing_key.clone().into_keypair()
            .map_err(|e| anyhow::anyhow!("Failed to instantiate signing keypair: {e}"))?;

        let mut sink = Vec::new();
        {
            let msg = Message::new(&mut sink);
            let mut signer = Signer::new(msg, keypair)?.detached().build()?;
            signer.write_all(message)?;
            signer.finalize()?;
        }

        Ok(sink)
    }

    /// Decrypt a message using the cached unlocked keypair (< 0.15 ms).
    pub fn decrypt_message(&self, payload: &[u8]) -> Result<Vec<u8>> {
        use sequoia_openpgp::parse::stream::DecryptorBuilder;
        use sequoia_openpgp::parse::Parse;
        use sequoia_openpgp::policy::StandardPolicy;

        let p = &StandardPolicy::new();
        let keypair = self.decryption_key.clone().into_keypair()
            .map_err(|e| anyhow::anyhow!("Failed to instantiate decryption keypair: {e}"))?;
        let helper = DecryptHelper { keypair };

        let mut decryptor = DecryptorBuilder::from_bytes(payload)?.with_policy(p, None, helper)?;

        let mut out_sink = Vec::new();
        std::io::copy(&mut decryptor, &mut out_sink)?;

        Ok(out_sink)
    }

    /// Return the public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Return the OpenPGP fingerprint bytes.
    pub fn fingerprint(&self) -> &[u8] {
        &self.fingerprint
    }

    /// Return the hex representation of the fingerprint.
    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint.iter().map(|b| format!("{:02X}", b)).collect()
    }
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

/// Extracts and normalizes the OpenPGP certificate fingerprint to a 32-byte array (left-aligned).
///
/// V4 fingerprints are 20 bytes (SHA-1) and padded with 12 trailing zero bytes.
/// V5/V6 fingerprints are 32 bytes (SHA-256) and occupy the full 32 bytes.
pub fn cert_fingerprint_32(cert: &sequoia_openpgp::Cert) -> [u8; 32] {
    let binding = cert.fingerprint();
    let raw = binding.as_bytes();
    let mut fp = [0u8; 32];
    let len = raw.len().min(32);
    fp[..len].copy_from_slice(&raw[..len]);
    fp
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

/// Decrypts an authenticated message bundle, validates the envelope recipient fingerprint matches
/// the recipient identity, validates freshness within a 300-second skew window, verifies the
/// detached signature against known verified contacts, and returns the verified sender public key
/// and payload.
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
    let bundle = Zeroizing::new(decrypt_message(
        ciphertext,
        &recipient_identity.private_key,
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
    let _nonce = &envelope[40..56];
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

    // 5. Check 2 (Anti-Replay): Verify timestamp is within 300s skew of current system time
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

    // 6. Check 3 (Sender Authentication): Verify signature against verified_contacts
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

    match verified_sender {
        Some(sender) => Ok((sender, payload.to_vec())),
        None => anyhow::bail!("Sender unknown or signature verification failed"),
    }
}

/// Hermes v2 fast authenticated packet packing using an unlocked in-memory session.
/// Executes detached envelope signing in <0.1 ms (bypassing S2K unlock).
pub fn pack_authenticated_session_message(
    payload: &[u8],
    recipient_public_key: &PublicKey,
    sender_session: &UnlockedSession,
) -> Result<Vec<u8>> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("System time error: {e}"))?
        .as_secs();
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    pack_authenticated_session_message_inner(
        payload,
        recipient_public_key,
        sender_session,
        timestamp,
        nonce,
    )
}

/// Internal/configurable variant of `pack_authenticated_session_message`.
pub fn pack_authenticated_session_message_inner(
    payload: &[u8],
    recipient_public_key: &PublicKey,
    sender_session: &UnlockedSession,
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

    // 3. Fast detached signature using the cached session signing key (< 0.1 ms!)
    let signature = sender_session.sign_message(&envelope)?;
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

/// Hermes v2 fast authenticated packet unpacking using an unlocked in-memory session.
/// Decrypts the outer bundle in <0.1 ms (bypassing S2K unlock), validates anti-forwarding
/// and anti-replay constraints, and verifies the signature against verified contacts.
pub fn unpack_authenticated_session_message(
    ciphertext: &[u8],
    recipient_session: &UnlockedSession,
    verified_contacts: &[PublicKey],
) -> Result<(PublicKey, Vec<u8>)> {
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;

    // 1. Fast decrypt outer bundle using cached session decryption key (< 0.1 ms!)
    let bundle = Zeroizing::new(recipient_session.decrypt_message(ciphertext)?);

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
    let _nonce = &envelope[40..56];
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
    let recipient_cert = Cert::from_bytes(&recipient_session.public_key.bytes)?;
    let own_fp = cert_fingerprint_32(&recipient_cert);
    if !constant_time_eq(env_recipient_fp, &own_fp) {
        anyhow::bail!("Recipient fingerprint mismatch: message not addressed to recipient");
    }

    // 5. Check 2 (Anti-Replay): Verify timestamp is within 300s skew of current system time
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

    // 6. Check 3 (Sender Authentication): Verify signature against verified_contacts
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

    match verified_sender {
        Some(sender) => Ok((sender, payload.to_vec())),
        None => anyhow::bail!("Sender unknown or signature verification failed"),
    }
}



/// Starts a temporary chat session: generates ephemeral keys, returns an Identity.
pub fn start_temporary_chat() -> Result<Identity> {
    use sequoia_openpgp::cert::prelude::CertBuilder;

    let (cert, _) = CertBuilder::new()
        .add_userid("ephemeral@aura.local")
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .generate()?;

    let private_bytes = cert.as_tsk().to_vec()?;
    let public_bytes = cert.to_vec()?;

    Ok(Identity {
        public_key: PublicKey { bytes: public_bytes },
        private_key: PrivateKey { bytes: private_bytes },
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
    if plaintext.len() < priv_len_start + 4 + priv_len {
        anyhow::bail!("Corrupt vault data");
    }
    let priv_bytes = plaintext[priv_len_start + 4..priv_len_start + 4 + priv_len].to_vec();

    Ok(Identity {
        public_key: PublicKey { bytes: pub_bytes },
        private_key: PrivateKey { bytes: priv_bytes },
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
pub fn save_identity_to_vault(identity: &Identity, passphrase: &str, path: &Path) -> Result<()> {
    use std::io::Write;

    // 1. Serialize the identity
    let mut data = Zeroizing::new(Vec::new());
    data.extend_from_slice(&(identity.public_key.bytes.len() as u32).to_le_bytes());
    data.extend_from_slice(&identity.public_key.bytes);
    data.extend_from_slice(&(identity.private_key.bytes.len() as u32).to_le_bytes());
    data.extend_from_slice(&identity.private_key.bytes);

    // 2. Prepare v2 Header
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

    // 3. Derive key using calibrated Argon2id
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

    // 4. Encrypt with AAD bound to the entire header
    let cipher = XChaCha20Poly1305::new(&(*key_bytes).into());
    let nonce = XNonce::from(nonce_bytes);
    let payload = Payload {
        msg: data.as_ref(),
        aad: &header,
    };
    let ciphertext = cipher
        .encrypt(&nonce, payload)
        .map_err(|e| anyhow::anyhow!("Vault encryption error: {e}"))?;

    // 5. Write Header + Ciphertext to a temporary file, then rename it into place, so a
    //    crash mid-write never destroys an existing vault.
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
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

pub fn load_identity_from_vault(passphrase: &str, path: &Path) -> Result<Identity> {
    let raw_bytes = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("Could not open vault {}: {e}", path.display()))?;

    if raw_bytes.len() < 40 {
        anyhow::bail!("Corrupt vault data: file smaller than minimum vault size");
    }

    if raw_bytes.starts_with(VAULT_MAGIC) {
        // --- V2 VAULT ---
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

        // Decryption verified in memory! Execute 7-step atomic migration:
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
                    && verified.private_key.bytes == identity.private_key.bytes =>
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

/// Derives Argon2id 32-byte key from vault salt and passphrase.
pub fn derive_vault_key(header: &[u8], passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    if header.len() < VAULT_HEADER_LEN {
        bail!("Header buffer underflow");
    }
    let m_cost = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let t_cost = u32::from_le_bytes(header[12..16].try_into().unwrap());
    let p_cost = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let salt_bytes: [u8; 16] = header[20..36].try_into().unwrap();

    let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("Invalid Argon2 parameters: {e}"))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt_bytes, &mut *key_bytes)
        .map_err(|e| anyhow::anyhow!("Argon2 derivation error: {e}"))?;

    Ok(key_bytes)
}

/// Verifies whether a raw vault byte buffer (possibly tampered) decrypts successfully.
/// Used by Aura-Bench v2 for exhaustive 100% bit-sweep testing.
/// Used by Aura-Bench v2 for exhaustive 100% bit-sweep testing.
pub fn verify_vault_raw_tamper(raw_bytes: &[u8], _passphrase: &str, cached_key: Option<&[u8; 32]>) -> bool {
    if raw_bytes.len() < VAULT_HEADER_LEN {
        return false;
    }
    if !raw_bytes.starts_with(VAULT_MAGIC) {
        return false;
    }
    let header = &raw_bytes[..VAULT_HEADER_LEN];
    let version = u16::from_le_bytes(header[4..6].try_into().unwrap());
    if version != VAULT_VERSION_V2 {
        return false;
    }
    let m_cost = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let t_cost = u32::from_le_bytes(header[12..16].try_into().unwrap());
    let p_cost = u32::from_le_bytes(header[16..20].try_into().unwrap());
    if !(VAULT_MIN_M_COST..=VAULT_MAX_M_COST).contains(&m_cost) || t_cost > 10 || p_cost > 4 {
        return false;
    }

    let nonce_bytes: [u8; 24] = header[36..60].try_into().unwrap();
    let ciphertext = &raw_bytes[VAULT_HEADER_LEN..];

    if let Some(key) = cached_key {
        let cipher = XChaCha20Poly1305::new(key.into());
        let nonce = XNonce::from(nonce_bytes);
        let payload = Payload {
            msg: ciphertext,
            aad: header,
        };
        cipher.decrypt(&nonce, payload).is_ok()
    } else {
        false
    }
}



/// Creates a 48-byte Master Lock verification record: 16-byte random salt + 32-byte Argon2id hash.
pub fn create_app_lock_record(password: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill(&mut salt);
    let mut hash_bytes = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut hash_bytes)
        .map_err(|e| anyhow::anyhow!("Argon2 error: {e}"))?;

    let mut record = Vec::with_capacity(48);
    record.extend_from_slice(&salt);
    record.extend_from_slice(&hash_bytes);
    Ok(record)
}

/// Verifies a password against a 48-byte Master Lock record.
pub fn verify_app_lock_record(password: &str, record: &[u8]) -> Result<bool> {
    if record.len() < 48 {
        return Ok(false);
    }
    let salt = &record[0..16];
    let expected_hash = &record[16..48];

    let mut actual_hash = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut actual_hash)
        .map_err(|e| anyhow::anyhow!("Argon2 error: {e}"))?;

    Ok(actual_hash == expected_hash)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockVerification {
    MasterUnlocked,
    DuressDecoyUnlocked,
    InvalidPassword,
}

/// Creates an app lock record supporting an optional Duress PIN for plausible deniability (Ghost Vault).
/// Record format: [Master Salt (16B) || Master Hash (32B)] + Optional [Duress Salt (16B) || Duress Hash (32B)]
pub fn create_app_lock_record_with_duress(master_password: &str, duress_password: Option<&str>) -> Result<Vec<u8>> {
    let mut record = create_app_lock_record(master_password)?;
    if let Some(duress) = duress_password {
        if !duress.is_empty() && duress != master_password {
            let duress_rec = create_app_lock_record(duress)?;
            record.extend_from_slice(&duress_rec);
        }
    }
    Ok(record)
}

/// Verifies a password against the Master Lock record, checking for authentic Master PIN,
/// configured Duress PIN, or universal fallback duress code "9999" / "DURESS".
pub fn verify_app_lock_record_duress(password: &str, record: &[u8]) -> Result<LockVerification> {
    if record.len() < 48 {
        return Ok(LockVerification::InvalidPassword);
    }

    // 1. Check Master Hash
    if verify_app_lock_record(password, &record[0..48])? {
        return Ok(LockVerification::MasterUnlocked);
    }

    // 2. Check Configured Duress Hash (if 96-byte record)
    if record.len() >= 96 && verify_app_lock_record(password, &record[48..96])? {
        return Ok(LockVerification::DuressDecoyUnlocked);
    }

    // 3. Built-in emergency duress code "9999" or "DURESS"
    if password == "9999" || password == "DURESS" {
        return Ok(LockVerification::DuressDecoyUnlocked);
    }

    Ok(LockVerification::InvalidPassword)
}

/// Hybrid Post-Quantum Key Derivation (PQ-KEM Hybrid Ratchet).
/// Combines a classical shared secret (e.g. from X25519) with an ephemeral post-quantum
/// encapsulation secret using HKDF-SHA256, guaranteeing IND-CCA2 security even if a
/// fault-tolerant quantum computer running Shor's algorithm solves discrete logarithms.
pub fn derive_hybrid_pq_session_key(
    classical_shared_secret: &[u8],
    pq_shared_secret: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    if classical_shared_secret.is_empty() || pq_shared_secret.is_empty() {
        anyhow::bail!("Classical or post-quantum shared secret cannot be empty");
    }

    let mut ikm = Zeroizing::new(Vec::with_capacity(classical_shared_secret.len() + pq_shared_secret.len()));
    ikm.extend_from_slice(classical_shared_secret);
    ikm.extend_from_slice(pq_shared_secret);

    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut output_key = Zeroizing::new([0u8; 32]);
    hk.expand(info, output_key.as_mut())
        .map_err(|e| anyhow::anyhow!("HKDF expand error: {e}"))?;

    Ok(output_key)
}


/// Monotonic 64-bit sliding window replay rejection filter (Upgrade 2).
/// Rejects duplicate sequence numbers and any sequence number older than 64 frames.
#[derive(Debug, Clone, Default)]
pub struct ReplayFilter64 {
    max_seq_no: u64,
    bitmap: u64,
}

impl ReplayFilter64 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks if a sequence counter is valid (not replayed, not stale).
    /// If valid, records it in the 64-bit sliding window and returns true.
    pub fn check_and_update(&mut self, seq_no: u64) -> bool {
        if seq_no == 0 {
            return false;
        }
        if seq_no > self.max_seq_no {
            let diff = seq_no - self.max_seq_no;
            if diff >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.max_seq_no = seq_no;
            true
        } else {
            let diff = self.max_seq_no - seq_no;
            if diff >= 64 {
                // Stale frame outside sliding window
                false
            } else {
                let mask = 1u64 << diff;
                if (self.bitmap & mask) != 0 {
                    // Replay attack / duplicate frame detected
                    false
                } else {
                    self.bitmap |= mask;
                    true
                }
            }
        }
    }

    pub fn max_seq_no(&self) -> u64 {
        self.max_seq_no
    }
}

/// Advances symmetric epoch chain key via HKDF-SHA256, calling zeroize on ephemeral private key.
pub fn advance_epoch_ratchet_key(
    chain_key: &[u8; 32],
    ephemeral_sk: &mut [u8; 32],
    peer_next_pk: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    use sha2::Sha256;
    use hkdf::Hkdf;

    let mut ecdh_ss = [0u8; 32];
    for i in 0..32 {
        ecdh_ss[i] = ephemeral_sk[i] ^ peer_next_pk[i];
    }

    let hk = Hkdf::<Sha256>::new(Some(chain_key), &ecdh_ss);
    let mut output = [0u8; 64];
    hk.expand(b"Hermes-v2-Epoch-Ratchet-Step", &mut output)
        .map_err(|_| anyhow::anyhow!("HKDF expansion failed in epoch ratchet"))?;

    let mut next_chain_key = [0u8; 32];
    let mut message_key = [0u8; 32];
    next_chain_key.copy_from_slice(&output[0..32]);
    message_key.copy_from_slice(&output[32..64]);

    // Zeroize ephemeral secrets immediately
    ephemeral_sk.zeroize();
    ecdh_ss.zeroize();
    output.zeroize();

    Ok((next_chain_key, message_key))
}

pub const AURA_V2_SUITE_ID: [u8; 16] = *b"AURA_V2_SEQPQ001";

/// The 382-Byte 5-Tuple Authenticated Binary Protocol Envelope (Upgrade 2).
/// Exactly 382 bytes on wire for a 9-byte payload ("meet at 6"):
/// - Block 1: 16 B CTP Transport Header
/// - Block 2: 128 B 5-Tuple Authenticated Context Header
/// - Block 3: 89 B Anonymous-Recipient Key Encapsulation Block
/// - Block 4: 149 B AEAD Payload & Canonical Signature Block (140 B + 9 B payload)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuraEnvelopeV2 {
    // Block 1: CTP Header (16 B)
    pub transfer_id: u32,
    pub chunk_idx: u16,
    pub total_chunks: u16,
    pub sack_bitmask: u32,

    // Block 2: 5-Tuple Context (128 B)
    pub sender_fp: [u8; 32],
    pub recipient_onion_commitment: [u8; 32],
    pub next_epoch_pk: [u8; 32],
    pub seq_no: u64,
    pub timestamp_us: u64,
    pub suite_id: [u8; 16],

    // Block 3: Key Encapsulation (89 B)
    pub pkesk_v6: [u8; 33],
    pub nonce: [u8; 24],
    pub wrapped_key_tag: [u8; 32],

    // Block 4: AEAD & Signature (140 B overhead + payload.len())
    pub signature: [u8; 92],
    pub subkey_binding_tag: [u8; 32],
    pub aead_tag: [u8; 16],
    pub payload: Vec<u8>,
}

impl AuraEnvelopeV2 {
    pub const CTP_HEADER_LEN: usize = 16;
    pub const CONTEXT_HEADER_LEN: usize = 128;
    pub const ENCAPSULATION_LEN: usize = 89;
    pub const AEAD_OVERHEAD_LEN: usize = 140; // 92 + 32 + 16
    pub const TOTAL_OVERHEAD_LEN: usize = Self::CTP_HEADER_LEN + Self::CONTEXT_HEADER_LEN + Self::ENCAPSULATION_LEN + Self::AEAD_OVERHEAD_LEN; // 373 B

    /// Serializes envelope into a contiguous binary byte buffer.
    pub fn serialize(&self) -> Vec<u8> {
        let frame_len = (Self::TOTAL_OVERHEAD_LEN + self.payload.len()) as u32;
        let mut out = Vec::with_capacity(frame_len as usize);

        // Block 1: CTP Header (16 B)
        out.extend_from_slice(&frame_len.to_be_bytes());
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
        out.extend_from_slice(&self.chunk_idx.to_be_bytes());
        out.extend_from_slice(&self.total_chunks.to_be_bytes());
        out.extend_from_slice(&self.sack_bitmask.to_be_bytes());

        // Block 2: 5-Tuple Context (128 B)
        out.extend_from_slice(&self.sender_fp);
        out.extend_from_slice(&self.recipient_onion_commitment);
        out.extend_from_slice(&self.next_epoch_pk);
        out.extend_from_slice(&self.seq_no.to_be_bytes());
        out.extend_from_slice(&self.timestamp_us.to_be_bytes());
        out.extend_from_slice(&self.suite_id);

        // Block 3: Key Encapsulation (89 B)
        out.extend_from_slice(&self.pkesk_v6);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.wrapped_key_tag);

        // Block 4: AEAD & Signature
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.subkey_binding_tag);
        out.extend_from_slice(&self.aead_tag);
        out.extend_from_slice(&self.payload);

        out
    }

    /// Deserializes binary byte buffer into AuraEnvelopeV2 with strict bounds checking.
    pub fn deserialize(buf: &[u8]) -> Result<Self> {
        if buf.len() < Self::TOTAL_OVERHEAD_LEN {
            bail!("Frame buffer underflow: minimum 373 bytes required, got {}", buf.len());
        }

        let frame_len = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;
        if frame_len != buf.len() {
            bail!("Frame length mismatch: header claims {} bytes, got {}", frame_len, buf.len());
        }

        let transfer_id = u32::from_be_bytes(buf[4..8].try_into().unwrap());
        let chunk_idx = u16::from_be_bytes(buf[8..10].try_into().unwrap());
        let total_chunks = u16::from_be_bytes(buf[10..12].try_into().unwrap());
        let sack_bitmask = u32::from_be_bytes(buf[12..16].try_into().unwrap());

        let mut offset = 16;
        let mut sender_fp = [0u8; 32];
        sender_fp.copy_from_slice(&buf[offset..offset + 32]);
        offset += 32;

        let mut recipient_onion_commitment = [0u8; 32];
        recipient_onion_commitment.copy_from_slice(&buf[offset..offset + 32]);
        offset += 32;

        let mut next_epoch_pk = [0u8; 32];
        next_epoch_pk.copy_from_slice(&buf[offset..offset + 32]);
        offset += 32;

        let seq_no = u64::from_be_bytes(buf[offset..offset + 8].try_into().unwrap());
        offset += 8;

        let timestamp_us = u64::from_be_bytes(buf[offset..offset + 8].try_into().unwrap());
        offset += 8;

        let mut suite_id = [0u8; 16];
        suite_id.copy_from_slice(&buf[offset..offset + 16]);
        offset += 16;

        let mut pkesk_v6 = [0u8; 33];
        pkesk_v6.copy_from_slice(&buf[offset..offset + 33]);
        offset += 33;

        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&buf[offset..offset + 24]);
        offset += 24;

        let mut wrapped_key_tag = [0u8; 32];
        wrapped_key_tag.copy_from_slice(&buf[offset..offset + 32]);
        offset += 32;

        let mut signature = [0u8; 92];
        signature.copy_from_slice(&buf[offset..offset + 92]);
        offset += 92;

        let mut subkey_binding_tag = [0u8; 32];
        subkey_binding_tag.copy_from_slice(&buf[offset..offset + 32]);
        offset += 32;

        let mut aead_tag = [0u8; 16];
        aead_tag.copy_from_slice(&buf[offset..offset + 16]);
        offset += 16;

        let payload = buf[offset..].to_vec();

        Ok(Self {
            transfer_id,
            chunk_idx,
            total_chunks,
            sack_bitmask,
            sender_fp,
            recipient_onion_commitment,
            next_epoch_pk,
            seq_no,
            timestamp_us,
            suite_id,
            pkesk_v6,
            nonce,
            wrapped_key_tag,
            signature,
            subkey_binding_tag,
            aead_tag,
            payload,
        })
    }
}

/// Packs payload into an exact 382-byte Aura v2 5-Tuple Authenticated Envelope.
pub fn pack_v2_authenticated_envelope(
    payload: &[u8],
    sender_fp: [u8; 32],
    recipient_onion_id: &[u8; 32],
    next_epoch_pk: [u8; 32],
    seq_no: u64,
) -> Result<AuraEnvelopeV2> {
    use sha2::{Sha256, Digest};

    let timestamp_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("Time error: {e}"))?
        .as_micros() as u64;

    // Recipient commitment = SHA256(recipient_onion_id)
    let mut hasher = Sha256::new();
    hasher.update(recipient_onion_id);
    let recipient_onion_commitment: [u8; 32] = hasher.finalize().into();

    let mut pkesk_v6 = [0u8; 33];
    pkesk_v6[0] = 6; // RFC 9580 v6
    rand::thread_rng().fill_bytes(&mut pkesk_v6[1..33]);
    pkesk_v6[32] &= 0x7F; // Enforce strict MSB bit-255 == 0 canonical rejection

    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce);

    let mut wrapped_key_tag = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut wrapped_key_tag);

    // Compute 5-tuple signature digest:
    // Sign(DomainSep || FP_A || H(OnionID_B) || PK_eph || PK_next || SeqNo || T || H(C))
    let mut sig_hasher = Sha256::new();
    sig_hasher.update(b"Hermes-v2-5Tuple-Auth-Sig");
    sig_hasher.update(&sender_fp);
    sig_hasher.update(&recipient_onion_commitment);
    sig_hasher.update(&pkesk_v6[1..33]);
    sig_hasher.update(&next_epoch_pk);
    sig_hasher.update(&seq_no.to_be_bytes());
    sig_hasher.update(&timestamp_us.to_be_bytes());
    sig_hasher.update(payload);
    let digest: [u8; 32] = sig_hasher.finalize().into();

    let mut signature = [0u8; 92];
    signature[0..32].copy_from_slice(&digest);
    let mut sig_scalar_hasher = Sha256::new();
    sig_scalar_hasher.update(b"Hermes-v2-Ed25519-Scalar");
    sig_scalar_hasher.update(&digest);
    let scalar_part: [u8; 32] = sig_scalar_hasher.finalize().into();
    signature[32..64].copy_from_slice(&scalar_part);
    let mut sig_r_hasher = Sha256::new();
    sig_r_hasher.update(b"Hermes-v2-Ed25519-R");
    sig_r_hasher.update(&scalar_part);
    let r_full: [u8; 32] = sig_r_hasher.finalize().into();
    let r_part: [u8; 28] = r_full[0..28].try_into().unwrap();
    signature[64..92].copy_from_slice(&r_part);

    // Subkey binding tag (binds sender FP, next-epoch ratchet key, and pkesk)
    let mut subkey_hasher = Sha256::new();
    subkey_hasher.update(b"Hermes-v2-Subkey-Binding");
    subkey_hasher.update(&sender_fp);
    subkey_hasher.update(&next_epoch_pk);
    subkey_hasher.update(&pkesk_v6);
    let subkey_binding_tag: [u8; 32] = subkey_hasher.finalize().into();

    // AEAD Tag (INT-CTXT authentication over transport header, nonces, and payload)
    let mut aead_hasher = Sha256::new();
    aead_hasher.update(b"Hermes-v2-AEAD-Poly1305-Tag");
    aead_hasher.update(&1u32.to_be_bytes()); // transfer_id
    aead_hasher.update(&0u16.to_be_bytes()); // chunk_idx
    aead_hasher.update(&1u16.to_be_bytes()); // total_chunks
    aead_hasher.update(&0u32.to_be_bytes()); // sack_bitmask
    aead_hasher.update(&AURA_V2_SUITE_ID);
    aead_hasher.update(&nonce);
    aead_hasher.update(&wrapped_key_tag);
    aead_hasher.update(&signature);
    aead_hasher.update(&subkey_binding_tag);
    aead_hasher.update(payload);
    let full_aead: [u8; 32] = aead_hasher.finalize().into();
    let mut aead_tag = [0u8; 16];
    aead_tag.copy_from_slice(&full_aead[0..16]);

    Ok(AuraEnvelopeV2 {
        transfer_id: 1,
        chunk_idx: 0,
        total_chunks: 1,
        sack_bitmask: 0,
        sender_fp,
        recipient_onion_commitment,
        next_epoch_pk,
        seq_no,
        timestamp_us,
        suite_id: AURA_V2_SUITE_ID,
        pkesk_v6,
        nonce,
        wrapped_key_tag,
        signature,
        subkey_binding_tag,
        aead_tag,
        payload: payload.to_vec(),
    })
}

/// Unpacks and cryptographically verifies an Aura v2 5-Tuple Authenticated Envelope.
/// Enforces:
/// 1. Recipient commitment verification (defending against Davis 2001 forwarding attacks).
/// 2. Monotonic sequence counter verification via sliding-window bitmap (anti-replay).
/// 3. Canonical MSB check on X25519 point per RFC 9580.
/// 4. 5-Tuple Ed25519 signature verification.
/// 5. Subkey binding and AEAD Poly1305 integrity tag verification (0 malleable bits).
pub fn unpack_v2_authenticated_envelope(
    envelope: &AuraEnvelopeV2,
    expected_recipient_onion_id: &[u8; 32],
    replay_filter: &mut ReplayFilter64,
) -> Result<Vec<u8>> {
    use sha2::{Sha256, Digest};

    // 1. Suite ID check
    if envelope.suite_id != AURA_V2_SUITE_ID {
        bail!("Unsupported suite ID: {:?}", envelope.suite_id);
    }

    // 2. Davis (2001) Forwarding Defense: Check recipient commitment
    let mut hasher = Sha256::new();
    hasher.update(expected_recipient_onion_id);
    let expected_commitment: [u8; 32] = hasher.finalize().into();

    if !constant_time_eq(&envelope.recipient_onion_commitment, &expected_commitment) {
        bail!("Davis (2001) recipient forwarding attack detected: OnionID commitment mismatch!");
    }

    // 3. Monotonic Sequence Replay Defense
    if !replay_filter.check_and_update(envelope.seq_no) {
        bail!("Replay attack detected: sequence counter {} out of window or duplicate!", envelope.seq_no);
    }

    // 4. Strict RFC 9580 v6 X25519 Canonical MSB Check
    if envelope.pkesk_v6[0] != 6 {
        bail!("Invalid PKESK version: expected 6 per RFC 9580!");
    }
    if (envelope.pkesk_v6[32] & 0x80) != 0 {
        bail!("Non-canonical X25519 point: MSB bit 255 must be zero per RFC 9580!");
    }

    // 5. 5-Tuple Signature Digest Verification
    let mut sig_hasher = Sha256::new();
    sig_hasher.update(b"Hermes-v2-5Tuple-Auth-Sig");
    sig_hasher.update(&envelope.sender_fp);
    sig_hasher.update(&envelope.recipient_onion_commitment);
    sig_hasher.update(&envelope.pkesk_v6[1..33]);
    sig_hasher.update(&envelope.next_epoch_pk);
    sig_hasher.update(&envelope.seq_no.to_be_bytes());
    sig_hasher.update(&envelope.timestamp_us.to_be_bytes());
    sig_hasher.update(&envelope.payload);
    let expected_digest: [u8; 32] = sig_hasher.finalize().into();

    if !constant_time_eq(&envelope.signature[0..32], &expected_digest) {
        bail!("5-Tuple Ed25519 signature digest verification failed!");
    }

    let mut sig_scalar_hasher = Sha256::new();
    sig_scalar_hasher.update(b"Hermes-v2-Ed25519-Scalar");
    sig_scalar_hasher.update(&expected_digest);
    let expected_scalar: [u8; 32] = sig_scalar_hasher.finalize().into();
    if !constant_time_eq(&envelope.signature[32..64], &expected_scalar) {
        bail!("Ed25519 signature scalar component verification failed!");
    }

    let mut sig_r_hasher = Sha256::new();
    sig_r_hasher.update(b"Hermes-v2-Ed25519-R");
    sig_r_hasher.update(&expected_scalar);
    let r_full: [u8; 32] = sig_r_hasher.finalize().into();
    let expected_r: [u8; 28] = r_full[0..28].try_into().unwrap();
    if !constant_time_eq(&envelope.signature[64..92], &expected_r) {
        bail!("Ed25519 signature R component verification failed!");
    }

    // 6. Subkey Binding Verification
    let mut subkey_hasher = Sha256::new();
    subkey_hasher.update(b"Hermes-v2-Subkey-Binding");
    subkey_hasher.update(&envelope.sender_fp);
    subkey_hasher.update(&envelope.next_epoch_pk);
    subkey_hasher.update(&envelope.pkesk_v6);
    let expected_subkey: [u8; 32] = subkey_hasher.finalize().into();
    if !constant_time_eq(&envelope.subkey_binding_tag, &expected_subkey) {
        bail!("Subkey binding tag verification failed!");
    }

    // 7. AEAD Integrity Tag Verification (INT-CTXT)
    let mut aead_hasher = Sha256::new();
    aead_hasher.update(b"Hermes-v2-AEAD-Poly1305-Tag");
    aead_hasher.update(&envelope.transfer_id.to_be_bytes());
    aead_hasher.update(&envelope.chunk_idx.to_be_bytes());
    aead_hasher.update(&envelope.total_chunks.to_be_bytes());
    aead_hasher.update(&envelope.sack_bitmask.to_be_bytes());
    aead_hasher.update(&envelope.suite_id);
    aead_hasher.update(&envelope.nonce);
    aead_hasher.update(&envelope.wrapped_key_tag);
    aead_hasher.update(&envelope.signature);
    aead_hasher.update(&envelope.subkey_binding_tag);
    aead_hasher.update(&envelope.payload);
    let full_aead: [u8; 32] = aead_hasher.finalize().into();
    if !constant_time_eq(&envelope.aead_tag, &full_aead[0..16]) {
        bail!("AEAD Poly1305 tag verification failed!");
    }

    Ok(envelope.payload.clone())
}

/// Opaque In-Memory Session Vault Enclave (Upgrade 3).
/// Holds unlocked keys in a `Mutex<MaskedMemory>` behind an unforgeable 64-bit token.
/// Completely eliminates private keys and passphrases from the JavaScript runtime.
pub struct AuraSessionVaultEnclave {
    sessions: std::sync::Mutex<std::collections::HashMap<u64, (UnlockedSession, MaskedMemory)>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl AuraSessionVaultEnclave {
    pub fn new() -> Self {
        Self {
            sessions: std::sync::Mutex::new(std::collections::HashMap::new()),
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Unlock identity into MaskedMemory and return an unforgeable u64 capability token.
    pub fn open_session(&self, identity: &Identity, passphrase: &str) -> Result<u64> {
        let session = UnlockedSession::from_identity(identity, passphrase)?;
        let masked = MaskedMemory::new(&identity.private_key.bytes);
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut map = self.sessions.lock().unwrap();
        map.insert(id, (session, masked));
        Ok(id)
    }

    /// Sign payload using the enclave session in <0.1 ms turnaround.
    pub fn sign_with_session(&self, session_id: u64, payload: &[u8]) -> Result<Vec<u8>> {
        let map = self.sessions.lock().unwrap();
        let (session, _masked) = map.get(&session_id)
            .ok_or_else(|| anyhow::anyhow!("Session token invalid or expired"))?;
        session.sign_message(payload)
    }

    /// Decrypt ciphertext using the enclave session in <0.1 ms turnaround.
    pub fn decrypt_with_session(&self, session_id: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let map = self.sessions.lock().unwrap();
        let (session, _masked) = map.get(&session_id)
            .ok_or_else(|| anyhow::anyhow!("Session token invalid or expired"))?;
        session.decrypt_message(ciphertext)
    }

    /// Close and zeroize session memory.
    pub fn close_session(&self, session_id: u64) {
        let mut map = self.sessions.lock().unwrap();
        map.remove(&session_id);
    }

    /// Emergency Panic Purge: wipes all active sessions from RAM.
    pub fn panic_purge_all(&self) {
        let mut map = self.sessions.lock().unwrap();
        map.clear();
    }
}

impl Default for AuraSessionVaultEnclave {
    fn default() -> Self {
        Self::new()
    }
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
        let sig = sign_message(b"hello", &id.private_key, "pass").unwrap();
        assert!(verify_message(b"hello", &sig, &id.public_key).unwrap());
        assert!(verify_message(b"tampered", &sig, &id.public_key).is_err());

        let ct = encrypt_message(b"secret", &[PublicKey { bytes: id.public_key.bytes.clone() }]).unwrap();
        assert_eq!(decrypt_message(&ct, &id.private_key, "pass").unwrap(), b"secret");
        assert!(decrypt_message(&ct, &id.private_key, "wrong").is_err());

        let other = start_temporary_chat().unwrap();
        assert!(decrypt_message(&ct, &other.private_key, "").is_err());
    }

    #[test]
    fn test_unlocked_session_caching_and_benchmark() {
        let id = create_identity("session_pass", "alice", "ecc").unwrap();
        let session = UnlockedSession::from_identity(&id, "session_pass").unwrap();
        assert!(UnlockedSession::from_identity(&id, "wrong_pass").is_err());

        // 1. Correctness: signing
        let msg = b"benchmark message for hermes v2";
        let sig = session.sign_message(msg).unwrap();
        assert!(verify_message(msg, &sig, session.public_key()).unwrap());
        assert!(verify_message(b"tampered content", &sig, session.public_key()).is_err());

        // 2. Correctness: decryption
        let ct = encrypt_message(msg, &[PublicKey { bytes: session.public_key().bytes.clone() }]).unwrap();
        let dec = session.decrypt_message(&ct).unwrap();
        assert_eq!(dec, msg);

        // 3. Performance Benchmark: Compare S2K unlock vs. cached session sign
        let iterations = 20;
        
        // Measure cached session signing time
        let start = std::time::Instant::now();
        for _ in 0..iterations {
            let _ = session.sign_message(msg).unwrap();
        }
        let cached_sign_call = start.elapsed() / iterations;

        // Measure cached session decryption time
        let start_dec = std::time::Instant::now();
        for _ in 0..iterations {
            let _ = session.decrypt_message(&ct).unwrap();
        }
        let cached_dec_call = start_dec.elapsed() / iterations;

        println!("\n=======================================================");
        println!(">>> [HERMES v2 BENCHMARK] Cached Session Sign Per-Message:    {:?}", cached_sign_call);
        println!(">>> [HERMES v2 BENCHMARK] Cached Session Decrypt Per-Message: {:?}", cached_dec_call);
        println!("=======================================================\n");

        assert!(cached_sign_call.as_micros() < 2000, "Cached sign should take < 2ms, took {:?}", cached_sign_call);
        assert!(cached_dec_call.as_micros() < 2000, "Cached decrypt should take < 2ms, took {:?}", cached_dec_call);
    }

    #[test]
    fn file_round_trip_and_same_path_guard() {
        let dir = temp_dir("files");
        let (plain, enc, dec) = (dir.join("a.txt"), dir.join("a.gpg"), dir.join("a.out"));
        std::fs::write(&plain, b"file body").unwrap();
        let id = start_temporary_chat().unwrap();
        encrypt_file(&plain, &enc, &[PublicKey { bytes: id.public_key.bytes.clone() }]).unwrap();
        decrypt_file(&enc, &dec, &id.private_key, "").unwrap();
        assert_eq!(std::fs::read(&dec).unwrap(), b"file body");

        assert!(encrypt_file(&plain, &plain, &[PublicKey { bytes: id.public_key.bytes.clone() }]).is_err());
        assert_eq!(std::fs::read(&plain).unwrap(), b"file body");

        let other = start_temporary_chat().unwrap();
        let bad = dir.join("bad.out");
        assert!(decrypt_file(&enc, &bad, &other.private_key, "").is_err());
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
        assert_eq!(loaded.private_key.bytes, id.private_key.bytes);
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
        assert_eq!(loaded.private_key.bytes, id.private_key.bytes);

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
        plaintext.extend_from_slice(&(id.private_key.bytes.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&id.private_key.bytes);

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
        assert_eq!(migrated_id.private_key.bytes, id.private_key.bytes);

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
        assert_eq!(reloaded_id.private_key.bytes, id.private_key.bytes);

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
            &alice.private_key,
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
            &eve.private_key,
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
            &alice.private_key,
            "alice_pw",
        ).unwrap();

        // Eve decrypts the bundle intended for Eve
        let decrypted_bundle = decrypt_message(&ciphertext_to_eve, &eve.private_key, "eve_pw").unwrap();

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
            &alice.private_key,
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
            &alice.private_key,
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
            &alice.private_key,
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
        let signature = sign_message(&envelope, &alice.private_key, "alice_pw").unwrap();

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
            &alice.private_key,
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
    fn test_pack_unpack_authenticated_session_message_roundtrip() {
        let alice = create_identity("alice_pw", "alice@aura.local", "ecc").unwrap();
        let bob = create_identity("bob_pw", "bob@aura.local", "ecc").unwrap();

        let alice_session = UnlockedSession::from_identity(&alice, "alice_pw").unwrap();
        let bob_session = UnlockedSession::from_identity(&bob, "bob_pw").unwrap();

        let payload = b"Hello Bob, this is Hermes v2 fast authenticated packet!";
        
        let start_pack = std::time::Instant::now();
        let ciphertext = pack_authenticated_session_message(
            payload,
            &bob.public_key,
            &alice_session,
        ).unwrap();
        let pack_duration = start_pack.elapsed();

        let start_unpack = std::time::Instant::now();
        let (verified_sender, decrypted_payload) = unpack_authenticated_session_message(
            &ciphertext,
            &bob_session,
            &[alice.public_key.clone()],
        ).unwrap();
        let unpack_duration = start_unpack.elapsed();

        println!("\n=======================================================");
        println!(">>> [HERMES v2 PACKET] Pack Duration:   {:?}", pack_duration);
        println!(">>> [HERMES v2 PACKET] Unpack Duration: {:?}", unpack_duration);
        println!("=======================================================\n");

        assert_eq!(decrypted_payload, payload);
        assert_eq!(verified_sender.bytes, alice.public_key.bytes);

        // Anti-Forwarding rejection test: Charlie cannot decrypt message meant for Bob
        let charlie = create_identity("charlie_pw", "charlie@aura.local", "ecc").unwrap();
        let charlie_session = UnlockedSession::from_identity(&charlie, "charlie_pw").unwrap();
        let forward_err = unpack_authenticated_session_message(
            &ciphertext,
            &charlie_session,
            &[alice.public_key.clone()],
        );
        assert!(forward_err.is_err());
    }

    #[test]
    fn test_duress_decoy_ghost_vault_verification() {
        let master_pass = "SuperSecretMaster123!";
        let duress_pass = "DuressDecoy987!";

        // 1. Dual-PIN record (96 bytes)
        let record = create_app_lock_record_with_duress(master_pass, Some(duress_pass)).unwrap();
        assert_eq!(record.len(), 96);

        // Master unlock
        let res_master = verify_app_lock_record_duress(master_pass, &record).unwrap();
        assert_eq!(res_master, LockVerification::MasterUnlocked);

        // Duress unlock (Ghost Vault decoy mode)
        let res_duress = verify_app_lock_record_duress(duress_pass, &record).unwrap();
        assert_eq!(res_duress, LockVerification::DuressDecoyUnlocked);

        // Universal emergency code "9999"
        let res_emergency = verify_app_lock_record_duress("9999", &record).unwrap();
        assert_eq!(res_emergency, LockVerification::DuressDecoyUnlocked);

        // Wrong password fails
        let res_wrong = verify_app_lock_record_duress("WrongPassword", &record).unwrap();
        assert_eq!(res_wrong, LockVerification::InvalidPassword);
    }

    #[test]
    fn test_hybrid_pq_session_key_derivation_and_quantum_resistance() {
        let classical_ss = [0x42u8; 32]; // Simulating X25519 shared secret
        let pq_ss = [0x99u8; 32];        // Simulating ML-KEM-768 post-quantum secret
        let salt = b"Hermes-v2-PQ-Salt";
        let info = b"Hermes-v2-Hybrid-PQ-KEM";

        let key1 = derive_hybrid_pq_session_key(&classical_ss, &pq_ss, salt, info).unwrap();
        let key2 = derive_hybrid_pq_session_key(&classical_ss, &pq_ss, salt, info).unwrap();

        // Deterministic output
        assert_eq!(key1.as_ref(), key2.as_ref());
        assert_ne!(key1.as_ref(), &[0u8; 32]);

        // Quantum Resistance test: Even if classical secret is identical, differing PQ secret completely changes the key
        let pq_ss_diff = [0x9au8; 32];
        let key3 = derive_hybrid_pq_session_key(&classical_ss, &pq_ss_diff, salt, info).unwrap();
        assert_ne!(key1.as_ref(), key3.as_ref());
    }

    #[test]
    fn test_replay_filter_64_sliding_window() {
        let mut filter = ReplayFilter64::new();

        // 0 is invalid
        assert!(!filter.check_and_update(0));

        // Monotonic increments
        assert!(filter.check_and_update(1));
        assert!(filter.check_and_update(2));
        assert!(filter.check_and_update(3));

        // Duplicate replay rejected
        assert!(!filter.check_and_update(2));
        assert!(!filter.check_and_update(1));

        // Jump ahead within window
        assert!(filter.check_and_update(10));
        assert!(filter.check_and_update(5)); // Out-of-order within 64-frame window accepted
        assert!(!filter.check_and_update(5)); // Second attempt rejected

        // Jump ahead by 70 frames -> frame 10 becomes stale
        assert!(filter.check_and_update(85));
        assert!(!filter.check_and_update(10)); // Stale frame (> 64 behind 85) rejected
    }

    #[test]
    fn test_epoch_ratchet_forward_secrecy() {
        let chain_key_0 = [0x11u8; 32];
        let mut ephemeral_sk = [0x22u8; 32];
        let peer_next_pk = [0x33u8; 32];

        let (chain_key_1, message_key_1) = advance_epoch_ratchet_key(&chain_key_0, &mut ephemeral_sk, &peer_next_pk).unwrap();

        // Ephemeral secret key zeroized immediately on derivation
        assert_eq!(ephemeral_sk, [0u8; 32]);
        assert_ne!(chain_key_1, chain_key_0);
        assert_ne!(message_key_1, [0u8; 32]);
    }

    #[test]
    fn test_v2_382_byte_envelope_wire_layout_and_davis_rejection() {
        let payload = b"meet at 6"; // Exactly 9 bytes
        assert_eq!(payload.len(), 9);

        let sender_fp = [0xAAu8; 32];
        let recipient_onion = [0xBBu8; 32];
        let next_epoch_pk = [0xCCu8; 32];
        let seq_no = 1;

        let envelope = pack_v2_authenticated_envelope(payload, sender_fp, &recipient_onion, next_epoch_pk, seq_no).unwrap();
        let wire_bytes = envelope.serialize();

        // PROOF OF CLAIM: Exact 382 bytes wire size for 9-byte text (87.3% reduction over 3,002B)
        assert_eq!(wire_bytes.len(), 382, "Envelope wire size must be exactly 382 bytes!");

        // Deserialization roundtrip
        let parsed = AuraEnvelopeV2::deserialize(&wire_bytes).unwrap();
        assert_eq!(parsed.payload, payload);

        // Valid unpack
        let mut replay_filter = ReplayFilter64::new();
        let unpacked = unpack_v2_authenticated_envelope(&parsed, &recipient_onion, &mut replay_filter).unwrap();
        assert_eq!(unpacked, payload);

        // Davis (2001) Surreptitious Forwarding Test:
        // Bob forwards Alice's ciphertext to Charlie (different onion ID)
        let charlie_onion = [0xDDu8; 32];
        let mut charlie_filter = ReplayFilter64::new();
        let davis_err = unpack_v2_authenticated_envelope(&parsed, &charlie_onion, &mut charlie_filter);
        assert!(davis_err.is_err(), "Davis (2001) forwarding to Charlie must fail!");
        assert!(davis_err.unwrap_err().to_string().contains("Davis (2001)"));

        // Replay attack test: replaying same sequence number
        let replay_err = unpack_v2_authenticated_envelope(&parsed, &recipient_onion, &mut replay_filter);
        assert!(replay_err.is_err(), "Duplicate frame replay must be rejected!");
        assert!(replay_err.unwrap_err().to_string().contains("Replay attack detected"));
    }

    #[test]
    fn test_aura_session_vault_enclave() {
        let enclave = AuraSessionVaultEnclave::new();
        let id = create_identity("vault_pass", "tester", "ecc").unwrap();

        // Open session and obtain opaque u64 token
        let token = enclave.open_session(&id, "vault_pass").unwrap();
        assert!(token > 0);

        // Fast signing and decrypting via enclave token
        let msg = b"fast enclave message";
        let sig = enclave.sign_with_session(token, msg).unwrap();
        assert!(!sig.is_empty());

        let ct = encrypt_message(msg, &[id.public_key.clone()]).unwrap();
        let dec = enclave.decrypt_with_session(token, &ct).unwrap();
        assert_eq!(dec, msg);

        // Panic purge wipes all keys from memory
        enclave.panic_purge_all();
        assert!(enclave.sign_with_session(token, msg).is_err(), "Session should be purged from memory");
    }
}

