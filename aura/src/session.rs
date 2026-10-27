use std::time::Duration;
use anyhow::{anyhow, bail, Context, Result};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    cert_fingerprint_32, constant_time_eq, sign_message, verify_message, MaskedMemory, PrivateKey, PublicKey,
};

/// Noise protocol pattern used for authenticated, forward-secret sessions over Tor streams.
pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Maximum buffer size for Noise messages (Noise specification max packet size is 65535 bytes).
pub const MAX_NOISE_MSG_LEN: usize = 65535;

/// Tag overhead for ChaCha20-Poly1305 in Noise.
pub const NOISE_TAG_LEN: usize = 16;

/// Magic bytes identifying a Hermes Noise Handshake frame (`HN01`).
pub const NOISE_HANDSHAKE_MAGIC: [u8; 4] = *b"HN01";

/// Magic bytes identifying an active Hermes Noise Transport frame (`HNFR`).
pub const NOISE_FRAME_MAGIC: [u8; 4] = *b"HNFR";

/// Transport frame type: standard chat/data message.
pub const FRAME_TYPE_DATA: u8 = 0x00;

/// Transport frame type: "Murmur" cover traffic dummy frame.
pub const FRAME_TYPE_COVER: u8 = 0x01;

/// Transport frame type: Ping keepalive.
pub const FRAME_TYPE_PING: u8 = 0x02;

/// Transport frame type: Pong response.
pub const FRAME_TYPE_PONG: u8 = 0x03;

/// Transport frame type: Graceful session termination.
pub const FRAME_TYPE_CLOSE: u8 = 0x04;

/// Represents an unpacked frame from a long-lived Noise session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportFrame {
    pub frame_type: u8,
    pub payload: Vec<u8>,
    pub wire_bytes: usize,
}

/// A 32-byte static Noise keypair for Curve25519 with automatic zeroization and XOR-masked memory protection.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NoiseStaticKeypair {
    pub private: [u8; 32],
    #[zeroize(skip)]
    pub public: [u8; 32],
    pub masked_private: MaskedMemory,
}

impl NoiseStaticKeypair {
    /// Generates a new random Curve25519 static keypair using `snow`.
    pub fn generate() -> Result<Self> {
        let builder = snow::Builder::new(NOISE_PATTERN.parse()?);
        let keypair = builder.generate_keypair()?;
        let mut private = [0u8; 32];
        let mut public = [0u8; 32];
        private.copy_from_slice(&keypair.private);
        public.copy_from_slice(&keypair.public);
        let masked_private = MaskedMemory::new(&private);
        Ok(Self { private, public, masked_private })
    }

    /// Creates a keypair from raw private and public byte slices.
    pub fn from_bytes(private_bytes: &[u8; 32], public_bytes: &[u8; 32]) -> Self {
        let masked_private = MaskedMemory::new(private_bytes);
        Self {
            private: *private_bytes,
            public: *public_bytes,
            masked_private,
        }
    }

    /// Unmasks the private key into a zeroizing heap buffer for inspection or snow initialization.
    pub fn unmask_private(&self) -> Zeroizing<Vec<u8>> {
        self.masked_private.unmask()
    }
}

/// Metadata of a remote peer authenticated via cross-layer OpenPGP signature during Noise handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// 32-byte normalized OpenPGP certificate fingerprint.
    pub pgp_fingerprint: [u8; 32],
    /// Remote 32-byte Curve25519 Noise static public key.
    pub noise_static_pub: [u8; 32],
}

/// Signs a 32-byte Noise static public key using the sender's long-term Sequoia OpenPGP private key.
pub fn sign_noise_static_key(
    noise_pubkey: &[u8; 32],
    pgp_privkey: &PrivateKey,
    passphrase: &str,
) -> Result<Vec<u8>> {
    sign_message(noise_pubkey, pgp_privkey, passphrase)
}

/// Verifies a detached OpenPGP signature over a 32-byte Noise static public key using the contact's public key.
pub fn verify_noise_static_key(
    noise_pubkey: &[u8; 32],
    signature: &[u8],
    pgp_pubkey: &PublicKey,
) -> Result<bool> {
    verify_message(noise_pubkey, signature, pgp_pubkey)
}

/// Encodes the authentication payload carried inside Noise handshake Message 2 and Message 3:
/// `[PGP Fingerprint (32B) || Signature Len (4B u32 BE) || Detached Signature (SB)]`
fn pack_handshake_auth_payload(
    pgp_privkey: &PrivateKey,
    passphrase: &str,
    pgp_fingerprint: &[u8; 32],
    noise_static_pub: &[u8; 32],
) -> Result<Vec<u8>> {
    let signature = sign_noise_static_key(noise_static_pub, pgp_privkey, passphrase)?;
    let sig_len = u32::try_from(signature.len())
        .map_err(|_| anyhow!("Signature length overflow in handshake payload"))?;

    let mut payload = Vec::with_capacity(36 + signature.len());
    payload.extend_from_slice(pgp_fingerprint);
    payload.extend_from_slice(&sig_len.to_be_bytes());
    payload.extend_from_slice(&signature);
    Ok(payload)
}

/// Unpacks and verifies the authentication payload received in Noise handshake Message 2 or Message 3.
fn unpack_and_verify_handshake_payload(
    payload: &[u8],
    remote_noise_static_pub: &[u8; 32],
    verified_contacts: &[PublicKey],
    expected_fingerprint: Option<&[u8; 32]>,
) -> Result<VerifiedPeer> {
    if payload.len() < 36 {
        bail!("Noise handshake authentication payload too short (must be >= 36 bytes)");
    }

    let mut peer_fp = [0u8; 32];
    peer_fp.copy_from_slice(&payload[0..32]);

    if let Some(expected_fp) = expected_fingerprint {
        if !constant_time_eq(&peer_fp, expected_fp) {
            bail!("Peer PGP fingerprint mismatch during Noise handshake");
        }
    }

    let sig_len = u32::from_be_bytes([payload[32], payload[33], payload[34], payload[35]]) as usize;
    if payload.len() < 36 + sig_len {
        bail!("Noise handshake signature truncated in payload");
    }
    let signature = &payload[36..36 + sig_len];

    // Find contact by fingerprint
    use sequoia_openpgp::cert::Cert;
    use sequoia_openpgp::parse::Parse;

    let mut matched_contact: Option<&PublicKey> = None;
    for contact in verified_contacts {
        if let Ok(cert) = Cert::from_bytes(&contact.bytes) {
            let fp = cert_fingerprint_32(&cert);
            if constant_time_eq(&fp, &peer_fp) {
                matched_contact = Some(contact);
                break;
            }
        }
    }

    let contact_pubkey = matched_contact
        .ok_or_else(|| anyhow!("Noise handshake received from unknown/unverified contact"))?;

    let valid = verify_noise_static_key(remote_noise_static_pub, signature, contact_pubkey)
        .context("Failed verifying peer's signed Noise static key with PGP certificate")?;
    if !valid {
        bail!("Invalid OpenPGP signature over Noise static public key");
    }

    Ok(VerifiedPeer {
        pgp_fingerprint: peer_fp,
        noise_static_pub: *remote_noise_static_pub,
    })
}

/// State machine for initiating a Noise XX handshake.
pub struct NoiseInitiator {
    state: snow::HandshakeState,
    static_pub: [u8; 32],
}

impl NoiseInitiator {
    /// Creates a new Noise initiator with a local Curve25519 static keypair.
    pub fn new(static_key: &NoiseStaticKeypair) -> Result<Self> {
        let builder = snow::Builder::new(NOISE_PATTERN.parse()?);
        let state = builder
            .local_private_key(&static_key.private)
            .build_initiator()?;
        Ok(Self {
            state,
            static_pub: static_key.public,
        })
    }

    /// Step 1: Generates Handshake Message 1 (`-> e`).
    pub fn write_message_1(&mut self, out_buf: &mut [u8]) -> Result<usize> {
        self.state.write_message(&[], out_buf).map_err(Into::into)
    }

    /// Step 2: Processes Handshake Message 2 (`<- e, ee, s, es`) and verifies the responder's PGP signature.
    pub fn read_message_2(
        &mut self,
        msg_2: &[u8],
        verified_contacts: &[PublicKey],
        expected_fingerprint: Option<&[u8; 32]>,
    ) -> Result<VerifiedPeer> {
        let mut payload = vec![0u8; MAX_NOISE_MSG_LEN];
        let payload_len = self.state.read_message(msg_2, &mut payload)?;
        let remote_static_slice = self
            .state
            .get_remote_static()
            .ok_or_else(|| anyhow!("Remote static key missing after Noise Message 2"))?;

        if remote_static_slice.len() != 32 {
            bail!("Invalid remote static key length: expected 32 bytes");
        }
        let mut remote_static = [0u8; 32];
        remote_static.copy_from_slice(remote_static_slice);

        unpack_and_verify_handshake_payload(
            &payload[..payload_len],
            &remote_static,
            verified_contacts,
            expected_fingerprint,
        )
    }

    /// Step 3: Generates Handshake Message 3 (`-> s, se`) carrying the initiator's signed static key,
    /// transitioning into an `EstablishedSession`.
    pub fn write_message_3(
        mut self,
        pgp_privkey: &PrivateKey,
        passphrase: &str,
        pgp_fingerprint: &[u8; 32],
        out_buf: &mut [u8],
    ) -> Result<(usize, EstablishedSession)> {
        let payload = pack_handshake_auth_payload(
            pgp_privkey,
            passphrase,
            pgp_fingerprint,
            &self.static_pub,
        )?;
        let msg_len = self.state.write_message(&payload, out_buf)?;

        if !self.state.is_handshake_finished() {
            bail!("Noise handshake did not transition to finished state on initiator");
        }

        let remote_static_slice = self
            .state
            .get_remote_static()
            .ok_or_else(|| anyhow!("Remote static key missing on initiator"))?;
        let mut remote_static_pub = [0u8; 32];
        remote_static_pub.copy_from_slice(remote_static_slice);

        let transport = self.state.into_transport_mode()?;
        Ok((
            msg_len,
            EstablishedSession {
                transport,
                remote_static_pub,
            },
        ))
    }
}

/// State machine for responding to a Noise XX handshake.
pub struct NoiseResponder {
    state: snow::HandshakeState,
    static_pub: [u8; 32],
    cached_auth_payload: Option<Vec<u8>>,
}

impl NoiseResponder {
    /// Creates a new Noise responder with a local Curve25519 static keypair.
    pub fn new(static_key: &NoiseStaticKeypair) -> Result<Self> {
        let builder = snow::Builder::new(NOISE_PATTERN.parse()?);
        let state = builder
            .local_private_key(&static_key.private)
            .build_responder()?;
        Ok(Self {
            state,
            static_pub: static_key.public,
            cached_auth_payload: None,
        })
    }

    /// Creates a responder configured with a precomputed authentication payload.
    pub fn with_precomputed_auth(
        static_key: &NoiseStaticKeypair,
        precomputed_auth: Vec<u8>,
    ) -> Result<Self> {
        let mut resp = Self::new(static_key)?;
        resp.cached_auth_payload = Some(precomputed_auth);
        Ok(resp)
    }

    /// Step 1: Processes Handshake Message 1 (`-> e`).
    pub fn read_message_1(&mut self, msg_1: &[u8]) -> Result<()> {
        let mut dummy = [0u8; 64];
        self.state.read_message(msg_1, &mut dummy)?;
        Ok(())
    }

    /// Step 2: Generates Handshake Message 2 (`<- e, ee, s, es`) carrying the responder's signed static key.
    /// Caches the signature over `static_pub` to prevent CPU DoS amplification from unauthenticated probers.
    pub fn write_message_2(
        &mut self,
        pgp_privkey: &PrivateKey,
        passphrase: &str,
        pgp_fingerprint: &[u8; 32],
        out_buf: &mut [u8],
    ) -> Result<usize> {
        let payload = if let Some(ref cached) = self.cached_auth_payload {
            cached.clone()
        } else {
            let p = pack_handshake_auth_payload(
                pgp_privkey,
                passphrase,
                pgp_fingerprint,
                &self.static_pub,
            )?;
            self.cached_auth_payload = Some(p.clone());
            p
        };
        self.state.write_message(&payload, out_buf).map_err(Into::into)
    }

    /// Transmits Message 2 using a precomputed authentication payload with zero signature calculation overhead.
    pub fn write_message_2_precomputed(
        &mut self,
        precomputed_payload: &[u8],
        out_buf: &mut [u8],
    ) -> Result<usize> {
        self.state.write_message(precomputed_payload, out_buf).map_err(Into::into)
    }

    /// Step 3: Processes Handshake Message 3 (`-> s, se`), verifies initiator's PGP signature,
    /// and transitions into an `EstablishedSession`.
    pub fn read_message_3(
        mut self,
        msg_3: &[u8],
        verified_contacts: &[PublicKey],
        expected_fingerprint: Option<&[u8; 32]>,
    ) -> Result<(VerifiedPeer, EstablishedSession)> {
        let mut payload = vec![0u8; MAX_NOISE_MSG_LEN];
        let payload_len = self.state.read_message(msg_3, &mut payload)?;

        if !self.state.is_handshake_finished() {
            bail!("Noise handshake did not transition to finished state on responder");
        }

        let remote_static_slice = self
            .state
            .get_remote_static()
            .ok_or_else(|| anyhow!("Remote static key missing on responder"))?;
        let mut remote_static_pub = [0u8; 32];
        remote_static_pub.copy_from_slice(remote_static_slice);

        let peer = unpack_and_verify_handshake_payload(
            &payload[..payload_len],
            &remote_static_pub,
            verified_contacts,
            expected_fingerprint,
        )?;

        let transport = self.state.into_transport_mode()?;
        Ok((
            peer,
            EstablishedSession {
                transport,
                remote_static_pub,
            },
        ))
    }
}

/// An active, authenticated Noise session operating in transport mode.
/// Provides symmetric ratcheting and Perfect Forward Secrecy for all exchanged messages.
pub struct EstablishedSession {
    transport: snow::TransportState,
    remote_static_pub: [u8; 32],
}

impl EstablishedSession {
    /// Encrypts an outgoing message using the ratcheting transport cipher.
    /// `out_buf` must be at least `plaintext.len() + NOISE_TAG_LEN` bytes.
    pub fn encrypt_message(&mut self, plaintext: &[u8], out_buf: &mut [u8]) -> Result<usize> {
        self.transport.write_message(plaintext, out_buf).map_err(Into::into)
    }

    /// Decrypts an incoming message using the ratcheting transport cipher.
    /// `out_buf` must be at least `ciphertext.len()` bytes.
    pub fn decrypt_message(&mut self, ciphertext: &[u8], out_buf: &mut [u8]) -> Result<usize> {
        self.transport.read_message(ciphertext, out_buf).map_err(Into::into)
    }

    /// Returns the verified 32-byte Curve25519 static public key of the remote peer.
    pub fn remote_static_key(&self) -> &[u8; 32] {
        &self.remote_static_pub
    }

    /// Writes an encrypted, bucket-padded frame over an async stream.
    pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        frame_type: u8,
        plaintext: &[u8],
    ) -> Result<usize> {
        use rand::RngCore;
        use tokio::io::AsyncWriteExt;
        use crate::mesh_engine::calculate_padded_size;

        if plaintext.len() > crate::mesh_engine::MAX_CHAT_MESSAGE_BYTES {
            bail!("Payload exceeds maximum message size");
        }

        // Authenticate frame_type inside Noise AEAD payload to prevent silent drop tampering
        let mut inner_plaintext = Vec::with_capacity(1 + plaintext.len());
        inner_plaintext.push(frame_type);
        inner_plaintext.extend_from_slice(plaintext);

        let mut enc_buf = vec![0u8; inner_plaintext.len() + NOISE_TAG_LEN];
        let enc_len = self.encrypt_message(&inner_plaintext, &mut enc_buf)?;

        // Calibrate total wire size (13B header + ciphertext + padding) to exact multiple of 498B (TOR_CELL_DATA_LEN)
        let total_wire_size = calculate_padded_size(13 + enc_len);
        let padded_size = total_wire_size - 13;
        let pad_len = padded_size.saturating_sub(enc_len);

        // Header: Magic(4B) + FrameType(1B) + EncLen(4B LE) + PaddedSize(4B LE) = 13 bytes
        let mut header = [0u8; 13];
        header[0..4].copy_from_slice(&NOISE_FRAME_MAGIC);
        header[4] = frame_type;
        header[5..9].copy_from_slice(&(enc_len as u32).to_le_bytes());
        header[9..13].copy_from_slice(&(padded_size as u32).to_le_bytes());

        writer.write_all(&header).await?;
        writer.write_all(&enc_buf[..enc_len]).await?;

        if pad_len > 0 {
            let mut pad_chunk = [0u8; 4096];
            let mut remaining = pad_len;
            while remaining > 0 {
                let to_write = remaining.min(pad_chunk.len());
                rand::rngs::OsRng.fill_bytes(&mut pad_chunk[..to_write]);
                writer.write_all(&pad_chunk[..to_write]).await?;
                remaining -= to_write;
            }
        }
        writer.flush().await?;

        Ok(13 + padded_size)
    }

    /// Reads and decrypts a padded frame from an async stream with standard chunk idle timeout.
    pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        chunk_idle_timeout: Duration,
    ) -> Result<Option<TransportFrame>> {
        self.read_frame_with_timeouts(reader, chunk_idle_timeout, None).await
    }

    /// Reads and decrypts a padded frame with dual-tier timeout (chunk idle + size-scaled overall deadline).
    pub async fn read_frame_with_timeouts<R: tokio::io::AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        chunk_idle_timeout: Duration,
        custom_overall_deadline: Option<Duration>,
    ) -> Result<Option<TransportFrame>> {
        use tokio::io::AsyncReadExt;

        let mut header = [0u8; 13];
        // Read first byte to detect clean EOF
        let first_byte_res = tokio::time::timeout(chunk_idle_timeout, reader.read(&mut header[0..1])).await;
        let n = match first_byte_res {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => bail!("Idle timeout waiting for frame header"),
        };
        if n == 0 {
            return Ok(None);
        }

        // Read remainder of header
        tokio::time::timeout(chunk_idle_timeout, reader.read_exact(&mut header[1..13]))
            .await
            .map_err(|_| anyhow!("Timeout reading frame header"))??;

        if header[0..4] != NOISE_FRAME_MAGIC {
            bail!("Invalid transport frame magic: expected HNFR, got {:?}", &header[0..4]);
        }
        let wire_frame_type = header[4];
        let enc_len = u32::from_le_bytes(header[5..9].try_into().unwrap()) as usize;
        let padded_size = u32::from_le_bytes(header[9..13].try_into().unwrap()) as usize;

        // Ciphertext must contain at least 1B frame_type + 16B Poly1305 MAC tag
        if enc_len < NOISE_TAG_LEN + 1 || enc_len > crate::mesh_engine::MAX_CHAT_MESSAGE_BYTES + NOISE_TAG_LEN + 1 {
            bail!("Invalid ciphertext length in frame: {enc_len}");
        }
        if padded_size < enc_len || padded_size > (crate::mesh_engine::MAX_CHAT_MESSAGE_BYTES + NOISE_TAG_LEN + 1) * 2 {
            bail!("Invalid padded size in frame: {padded_size}");
        }

        // Dual-tier timeout: compute size-scaled overall deadline matching mesh_engine
        let overall_deadline = custom_overall_deadline
            .unwrap_or_else(|| crate::mesh_engine::calculate_overall_deadline(padded_size));

        let read_body = async {
            let mut cipher_buf = vec![0u8; enc_len];
            tokio::time::timeout(chunk_idle_timeout, reader.read_exact(&mut cipher_buf))
                .await
                .map_err(|_| anyhow!("Timeout reading ciphertext"))??;

            // Drain padding without heap allocation
            let pad_len = padded_size - enc_len;
            if pad_len > 0 {
                let mut drain_buf = [0u8; 4096];
                let mut remaining = pad_len;
                while remaining > 0 {
                    let to_read = remaining.min(drain_buf.len());
                    let n = tokio::time::timeout(chunk_idle_timeout, reader.read(&mut drain_buf[..to_read]))
                        .await
                        .map_err(|_| anyhow!("Timeout draining padding"))??;
                    if n == 0 {
                        bail!("Unexpected EOF while draining padding");
                    }
                    remaining -= n;
                }
            }

            Ok(cipher_buf)
        };

        let cipher_buf = tokio::time::timeout(overall_deadline, read_body)
            .await
            .map_err(|_| anyhow!("Overall stream deadline exceeded"))??;

        let mut dec_buf = vec![0u8; enc_len];
        let dec_len = self.decrypt_message(&cipher_buf, &mut dec_buf)?;
        if dec_len < 1 {
            bail!("Decrypted frame is empty");
        }
        let auth_frame_type = dec_buf[0];
        if auth_frame_type != wire_frame_type {
            bail!("AEAD authentication failure: frame type mismatch (wire={:#04x}, authenticated={:#04x})", wire_frame_type, auth_frame_type);
        }
        let payload = dec_buf[1..dec_len].to_vec();

        Ok(Some(TransportFrame {
            frame_type: auth_frame_type,
            payload,
            wire_bytes: 13 + padded_size,
        }))
    }
}

/// Sends a framed Noise handshake step message (`[HN01 (4B) || step (1B) || len (2B BE) || payload]`).
pub async fn send_handshake_message<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    step: u8,
    payload: &[u8],
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    if payload.len() > u16::MAX as usize {
        bail!("Handshake message payload exceeds 65535 bytes");
    }
    writer.write_all(&NOISE_HANDSHAKE_MAGIC).await?;
    writer.write_all(&[step]).await?;
    writer.write_all(&(payload.len() as u16).to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a framed Noise handshake step message with timeout and step validation.
pub async fn read_handshake_message<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    expected_step: u8,
    timeout: Duration,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 7];
    tokio::time::timeout(timeout, reader.read_exact(&mut header))
        .await
        .map_err(|_| anyhow!("Timeout reading handshake header for step {expected_step}"))?
        .context("Failed reading handshake header")?;

    if header[0..4] != NOISE_HANDSHAKE_MAGIC {
        bail!("Invalid handshake magic: expected HN01, got {:?}", &header[0..4]);
    }
    if header[4] != expected_step {
        bail!("Handshake step mismatch: expected step {expected_step}, got {}", header[4]);
    }
    let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
    if payload_len == 0 || payload_len > MAX_NOISE_MSG_LEN {
        bail!("Invalid handshake message length: {payload_len}");
    }
    let mut payload = vec![0u8; payload_len];
    tokio::time::timeout(timeout, reader.read_exact(&mut payload))
        .await
        .map_err(|_| anyhow!("Timeout reading handshake payload for step {expected_step}"))?
        .context("Failed reading handshake payload")?;

    Ok(payload)
}

/// Executes the full 3-way Noise_XX handshake as an initiator over an async stream.
pub async fn handshake_as_initiator<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    static_key: &NoiseStaticKeypair,
    pgp_privkey: &PrivateKey,
    passphrase: &str,
    pgp_fingerprint: &[u8; 32],
    contacts: &[PublicKey],
    expected_fingerprint: Option<&[u8; 32]>,
) -> Result<(VerifiedPeer, EstablishedSession)> {
    let mut initiator = NoiseInitiator::new(static_key)?;

    // Step 1: -> e
    let mut msg1_buf = [0u8; MAX_NOISE_MSG_LEN];
    let msg1_len = initiator.write_message_1(&mut msg1_buf)?;
    send_handshake_message(stream, 1, &msg1_buf[..msg1_len]).await?;

    // Step 2: <- e, ee, s, es
    let msg2 = read_handshake_message(stream, 2, Duration::from_secs(30)).await?;
    let responder_peer = initiator.read_message_2(&msg2, contacts, expected_fingerprint)?;

    // Step 3: -> s, se
    let mut msg3_buf = [0u8; MAX_NOISE_MSG_LEN];
    let (msg3_len, session) = initiator.write_message_3(pgp_privkey, passphrase, pgp_fingerprint, &mut msg3_buf)?;
    send_handshake_message(stream, 3, &msg3_buf[..msg3_len]).await?;

    Ok((responder_peer, session))
}

/// Executes the full 3-way Noise_XX handshake as a responder over an async stream.
pub async fn handshake_as_responder<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    static_key: &NoiseStaticKeypair,
    pgp_privkey: &PrivateKey,
    passphrase: &str,
    pgp_fingerprint: &[u8; 32],
    contacts: &[PublicKey],
    expected_fingerprint: Option<&[u8; 32]>,
) -> Result<(VerifiedPeer, EstablishedSession)> {
    // Step 1: -> e
    let msg1 = read_handshake_message(stream, 1, Duration::from_secs(30)).await?;
    let mut responder = NoiseResponder::new(static_key)?;
    responder.read_message_1(&msg1)?;

    // Step 2: <- e, ee, s, es
    let mut msg2_buf = [0u8; MAX_NOISE_MSG_LEN];
    let msg2_len = responder.write_message_2(pgp_privkey, passphrase, pgp_fingerprint, &mut msg2_buf)?;
    send_handshake_message(stream, 2, &msg2_buf[..msg2_len]).await?;

    // Step 3: -> s, se
    let msg3 = read_handshake_message(stream, 3, Duration::from_secs(30)).await?;
    let (initiator_peer, session) = responder.read_message_3(&msg3, contacts, expected_fingerprint)?;

    Ok((initiator_peer, session))
}


/// Configuration for the "Murmur" Traffic-Analysis Mitigation Cover Engine.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MurmurConfig {
    pub enabled: bool,
    pub mean_interval_secs: f64,
    pub min_interval_secs: f64,
    pub max_interval_secs: f64,
    pub min_payload_bytes: usize,
    pub max_payload_bytes: usize,
}

impl Default for MurmurConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mean_interval_secs: 45.0,
            min_interval_secs: 15.0,
            max_interval_secs: 90.0,
            min_payload_bytes: 32,
            max_payload_bytes: 256,
        }
    }
}

/// Jitter and traffic metrics recorded by the Murmur cover engine.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct MurmurMetrics {
    pub cover_frames_sent: u64,
    pub cover_frames_received: u64,
    pub cover_bytes_sent: u64,
    pub cover_bytes_received: u64,
    pub last_cover_sent_ts: Option<u64>,
    pub last_cover_recv_ts: Option<u64>,
    pub inter_arrival_jitter_ms: Vec<u64>,
}

impl MurmurMetrics {
    pub fn record_sent(&mut self, wire_bytes: usize, now_millis: u64) {
        self.cover_frames_sent += 1;
        self.cover_bytes_sent += wire_bytes as u64;
        self.last_cover_sent_ts = Some(now_millis);
    }

    pub fn record_received(&mut self, wire_bytes: usize, now_millis: u64) {
        self.cover_frames_received += 1;
        self.cover_bytes_received += wire_bytes as u64;
        if let Some(last) = self.last_cover_recv_ts {
            if now_millis >= last {
                let jitter = now_millis - last;
                if self.inter_arrival_jitter_ms.len() >= 100 {
                    self.inter_arrival_jitter_ms.remove(0);
                }
                self.inter_arrival_jitter_ms.push(jitter);
            }
        }
        self.last_cover_recv_ts = Some(now_millis);
    }
}

/// The "Murmur" Cover Traffic Engine.
/// Manages Poisson-distributed dummy frame generation and jitter recording.
pub struct MurmurEngine {
    pub config: MurmurConfig,
    pub metrics: std::sync::Arc<std::sync::Mutex<MurmurMetrics>>,
}

impl MurmurEngine {
    pub fn new(config: MurmurConfig) -> Self {
        Self {
            config,
            metrics: std::sync::Arc::new(std::sync::Mutex::new(MurmurMetrics::default())),
        }
    }

    /// Samples a randomized Poisson (exponential inter-arrival) interval in seconds.
    /// Uses continuous inverse-CDF sampling from a truncated exponential distribution across
    /// [min_interval, max_interval] to eliminate boundary clamping spikes (which otherwise
    /// creates a distinct traffic-analysis fingerprint at exactly min and max intervals).
    pub fn next_interval(&self) -> Duration {
        use rand::Rng;
        let a = self.config.min_interval_secs;
        let b = self.config.max_interval_secs;
        let mu = self.config.mean_interval_secs;

        if a >= b || mu <= 0.0 {
            return Duration::from_secs_f64(mu.max(1.0));
        }

        let mut rng = rand::thread_rng();
        let u: f64 = rng.gen_range(0.000001..0.999999);

        // Truncated exponential inverse-CDF:
        // t = -mu * ln(e^(-a/mu) - U * (e^(-a/mu) - e^(-b/mu)))
        let exp_a = (-a / mu).exp();
        let exp_b = (-b / mu).exp();
        let cdf_term = exp_a - u * (exp_a - exp_b);
        let sample = -mu * cdf_term.ln();
        Duration::from_secs_f64(sample)
    }

    /// Generates a randomized dummy payload with CSPRNG bytes.
    pub fn generate_dummy_payload(&self) -> Vec<u8> {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let len = if self.config.max_payload_bytes > self.config.min_payload_bytes {
            use rand::Rng;
            rng.gen_range(self.config.min_payload_bytes..=self.config.max_payload_bytes)
        } else {
            self.config.min_payload_bytes
        };
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        buf
    }

    /// Sends a dummy cover frame over an established session if Murmur is enabled.
    pub async fn send_cover_frame<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        session: &mut EstablishedSession,
        writer: &mut W,
    ) -> Result<Option<usize>> {
        if !self.config.enabled {
            return Ok(None);
        }
        let dummy = self.generate_dummy_payload();
        let wire_bytes = session.write_frame(writer, FRAME_TYPE_COVER, &dummy).await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.metrics.lock().unwrap().record_sent(wire_bytes, now);
        Ok(Some(wire_bytes))
    }

    /// Helper to determine if an incoming frame is a cover traffic frame.
    /// If it is, records metrics and returns true so caller can silently discard it.
    pub fn handle_incoming_frame(&self, frame: &TransportFrame) -> bool {
        if frame.frame_type == FRAME_TYPE_COVER {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            self.metrics.lock().unwrap().record_received(frame.wire_bytes, now_ms);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_identity, public_key_fingerprint};

    #[test]
    fn test_noise_keypair_generation_and_zeroize() {
        let kp = NoiseStaticKeypair::generate().expect("Failed generating keypair");
        assert_ne!(kp.public, [0u8; 32]);
        assert_ne!(kp.private, [0u8; 32]);
    }

    #[test]
    fn test_noise_static_key_signing_and_verification() {
        let id = create_identity("pass", "alice@aura.local", "ecc").unwrap();
        let noise_kp = NoiseStaticKeypair::generate().unwrap();

        let sig = sign_noise_static_key(&noise_kp.public, &id.private_key, "pass").unwrap();
        assert!(verify_noise_static_key(&noise_kp.public, &sig, &id.public_key).unwrap());

        // Tampered key fails verification
        let mut bad_key = noise_kp.public;
        bad_key[0] ^= 0xFF;
        assert!(verify_noise_static_key(&bad_key, &sig, &id.public_key).is_err());
    }

    #[test]
    fn test_full_noise_xx_handshake_and_transport_roundtrip() {
        let alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();

        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();

        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();

        // 1. Initiator (Alice) and Responder (Bob) initialize
        let mut alice_init = NoiseInitiator::new(&alice_noise).unwrap();
        let mut bob_resp = NoiseResponder::new(&bob_noise).unwrap();

        // 2. Message 1: Alice -> Bob
        let mut msg1_buf = [0u8; MAX_NOISE_MSG_LEN];
        let msg1_len = alice_init.write_message_1(&mut msg1_buf).unwrap();
        bob_resp.read_message_1(&msg1_buf[..msg1_len]).unwrap();

        // 3. Message 2: Bob -> Alice (carries Bob's signed static Noise key)
        let mut msg2_buf = [0u8; MAX_NOISE_MSG_LEN];
        let msg2_len = bob_resp
            .write_message_2(&bob_pgp.private_key, "pass_b", &bob_fp, &mut msg2_buf)
            .unwrap();

        let alice_verified_peer = alice_init
            .read_message_2(
                &msg2_buf[..msg2_len],
                &[bob_pgp.public_key.clone()],
                Some(&bob_fp),
            )
            .unwrap();
        assert_eq!(alice_verified_peer.pgp_fingerprint, bob_fp);
        assert_eq!(alice_verified_peer.noise_static_pub, bob_noise.public);

        // 4. Message 3: Alice -> Bob (carries Alice's signed static Noise key)
        let mut msg3_buf = [0u8; MAX_NOISE_MSG_LEN];
        let (msg3_len, mut alice_session) = alice_init
            .write_message_3(&alice_pgp.private_key, "pass_a", &alice_fp, &mut msg3_buf)
            .unwrap();

        let (bob_verified_peer, mut bob_session) = bob_resp
            .read_message_3(
                &msg3_buf[..msg3_len],
                &[alice_pgp.public_key.clone()],
                Some(&alice_fp),
            )
            .unwrap();
        assert_eq!(bob_verified_peer.pgp_fingerprint, alice_fp);
        assert_eq!(bob_verified_peer.noise_static_pub, alice_noise.public);

        // 5. Active Transport: Alice sends to Bob
        let plaintext_1 = b"Hello Bob! This is an authenticated forward-secret Noise message.";
        let mut enc_buf = [0u8; MAX_NOISE_MSG_LEN];
        let enc_len = alice_session
            .encrypt_message(plaintext_1, &mut enc_buf)
            .unwrap();

        let mut dec_buf = [0u8; MAX_NOISE_MSG_LEN];
        let dec_len = bob_session
            .decrypt_message(&enc_buf[..enc_len], &mut dec_buf)
            .unwrap();
        assert_eq!(&dec_buf[..dec_len], plaintext_1);

        // 6. Active Transport: Bob replies to Alice
        let plaintext_2 = b"Acknowledged Alice. Transport ratchets are active.";
        let enc_len_2 = bob_session
            .encrypt_message(plaintext_2, &mut enc_buf)
            .unwrap();
        let dec_len_2 = alice_session
            .decrypt_message(&enc_buf[..enc_len_2], &mut dec_buf)
            .unwrap();
        assert_eq!(&dec_buf[..dec_len_2], plaintext_2);
    }

    #[test]
    fn test_handshake_rejects_untrusted_signer() {
        let _alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let eve_pgp = create_identity("pass_e", "eve@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();

        let eve_fp = public_key_fingerprint(&eve_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();

        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let eve_noise = NoiseStaticKeypair::generate().unwrap();

        let mut alice_init = NoiseInitiator::new(&alice_noise).unwrap();
        let mut eve_resp = NoiseResponder::new(&eve_noise).unwrap();

        let mut msg1_buf = [0u8; MAX_NOISE_MSG_LEN];
        let msg1_len = alice_init.write_message_1(&mut msg1_buf).unwrap();
        eve_resp.read_message_1(&msg1_buf[..msg1_len]).unwrap();

        // Eve responds signed with Eve's key, but Alice only trusts Bob
        let mut msg2_buf = [0u8; MAX_NOISE_MSG_LEN];
        let msg2_len = eve_resp
            .write_message_2(&eve_pgp.private_key, "pass_e", &eve_fp, &mut msg2_buf)
            .unwrap();

        let result = alice_init.read_message_2(
            &msg2_buf[..msg2_len],
            &[bob_pgp.public_key.clone()],
            Some(&bob_fp), // Alice expects Bob
        );
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Peer PGP fingerprint mismatch")
                || err.contains("unknown/unverified contact")
        );
    }


    #[test]
    fn test_murmur_poisson_interval_sampling_bounds() {
        let config = MurmurConfig {
            enabled: true,
            mean_interval_secs: 45.0,
            min_interval_secs: 15.0,
            max_interval_secs: 90.0,
            min_payload_bytes: 32,
            max_payload_bytes: 256,
        };
        let engine = MurmurEngine::new(config);

        let mut intervals = Vec::new();
        for _ in 0..1000 {
            let iv = engine.next_interval();
            let secs = iv.as_secs_f64();
            assert!(secs >= 15.0, "Interval must respect min bound: {secs}");
            assert!(secs <= 90.0, "Interval must respect max bound: {secs}");
            intervals.push(secs);
        }

        let mean: f64 = intervals.iter().sum::<f64>() / intervals.len() as f64;
        assert!(mean >= 30.0 && mean <= 60.0, "Sample mean should center near 45s: {mean}");
    }

    #[tokio::test]
    async fn test_murmur_engine_cover_traffic_transmission_and_silent_discard() {
        let alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();

        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();

        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();

        let (mut alice_stream, mut bob_stream) = tokio::io::duplex(65536);

        let murmur_alice = MurmurEngine::new(MurmurConfig::default());
        let murmur_bob = MurmurEngine::new(MurmurConfig::default());

        let alice_task = async {
            let (_bob_peer, mut session) = handshake_as_initiator(
                &mut alice_stream,
                &alice_noise,
                &alice_pgp.private_key,
                "pass_a",
                &alice_fp,
                &[bob_pgp.public_key.clone()],
                Some(&bob_fp),
            )
            .await
            .unwrap();

            // Alice sends a genuine cover frame via MurmurEngine
            let wire = murmur_alice.send_cover_frame(&mut session, &mut alice_stream).await.unwrap().unwrap();
            assert!(wire >= 498, "Cover frame must be at least 498-byte cell aligned");
            assert_eq!(wire % crate::mesh_engine::TOR_CELL_DATA_LEN, 0, "Cover frame must be exact multiple of 498");

            // Alice sends a regular chat frame
            session.write_frame(&mut alice_stream, FRAME_TYPE_DATA, b"Real message").await.unwrap();

            drop(alice_stream);
        };

        let bob_task = async {
            let (_alice_peer, mut session) = handshake_as_responder(
                &mut bob_stream,
                &bob_noise,
                &bob_pgp.private_key,
                "pass_b",
                &bob_fp,
                &[alice_pgp.public_key.clone()],
                Some(&alice_fp),
            )
            .await
            .unwrap();

            // Bob receives frame 1 (Cover frame)
            let f1 = session.read_frame(&mut bob_stream, Duration::from_secs(5)).await.unwrap().unwrap();
            let is_cover = murmur_bob.handle_incoming_frame(&f1);
            assert!(is_cover, "f1 must be identified as Murmur cover frame");
            assert_eq!(murmur_bob.metrics.lock().unwrap().cover_frames_received, 1);

            // Bob receives frame 2 (Data frame)
            let f2 = session.read_frame(&mut bob_stream, Duration::from_secs(5)).await.unwrap().unwrap();
            let is_cover_2 = murmur_bob.handle_incoming_frame(&f2);
            assert!(!is_cover_2, "f2 is real data, not cover");
            assert_eq!(f2.frame_type, FRAME_TYPE_DATA);
            assert_eq!(f2.payload, b"Real message");
        };

        tokio::join!(alice_task, bob_task);
        assert_eq!(murmur_alice.metrics.lock().unwrap().cover_frames_sent, 1);
        let sent_ts = murmur_alice.metrics.lock().unwrap().last_cover_sent_ts.unwrap();
        let recv_ts = murmur_bob.metrics.lock().unwrap().last_cover_recv_ts.unwrap();
        assert!(sent_ts > 1_700_000_000_000, "Sent timestamp must be in milliseconds: {sent_ts}");
        assert!(recv_ts > 1_700_000_000_000, "Received timestamp must be in milliseconds: {recv_ts}");
    }

    #[tokio::test]
    async fn test_async_stream_handshake_and_bidirectional_frames() {
        let alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();

        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();

        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();

        let (mut alice_stream, mut bob_stream) = tokio::io::duplex(65536);

        let alice_task = async {
            let (bob_peer, mut session) = handshake_as_initiator(
                &mut alice_stream,
                &alice_noise,
                &alice_pgp.private_key,
                "pass_a",
                &alice_fp,
                &[bob_pgp.public_key.clone()],
                Some(&bob_fp),
            )
            .await
            .unwrap();

            assert_eq!(bob_peer.pgp_fingerprint, bob_fp);

            // Alice sends a data frame
            let wire_1 = session
                .write_frame(&mut alice_stream, FRAME_TYPE_DATA, b"Hello Bob via Noise!")
                .await
                .unwrap();
            assert!(wire_1 > 20);

            // Alice sends a Murmur cover traffic dummy frame
            let wire_cover = session
                .write_frame(&mut alice_stream, FRAME_TYPE_COVER, b"dummy cover traffic payload")
                .await
                .unwrap();
            assert!(wire_cover > 20);

            // Alice receives Bob's reply
            let reply = session
                .read_frame(&mut alice_stream, Duration::from_secs(5))
                .await
                .unwrap()
                .expect("Bob sent a frame");
            assert_eq!(reply.frame_type, FRAME_TYPE_DATA);
            assert_eq!(reply.payload, b"Acknowledged, Alice!");

            // Alice cleanly shuts down stream
            drop(alice_stream);
        };

        let bob_task = async {
            let (alice_peer, mut session) = handshake_as_responder(
                &mut bob_stream,
                &bob_noise,
                &bob_pgp.private_key,
                "pass_b",
                &bob_fp,
                &[alice_pgp.public_key.clone()],
                Some(&alice_fp),
            )
            .await
            .unwrap();

            assert_eq!(alice_peer.pgp_fingerprint, alice_fp);

            // Bob receives Alice's data frame
            let f1 = session
                .read_frame(&mut bob_stream, Duration::from_secs(5))
                .await
                .unwrap()
                .expect("Alice sent frame 1");
            assert_eq!(f1.frame_type, FRAME_TYPE_DATA);
            assert_eq!(f1.payload, b"Hello Bob via Noise!");

            // Bob receives Alice's cover frame
            let f_cover = session
                .read_frame(&mut bob_stream, Duration::from_secs(5))
                .await
                .unwrap()
                .expect("Alice sent cover frame");
            assert_eq!(f_cover.frame_type, FRAME_TYPE_COVER);
            assert_eq!(f_cover.payload, b"dummy cover traffic payload");

            // Bob replies
            session
                .write_frame(&mut bob_stream, FRAME_TYPE_DATA, b"Acknowledged, Alice!")
                .await
                .unwrap();

            // Bob reads until EOF (Alice dropped stream)
            let eof = session
                .read_frame(&mut bob_stream, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(eof.is_none());
        };

        tokio::join!(alice_task, bob_task);
    }

    #[tokio::test]
    async fn test_frame_wire_quantization_exact_tor_cells() {
        use crate::mesh_engine::TOR_CELL_DATA_LEN;

        let alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();
        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();
        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();

        let (mut alice_stream, mut bob_stream) = tokio::io::duplex(256 * 1024);

        let alice_task = async {
            let (_bob_peer, mut session) = handshake_as_initiator(
                &mut alice_stream,
                &alice_noise,
                &alice_pgp.private_key,
                "pass_a",
                &alice_fp,
                &[bob_pgp.public_key.clone()],
                Some(&bob_fp),
            )
            .await
            .unwrap();

            let test_sizes = [0, 1, 10, 100, 400, 480, 500, 996, 1000, 5000];
            for size in test_sizes {
                let payload = vec![0x42u8; size];
                let wire_bytes = session.write_frame(&mut alice_stream, FRAME_TYPE_DATA, &payload).await.unwrap();
                assert_eq!(
                    wire_bytes % TOR_CELL_DATA_LEN,
                    0,
                    "Payload size {size} wire bytes {wire_bytes} must be an exact multiple of 498"
                );
            }
        };

        let bob_task = async {
            let (_alice_peer, mut session) = handshake_as_responder(
                &mut bob_stream,
                &bob_noise,
                &bob_pgp.private_key,
                "pass_b",
                &bob_fp,
                &[alice_pgp.public_key.clone()],
                Some(&alice_fp),
            )
            .await
            .unwrap();

            let test_sizes = [0, 1, 10, 100, 400, 480, 500, 996, 1000, 5000];
            for size in test_sizes {
                let frame = session.read_frame(&mut bob_stream, Duration::from_secs(5)).await.unwrap().unwrap();
                assert_eq!(frame.frame_type, FRAME_TYPE_DATA);
                assert_eq!(frame.payload.len(), size);
                assert_eq!(frame.wire_bytes % TOR_CELL_DATA_LEN, 0);
            }
        };

        tokio::join!(alice_task, bob_task);
    }

    #[tokio::test]
    async fn test_frame_type_mutation_fails_aead_verification() {
        use tokio::io::AsyncWriteExt;

        let alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();
        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();
        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();

        let (mut alice_stream, mut bob_stream) = tokio::io::duplex(65536);

        let alice_task = async {
            let (_bob_peer, mut session) = handshake_as_initiator(
                &mut alice_stream,
                &alice_noise,
                &alice_pgp.private_key,
                "pass_a",
                &alice_fp,
                &[bob_pgp.public_key.clone()],
                Some(&bob_fp),
            )
            .await
            .unwrap();

            // Write a legitimate DATA frame into a buffer
            let mut buf = Vec::new();
            session.write_frame(&mut buf, FRAME_TYPE_DATA, b"Important chat message").await.unwrap();

            // Adversary mutates byte 4 (unencrypted wire frame_type) to FRAME_TYPE_COVER (0x01)
            assert_eq!(buf[4], FRAME_TYPE_DATA);
            buf[4] = FRAME_TYPE_COVER;

            // Transmit corrupted frame to Bob
            alice_stream.write_all(&buf).await.unwrap();
        };

        let bob_task = async {
            let (_alice_peer, mut session) = handshake_as_responder(
                &mut bob_stream,
                &bob_noise,
                &bob_pgp.private_key,
                "pass_b",
                &bob_fp,
                &[alice_pgp.public_key.clone()],
                Some(&alice_fp),
            )
            .await
            .unwrap();

            // Bob attempts to read frame; must fail AEAD verification and NOT be silently dropped
            let res = session.read_frame(&mut bob_stream, Duration::from_secs(5)).await;
            assert!(res.is_err(), "Mutated wire frame type must be rejected with error");
            let err = res.unwrap_err().to_string();
            assert!(
                err.contains("AEAD authentication failure") || err.contains("frame type mismatch"),
                "Expected AEAD mismatch error, got: {err}"
            );
        };

        tokio::join!(alice_task, bob_task);
    }

    #[tokio::test]
    async fn test_ciphertext_frame_type_tamper_fails_mac() {
        use tokio::io::AsyncWriteExt;

        let alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();
        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();
        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();

        let (mut alice_stream, mut bob_stream) = tokio::io::duplex(65536);

        let alice_task = async {
            let (_bob_peer, mut session) = handshake_as_initiator(
                &mut alice_stream,
                &alice_noise,
                &alice_pgp.private_key,
                "pass_a",
                &alice_fp,
                &[bob_pgp.public_key.clone()],
                Some(&bob_fp),
            )
            .await
            .unwrap();

            let mut buf = Vec::new();
            session.write_frame(&mut buf, FRAME_TYPE_DATA, b"Important chat message").await.unwrap();

            // Corrupt ciphertext byte 0 (offset 13 is start of ciphertext)
            buf[13] ^= 0x01;

            alice_stream.write_all(&buf).await.unwrap();
        };

        let bob_task = async {
            let (_alice_peer, mut session) = handshake_as_responder(
                &mut bob_stream,
                &bob_noise,
                &bob_pgp.private_key,
                "pass_b",
                &bob_fp,
                &[alice_pgp.public_key.clone()],
                Some(&alice_fp),
            )
            .await
            .unwrap();

            let res = session.read_frame(&mut bob_stream, Duration::from_secs(5)).await;
            assert!(res.is_err(), "Tampered ciphertext must fail AEAD MAC verification");
        };

        tokio::join!(alice_task, bob_task);
    }

    #[tokio::test]
    async fn test_session_read_frame_overall_deadline_slowloris() {
        use tokio::io::AsyncWriteExt;

        let alice_pgp = create_identity("pass_a", "alice@aura.local", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "bob@aura.local", "ecc").unwrap();
        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();
        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();

        let (mut alice_stream, mut bob_stream) = tokio::io::duplex(65536);

        let alice_task = async {
            let (_bob_peer, _session) = handshake_as_initiator(
                &mut alice_stream,
                &alice_noise,
                &alice_pgp.private_key,
                "pass_a",
                &alice_fp,
                &[bob_pgp.public_key.clone()],
                Some(&bob_fp),
            )
            .await
            .unwrap();

            // Craft raw frame: Header + Ciphertext + Padding
            let enc_len: u32 = 17; // 1B type + 16B tag
            let padded_size: u32 = 2000;
            let mut header = [0u8; 13];
            header[0..4].copy_from_slice(&NOISE_FRAME_MAGIC);
            header[4] = FRAME_TYPE_DATA;
            header[5..9].copy_from_slice(&enc_len.to_le_bytes());
            header[9..13].copy_from_slice(&padded_size.to_le_bytes());

            alice_stream.write_all(&header).await.unwrap();
            alice_stream.write_all(&vec![0xAA; enc_len as usize]).await.unwrap();

            // Trickle padding in 10-byte chunks every 20ms
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                if alice_stream.write_all(&[0xBB; 10]).await.is_err() {
                    break;
                }
            }
        };

        let bob_task = async {
            let (_alice_peer, mut session) = handshake_as_responder(
                &mut bob_stream,
                &bob_noise,
                &bob_pgp.private_key,
                "pass_b",
                &bob_fp,
                &[alice_pgp.public_key.clone()],
                Some(&alice_fp),
            )
            .await
            .unwrap();

            // Set chunk idle timeout to 5s, but overall deadline to 50ms
            let res = session
                .read_frame_with_timeouts(&mut bob_stream, Duration::from_secs(5), Some(Duration::from_millis(50)))
                .await;

            assert!(res.is_err(), "Slowloris trickle must exceed overall deadline");
            let err = res.unwrap_err().to_string();
            assert!(
                err.contains("Overall stream deadline exceeded"),
                "Expected deadline exceeded, got: {err}"
            );
        };

        tokio::join!(alice_task, bob_task);
    }
}

