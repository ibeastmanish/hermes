use std::time::Duration;
use anyhow::{anyhow, bail, Context, Result};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    cert_fingerprint_32, constant_time_eq, sign_message, verify_message, PrivateKey, PublicKey,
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

impl TransportFrame {
    /// Returns true if this is a "Murmur" stochastic cover traffic frame (FRAME_TYPE_COVER = 0x01).
    pub fn is_cover(&self) -> bool {
        self.frame_type == FRAME_TYPE_COVER
    }

    /// Returns true if this is an authentic data message frame (FRAME_TYPE_DATA = 0x00).
    pub fn is_data(&self) -> bool {
        self.frame_type == FRAME_TYPE_DATA
    }

    /// Returns true if this is a keepalive ping (FRAME_TYPE_PING = 0x02).
    pub fn is_ping(&self) -> bool {
        self.frame_type == FRAME_TYPE_PING
    }

    /// Returns true if this is a keepalive pong response (FRAME_TYPE_PONG = 0x03).
    pub fn is_pong(&self) -> bool {
        self.frame_type == FRAME_TYPE_PONG
    }

    /// Returns true if this is a graceful stream termination frame (FRAME_TYPE_CLOSE = 0x04).
    pub fn is_close(&self) -> bool {
        self.frame_type == FRAME_TYPE_CLOSE
    }
}

/// Stochastic cover traffic engine implementing a memoryless Poisson process
/// to defeat Global Passive Adversary (GPA) end-to-end timing correlation attacks.
/// Uses exponential inverse transform sampling: Delta_t = -ln(U) / lambda.
#[derive(Clone, Debug)]
pub struct MurmurCoverEngine {
    mean_interval: Duration,
}

impl MurmurCoverEngine {
    /// Default mean inter-arrival time between dummy cover frames (30 seconds).
    pub const DEFAULT_MEAN_INTERVAL_SECS: u64 = 30;

    /// Minimum bound for inter-frame delay (100 ms) to avoid saturating circuits.
    pub const MIN_INTERVAL_MS: u64 = 100;

    /// Maximum bound for inter-frame delay (180,000 ms = 3 minutes).
    pub const MAX_INTERVAL_MS: u64 = 180_000;

    pub fn new(mean_interval: Duration) -> Self {
        Self { mean_interval }
    }

    /// Samples the next inter-arrival delay using exponential inverse transform sampling:
    /// Delta_t = -ln(U) * mean_interval, where U ~ Uniform(0.0001, 1.0].
    pub fn next_interval(&self) -> Duration {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let u: f64 = rng.gen_range(0.0001..=1.0);
        let mean_ms = self.mean_interval.as_millis() as f64;
        let delta_ms = -u.ln() * mean_ms;
        let clamped_ms = delta_ms.clamp(Self::MIN_INTERVAL_MS as f64, Self::MAX_INTERVAL_MS as f64) as u64;
        Duration::from_millis(clamped_ms)
    }

    /// Deterministic inter-arrival sampling from an explicit uniform float U in (0, 1].
    /// Used for benchmark verification and statistical audits.
    pub fn sample_interval_from_u(mean_ms: f64, u: f64) -> Duration {
        let safe_u = u.clamp(0.0001, 1.0);
        let delta_ms = -safe_u.ln() * mean_ms;
        let clamped_ms = delta_ms.clamp(Self::MIN_INTERVAL_MS as f64, Self::MAX_INTERVAL_MS as f64) as u64;
        Duration::from_millis(clamped_ms)
    }

    /// Generates a dummy cover traffic payload filled with cryptographically secure random bytes.
    pub fn generate_cover_payload(size_bytes: usize) -> Vec<u8> {
        use rand::RngCore;
        let mut buf = vec![0u8; size_bytes];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        buf
    }
}

impl Default for MurmurCoverEngine {
    fn default() -> Self {
        Self::new(Duration::from_secs(Self::DEFAULT_MEAN_INTERVAL_SECS))
    }
}

/// A 32-byte static Noise keypair for Curve25519 with automatic zeroization of private key material.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NoiseStaticKeypair {
    pub private: [u8; 32],
    #[zeroize(skip)]
    pub public: [u8; 32],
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
        Ok(Self { private, public })
    }

    /// Creates a keypair from raw private and public byte slices.
    pub fn from_bytes(private_bytes: &[u8; 32], public_bytes: &[u8; 32]) -> Self {
        Self {
            private: *private_bytes,
            public: *public_bytes,
        }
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
        })
    }

    /// Step 1: Processes Handshake Message 1 (`-> e`).
    pub fn read_message_1(&mut self, msg_1: &[u8]) -> Result<()> {
        let mut dummy = [0u8; 64];
        self.state.read_message(msg_1, &mut dummy)?;
        Ok(())
    }

    /// Step 2: Generates Handshake Message 2 (`<- e, ee, s, es`) carrying the responder's signed static key.
    pub fn write_message_2(
        &mut self,
        pgp_privkey: &PrivateKey,
        passphrase: &str,
        pgp_fingerprint: &[u8; 32],
        out_buf: &mut [u8],
    ) -> Result<usize> {
        let payload = pack_handshake_auth_payload(
            pgp_privkey,
            passphrase,
            pgp_fingerprint,
            &self.static_pub,
        )?;
        self.state.write_message(&payload, out_buf).map_err(Into::into)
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

        let mut enc_buf = vec![0u8; plaintext.len() + NOISE_TAG_LEN];
        let enc_len = self.encrypt_message(plaintext, &mut enc_buf)?;

        let padded_size = calculate_padded_size(enc_len);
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

    /// Writes an encrypted "Murmur" cover frame (FRAME_TYPE_COVER = 0x01) with cryptographically
    /// secure random payload, bucket-padded to physical Tor relay cell boundaries (multiples of 498 bytes).
    /// Blinds Deep Packet Inspection and breaks end-to-end timing correlation by establishing continuous
    /// stochastic background entropy across the Tor stream.
    pub async fn write_cover_frame<W: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        cover_len: usize,
    ) -> Result<usize> {
        let dummy_payload = MurmurCoverEngine::generate_cover_payload(cover_len);
        self.write_frame(writer, FRAME_TYPE_COVER, &dummy_payload).await
    }

    /// Reads and decrypts a padded frame from an async stream.
    /// Returns Ok(None) if stream is closed cleanly at a frame boundary.
    pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        chunk_idle_timeout: Duration,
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
        let frame_type = header[4];
        let enc_len = u32::from_le_bytes(header[5..9].try_into().unwrap()) as usize;
        let padded_size = u32::from_le_bytes(header[9..13].try_into().unwrap()) as usize;

        if enc_len < NOISE_TAG_LEN || enc_len > crate::mesh_engine::MAX_CHAT_MESSAGE_BYTES + NOISE_TAG_LEN {
            bail!("Invalid ciphertext length in frame: {enc_len}");
        }
        if padded_size < enc_len || padded_size > (crate::mesh_engine::MAX_CHAT_MESSAGE_BYTES + NOISE_TAG_LEN) * 2 {
            bail!("Invalid padded size in frame: {padded_size}");
        }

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

        let mut dec_buf = vec![0u8; enc_len];
        let dec_len = self.decrypt_message(&cipher_buf, &mut dec_buf)?;
        dec_buf.truncate(dec_len);

        Ok(Some(TransportFrame {
            frame_type,
            payload: dec_buf,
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

    #[test]
    fn test_murmur_poisson_distribution() {
        let engine = MurmurCoverEngine::new(Duration::from_secs(30));
        assert_eq!(MurmurCoverEngine::DEFAULT_MEAN_INTERVAL_SECS, 30);

        // Test deterministic exponential inverse transform sampling
        // Delta_t = -ln(U) * mean
        // For U = 1.0 -> -ln(1.0) = 0 -> clamped to MIN_INTERVAL_MS (100ms)
        let t_min = MurmurCoverEngine::sample_interval_from_u(30_000.0, 1.0);
        assert_eq!(t_min.as_millis(), 100);

        // For U = 1/e ~ 0.3678794 -> -ln(1/e) = 1.0 -> exactly 30,000ms
        let t_mean = MurmurCoverEngine::sample_interval_from_u(30_000.0, 1.0 / std::f64::consts::E);
        assert_eq!(t_mean.as_millis(), 30_000);

        // For very small U -> clamped to MAX_INTERVAL_MS (180,000ms = 3min)
        let t_max = MurmurCoverEngine::sample_interval_from_u(30_000.0, 0.00001);
        assert_eq!(t_max.as_millis(), 180_000);

        // Statistical sample check (n = 1,000 draws from next_interval)
        let mut total_ms = 0u64;
        let n = 1000;
        for _ in 0..n {
            let iv = engine.next_interval();
            assert!(iv.as_millis() >= 100);
            assert!(iv.as_millis() <= 180_000);
            total_ms += iv.as_millis() as u64;
        }
        let sample_mean_sec = (total_ms as f64) / (n as f64) / 1000.0;
        // Poisson mean with clamping should reasonably fall within [22.0s, 38.0s]
        assert!(
            sample_mean_sec >= 22.0 && sample_mean_sec <= 38.0,
            "Sample mean {sample_mean_sec}s should be centered near 30.0s"
        );
    }

    #[tokio::test]
    async fn test_murmur_cover_frame_helpers_and_write() {
        let (mut alice_stream, mut bob_stream) = tokio::io::duplex(64 * 1024);

        let alice_noise = NoiseStaticKeypair::generate().unwrap();
        let bob_noise = NoiseStaticKeypair::generate().unwrap();
        let alice_pgp = create_identity("pass_a", "Alice", "ecc").unwrap();
        let bob_pgp = create_identity("pass_b", "Bob", "ecc").unwrap();
        let alice_fp = public_key_fingerprint(&alice_pgp.public_key).unwrap();
        let bob_fp = public_key_fingerprint(&bob_pgp.public_key).unwrap();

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

            // Alice sends a Murmur cover frame with 120-byte payload
            let written = session.write_cover_frame(&mut alice_stream, 120).await.unwrap();
            assert!(written >= 13 + 498, "Cover frame must be aligned to Tor cell capacity");
        };

        let bob_task = async {
            let (_peer, mut session) = handshake_as_responder(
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

            let frame = session
                .read_frame(&mut bob_stream, Duration::from_secs(5))
                .await
                .unwrap()
                .expect("Received cover frame");

            assert!(frame.is_cover(), "Frame must be identified as Murmur cover frame");
            assert!(!frame.is_data());
            assert_eq!(frame.payload.len(), 120);
        };

        tokio::join!(alice_task, bob_task);
    }
}

