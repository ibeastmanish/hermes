//! Hermes IPC Wire Protocol
//! ------------------------
//! Shared protocol definitions for communication between the trusted Core parent
//! and the untrusted GUI child across anonymous inherited stdin/stdout pipes.
//!
//! Security Discipline:
//! - All frames are serialized using `postcard` with a 4-byte LE length prefix.
//! - Hard frame cap of 1 MiB (`MAX_FRAME`) protects against memory exhaustion.
//! - ZERO key material exists in this module; the GUI can never hold or import keys.
//! - `verified: bool` only ever flows Core -> GUI.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const MAX_FRAME: u32 = 1 << 20; // 1 MiB hard cap

pub type MessageId = String;
pub type TransferId = String;

// =========================================================================
// COMMAND ENUM: GUI -> CORE (Intents Only, All Treated as Untrusted Input)
// =========================================================================
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Command {
    // --- P2P Messaging ---
    SendChat {
        to_onion: String,
        text: String,
        timer_seconds: Option<u32>,
    },
    AddContact {
        hermes_id_or_onion: String,
        label: Option<String>,
    },
    RemoveContact {
        onion: String,
    },
    AcceptContactRequest {
        onion: String,
    },
    QueryContacts,

    // --- File Transfer ---
    SendFile {
        to_onion: String,
        file_path: String,
    },
    AcceptFile {
        transfer_id: TransferId,
        save_path: String,
    },
    CancelFile {
        transfer_id: TransferId,
    },

    // --- Identity & Standalone Cryptography ---
    CreateIdentity {
        user_id: String,
        passphrase: String,
        algo: String,
    },
    SignText {
        text: String,
        passphrase: String,
    },
    VerifyText {
        text: String,
        signature: String,
        pub_key_armor: String,
    },
    EncryptText {
        text: String,
        recipient_pub_key_armor: String,
    },
    DecryptText {
        ciphertext: String,
        passphrase: String,
    },

    // --- Vault & Master Lock ---
    SaveVault {
        passphrase: String,
        path: String,
    },
    LoadVault {
        passphrase: String,
        path: String,
    },

    // --- Standalone File Encryption (ChaCha20-Poly1305 + Argon2id) ---
    EncryptFile {
        input_path: String,
        output_path: String,
        passphrase: String,
    },
    DecryptFile {
        input_path: String,
        output_path: String,
        passphrase: String,
    },
    SetupMasterLock {
        password: String,
    },
    UnlockMasterLock {
        password: String,
    },
    LockApp,

    // --- Tor Network & Bridges ---
    StartTor {
        bridge_mode: Option<String>,
        custom_bridges: Vec<String>,
    },
    FreshStartTor,
    QueryTelemetry,
    FetchBridges {
        transport: Option<String>,
        source: Option<String>,
    },

    // --- Node Licensing & HWID ---
    QueryLicense,
    ActivateLicense {
        token: String,
    },
    ResetHWID,

    // --- Lifecycle ---
    Shutdown,
}

// =========================================================================
// EVENT ENUM: CORE -> GUI (Facts Decided and Emitted by Core)
// =========================================================================
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Event {
    // --- Messaging Events ---
    MessageReceived {
        message_id: MessageId,
        from_onion: String,
        text: String,
        verified: bool,             // Determined strictly by Core PGP verification
        timer_seconds: Option<u32>, // Disappearing message countdown
        timestamp: u64,
    },
    MessageSent {
        message_id: MessageId,
        to_onion: String,
        timestamp: u64,
    },
    MessageExpired {
        message_id: MessageId,
    },

    // --- Contacts & Presence ---
    ContactList(Vec<ContactDto>),
    ContactUpdated(ContactDto),
    PeerOnline {
        onion: String,
        latency_ms: u32,
    },
    PeerOffline {
        onion: String,
    },

    // --- File Transfer Progress ---
    TransferOffered {
        transfer_id: TransferId,
        from_onion: String,
        file_name: String,
        file_size: u64,
        sha256: String,
    },
    TransferProgress {
        transfer_id: TransferId,
        bytes_transferred: u64,
        total_bytes: u64,
        speed_bps: u64,
        direction: TransferDirection,
    },
    TransferComplete {
        transfer_id: TransferId,
        file_path: Option<String>,
        sha256_matched: bool,
    },
    TransferError {
        transfer_id: TransferId,
        error: String,
    },

    // --- Tor Telemetry ---
    TorStatusChanged {
        bootstrap_pct: u8,
        onion_address: Option<String>,
        relay_count: usize,
        circuit_count: usize,
    },
    TorLogEmitted {
        level: String,
        message: String,
    },
    BridgesFetched {
        bridges: Vec<String>,
    },

    // --- Identity & Crypto Results ---
    IdentityCreated {
        user_id: String,
        pub_key_armor: String,
        fingerprint: String,
    },
    TextSigned {
        signature: String,
    },
    TextVerified {
        verified: bool,
        signer_user_id: Option<String>,
        signer_fingerprint: Option<String>,
    },
    TextEncrypted {
        ciphertext: String,
    },
    TextDecrypted {
        plaintext: String,
    },

    // --- Vault & Master Lock ---
    VaultLoaded {
        identity_name: String,
        fingerprint: String,
        pub_key_armor: String,
    },
    VaultSaved {
        path: String,
    },
    MasterLockState {
        is_setup: bool,
        is_locked: bool,
    },

    // --- Licensing ---
    LicenseStatus(LicenseStatusDto),

    // --- System / Diagnostic Logs ---
    SystemLog {
        level: String,
        category: String,
        message: String,
        timestamp: u64,
    },
    Error {
        context: String,
        message: String,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ContactDto {
    pub onion: String,
    pub pub_key_armor: String,
    pub label: String,
    pub is_mutual: bool,
    pub online: bool,
    pub last_seen: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Sending,
    Receiving,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LicenseStatusDto {
    pub active: bool,
    pub hwid: String,
    pub tier: String,
    pub expiry: Option<u64>,
}

// =========================================================================
// FRAMING HELPERS
// =========================================================================

/// Writes a length-prefixed, postcard-serialized message into the writer and flushes.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let buf = postcard::to_stdvec(msg).map_err(io::Error::other)?;
    if buf.len() > MAX_FRAME as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {} exceeds MAX_FRAME {}", buf.len(), MAX_FRAME),
        ));
    }
    w.write_all(&(buf.len() as u32).to_le_bytes())?;
    w.write_all(&buf)?;
    w.flush()
}

/// Reads a 4-byte LE length prefix, verifies it is under 1 MiB, and deserializes via postcard.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut len_bytes = [0u8; 4];
    r.read_exact(&mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes);
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming frame length {} exceeds MAX_FRAME {}", len, MAX_FRAME),
        ));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    postcard::from_bytes(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_command_roundtrip() {
        let cmd = Command::SendChat {
            to_onion: "v73u48u...onion".to_string(),
            text: "Hello, sovereign network!".to_string(),
            timer_seconds: Some(60),
        };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &cmd).expect("write frame");

        let mut cursor = std::io::Cursor::new(buffer);
        let parsed: Command = read_frame(&mut cursor).expect("read frame");
        assert_eq!(cmd, parsed);
    }

    #[test]
    fn test_event_roundtrip() {
        let ev = Event::MessageReceived {
            message_id: "msg_123".to_string(),
            from_onion: "alice.onion".to_string(),
            text: "Verified payload".to_string(),
            verified: true,
            timer_seconds: Some(30),
            timestamp: 1730000000,
        };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &ev).expect("write frame");

        let mut cursor = std::io::Cursor::new(buffer);
        let parsed: Event = read_frame(&mut cursor).expect("read frame");
        assert_eq!(ev, parsed);
    }

    #[test]
    fn test_oversized_frame_rejected() {
        let mut buffer = Vec::new();
        let oversized = (MAX_FRAME + 10).to_le_bytes();
        buffer.extend_from_slice(&oversized);
        buffer.resize(MAX_FRAME as usize + 20, 0u8);

        let mut cursor = std::io::Cursor::new(buffer);
        let result: io::Result<Command> = read_frame(&mut cursor);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}
