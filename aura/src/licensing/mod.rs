//! Licensing, Access Gate & Remote Decommission Subsystem for Hermes & Aura

pub mod hwid;
pub mod cert;
pub mod self_destruct;
pub mod updater;

pub use hwid::{NodeHwid, generate_test_salt};
pub use cert::{LicenseCertificate, LicenseTier, LicenseVerifier, VerificationResult};
pub use self_destruct::{execute_self_destruct, verify_admin_command, AdminAction, AdminCommandPayload};
pub use updater::{check_recent_rollback, verify_and_stage_binary, verify_ota_offer, OtaOffer};
