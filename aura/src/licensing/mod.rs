//! Licensing and access gate for Hermes & Aura

pub mod hwid;
pub mod cert;
pub mod updater;

pub use hwid::{NodeHwid, generate_test_salt};
pub use cert::{LicenseCertificate, LicenseTier, LicenseVerifier, VerificationResult};
pub use updater::{check_recent_rollback, verify_and_stage_binary, verify_ota_offer, OtaOffer};
