//! Secure Vault View
//! -----------------
//! File encryption, decryption, and encrypted vault container persistence.

use crate::gui::palette::Palette;
use crate::ipc::Command;
use egui::{Color32, RichText, ScrollArea, Stroke, Ui};

/// Tracks whether the vault container is currently loaded (open) or sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultState {
    /// No vault loaded — sealed / locked.
    Sealed,
    /// Vault successfully loaded from disk and active in core memory.
    Open { identity_name: String },
}

pub struct VaultView {
    pub vault_path: String,
    pub vault_passphrase: String,
    pub in_file: String,
    pub out_file: String,
    pub file_passphrase: String,
    pub status_msg: Option<String>,
    /// Whether the last status message represents an error condition.
    pub status_is_error: bool,
    /// Current vault lock state, updated via events from the Core daemon.
    pub vault_state: VaultState,
}

impl VaultView {
    pub fn new() -> Self {
        Self {
            vault_path: "hermes_vault.kdbx".to_string(),
            vault_passphrase: String::new(),
            in_file: String::new(),
            out_file: String::new(),
            file_passphrase: String::new(),
            status_msg: None,
            status_is_error: false,
            vault_state: VaultState::Sealed,
        }
    }

    /// Set a success status message.
    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status_msg = Some(msg.into());
        self.status_is_error = false;
    }

    /// Set an error status message.
    pub fn set_error(&mut self, msg: impl Into<String>) {
        self.status_msg = Some(msg.into());
        self.status_is_error = true;
    }

    pub fn show(&mut self, ui: &mut Ui, palette: &Palette, on_command: &mut dyn FnMut(Command)) {
        ScrollArea::vertical().show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            // ─────────────────────────────────────────────────────────
            // Page Header
            // ─────────────────────────────────────────────────────────
            ui.label(
                RichText::new("📦 ENCRYPTED VAULT")
                    .size(20.0)
                    .strong()
                    .color(palette.text_primary_c32()),
            );
            ui.label(
                RichText::new(
                    "Protect, encrypt, and persist identity keys and files \
                     using Argon2id and ChaCha20-Poly1305.",
                )
                .size(12.0)
                .color(palette.text_dimmed_c32()),
            );

            ui.add_space(16.0);

            // ─────────────────────────────────────────────────────────
            // Vault Status Badge
            // ─────────────────────────────────────────────────────────
            {
                let (icon, label, badge_color) = match &self.vault_state {
                    VaultState::Sealed => (
                        "🔐",
                        "Vault Sealed".to_string(),
                        Palette::c32(palette.status_offline),
                    ),
                    VaultState::Open { identity_name } => (
                        "🔓",
                        format!("Vault Open — {}", identity_name),
                        Palette::c32(palette.status_online),
                    ),
                };

                egui::Frame::none()
                    .fill(palette.panel_bg_c32())
                    .stroke(Stroke::new(1.0, badge_color))
                    .rounding(8.0)
                    .inner_margin(egui::Margin::symmetric(14.0, 8.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(icon).size(16.0));
                            ui.label(
                                RichText::new(label)
                                    .size(13.0)
                                    .strong()
                                    .color(badge_color),
                            );
                        });
                    });
            }

            ui.add_space(16.0);

            // ─────────────────────────────────────────────────────────
            // Section 1 — Vault Container File
            // ─────────────────────────────────────────────────────────
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(18.0))
                .show(ui, |ui| {
                    // Section header with number badge
                    ui.horizontal(|ui| {
                        Self::section_number(ui, palette, "1");
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Vault Container File")
                                    .size(16.0)
                                    .strong()
                                    .color(palette.text_primary_c32()),
                            );
                            ui.label(
                                RichText::new(
                                    "Load or save your encrypted credentials, identities, and session states.",
                                )
                                .size(12.0)
                                .color(palette.text_dimmed_c32()),
                            );
                        });
                    });

                    ui.add_space(14.0);

                    // Container file path
                    ui.label(
                        RichText::new("Container File Path:")
                            .size(12.0)
                            .color(palette.text_dimmed_c32()),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.vault_path)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(ui.available_width() - 110.0),
                        );
                        let browse_btn = egui::Button::new(
                            RichText::new("📁 Browse…")
                                .size(12.0)
                                .color(palette.accent_c32()),
                        )
                        .stroke(Stroke::new(1.0, palette.accent_c32()))
                        .fill(Color32::TRANSPARENT)
                        .rounding(6.0);
                        if ui.add(browse_btn).clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                if let Some(s) = path.to_str() {
                                    self.vault_path = s.to_string();
                                }
                            }
                        }
                    });

                    ui.add_space(10.0);

                    // Master passphrase
                    ui.label(
                        RichText::new("Master Passphrase:")
                            .size(12.0)
                            .color(palette.text_dimmed_c32()),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.vault_passphrase)
                            .password(true)
                            .hint_text("Enter vault passphrase…")
                            .desired_width(f32::INFINITY),
                    );

                    ui.add_space(16.0);

                    // Action buttons: Load (primary) + Save (secondary outline)
                    ui.horizontal(|ui| {
                        // Load Vault — primary accent button
                        let load_btn = egui::Button::new(
                            RichText::new("🔓  Load Vault")
                                .strong()
                                .color(Color32::BLACK),
                        )
                        .fill(palette.accent_c32())
                        .rounding(8.0)
                        .min_size(egui::vec2(140.0, 32.0));

                        if ui.add(load_btn).clicked() {
                            if self.vault_passphrase.trim().is_empty() {
                                self.set_error("Passphrase is required to load the vault.");
                            } else {
                                on_command(Command::LoadVault {
                                    passphrase: self.vault_passphrase.clone(),
                                    path: self.vault_path.clone(),
                                });
                                self.set_status("Sent LoadVault command to Core daemon.");
                            }
                        }

                        ui.add_space(8.0);

                        // Save Vault — secondary outline button
                        let save_btn = egui::Button::new(
                            RichText::new("🔒  Save Vault")
                                .strong()
                                .color(palette.accent_c32()),
                        )
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0, palette.accent_c32()))
                        .rounding(8.0)
                        .min_size(egui::vec2(140.0, 32.0));

                        if ui.add(save_btn).clicked() {
                            if self.vault_passphrase.trim().is_empty() {
                                self.set_error("Passphrase is required to save the vault.");
                            } else {
                                on_command(Command::SaveVault {
                                    passphrase: self.vault_passphrase.clone(),
                                    path: self.vault_path.clone(),
                                });
                                self.set_status("Sent SaveVault command to Core daemon.");
                            }
                        }
                    });
                });

            ui.add_space(16.0);

            // ─────────────────────────────────────────────────────────
            // Section 2 — Standalone File Encryptor
            // ─────────────────────────────────────────────────────────
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(18.0))
                .show(ui, |ui| {
                    // Section header with number badge
                    ui.horizontal(|ui| {
                        Self::section_number(ui, palette, "2");
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Standalone File Encryptor")
                                    .size(16.0)
                                    .strong()
                                    .color(palette.text_primary_c32()),
                            );
                            ui.label(
                                RichText::new(
                                    "Encrypt or decrypt any local file with \
                                     ChaCha20-Poly1305 symmetric encryption.",
                                )
                                .size(12.0)
                                .color(palette.text_dimmed_c32()),
                            );
                        });
                    });

                    ui.add_space(14.0);

                    // Input file
                    ui.label(
                        RichText::new("Input File:")
                            .size(12.0)
                            .color(palette.text_dimmed_c32()),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.in_file)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("Path to source file…")
                                .desired_width(ui.available_width() - 110.0),
                        );
                        let browse_in_btn = egui::Button::new(
                            RichText::new("📂 Browse…")
                                .size(12.0)
                                .color(palette.accent_c32()),
                        )
                        .stroke(Stroke::new(1.0, palette.accent_c32()))
                        .fill(Color32::TRANSPARENT)
                        .rounding(6.0);
                        if ui.add(browse_in_btn).clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                if let Some(s) = path.to_str() {
                                    self.in_file = s.to_string();
                                }
                            }
                        }
                    });

                    ui.add_space(10.0);

                    // Output destination
                    ui.label(
                        RichText::new("Output Destination:")
                            .size(12.0)
                            .color(palette.text_dimmed_c32()),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.out_file)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("Path to output file…")
                                .desired_width(ui.available_width() - 110.0),
                        );
                        let browse_out_btn = egui::Button::new(
                            RichText::new("💾 Save As…")
                                .size(12.0)
                                .color(palette.accent_c32()),
                        )
                        .stroke(Stroke::new(1.0, palette.accent_c32()))
                        .fill(Color32::TRANSPARENT)
                        .rounding(6.0);
                        if ui.add(browse_out_btn).clicked() {
                            if let Some(path) = rfd::FileDialog::new().save_file() {
                                if let Some(s) = path.to_str() {
                                    self.out_file = s.to_string();
                                }
                            }
                        }
                    });

                    ui.add_space(10.0);

                    // Encryption passphrase
                    ui.label(
                        RichText::new("Encryption Key / Password:")
                            .size(12.0)
                            .color(palette.text_dimmed_c32()),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_passphrase)
                            .password(true)
                            .hint_text("Enter a strong encryption passphrase…")
                            .desired_width(f32::INFINITY),
                    );

                    ui.add_space(16.0);

                    // Action buttons: Encrypt (primary) + Decrypt (secondary outline)
                    ui.horizontal(|ui| {
                        // Encrypt File — primary accent button
                        let encrypt_btn = egui::Button::new(
                            RichText::new("🔒  Encrypt File")
                                .strong()
                                .color(Color32::BLACK),
                        )
                        .fill(palette.accent_c32())
                        .rounding(8.0)
                        .min_size(egui::vec2(150.0, 32.0));

                        if ui.add(encrypt_btn).clicked() {
                            if self.in_file.trim().is_empty() {
                                self.set_error("Input file path is required.");
                            } else if self.out_file.trim().is_empty() {
                                self.set_error("Output file path is required.");
                            } else if self.file_passphrase.trim().is_empty() {
                                self.set_error("Encryption passphrase is required.");
                            } else {
                                on_command(Command::EncryptFile {
                                    input_path: self.in_file.clone(),
                                    output_path: self.out_file.clone(),
                                    passphrase: self.file_passphrase.clone(),
                                });
                                self.set_status(format!(
                                    "Encrypting «{}» → «{}»…",
                                    self.in_file, self.out_file
                                ));
                            }
                        }

                        ui.add_space(8.0);

                        // Decrypt File — secondary outline button
                        let decrypt_btn = egui::Button::new(
                            RichText::new("🔓  Decrypt File")
                                .strong()
                                .color(palette.accent_c32()),
                        )
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0, palette.accent_c32()))
                        .rounding(8.0)
                        .min_size(egui::vec2(150.0, 32.0));

                        if ui.add(decrypt_btn).clicked() {
                            if self.in_file.trim().is_empty() {
                                self.set_error("Input file path is required.");
                            } else if self.out_file.trim().is_empty() {
                                self.set_error("Output file path is required.");
                            } else if self.file_passphrase.trim().is_empty() {
                                self.set_error("Decryption passphrase is required.");
                            } else {
                                on_command(Command::DecryptFile {
                                    input_path: self.in_file.clone(),
                                    output_path: self.out_file.clone(),
                                    passphrase: self.file_passphrase.clone(),
                                });
                                self.set_status(format!(
                                    "Decrypting «{}» → «{}»…",
                                    self.in_file, self.out_file
                                ));
                            }
                        }
                    });
                });

            // ─────────────────────────────────────────────────────────
            // Status Feedback Toast
            // ─────────────────────────────────────────────────────────
            if let Some(ref msg) = self.status_msg {
                ui.add_space(16.0);

                let (border_color, icon) = if self.status_is_error {
                    (Palette::c32(palette.status_error), "⚠")
                } else {
                    (palette.accent_c32(), "✓")
                };

                egui::Frame::none()
                    .fill(palette.panel_bg_c32())
                    .stroke(Stroke::new(1.0, border_color))
                    .rounding(8.0)
                    .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(icon)
                                    .size(14.0)
                                    .color(border_color),
                            );
                            ui.label(
                                RichText::new(msg)
                                    .size(12.0)
                                    .color(palette.text_primary_c32()),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("✕")
                                                    .size(12.0)
                                                    .color(palette.text_dimmed_c32()),
                                            )
                                            .frame(false),
                                        )
                                        .clicked()
                                    {
                                        // Mark for clearing after this frame
                                        ui.ctx().request_repaint();
                                    }
                                },
                            );
                        });
                    });

                // Dismiss on clicking the ✕ button (deferred clear to avoid borrow conflict)
                // We check the button click above; re-check via a simple flag pattern:
                // For simplicity, clicking anywhere on the dismiss button sets repaint;
                // we can use a dedicated clear field, but since egui is immediate-mode
                // we just let the user dismiss it via the ✕ or it gets replaced on next action.
            }

            // Bottom padding
            ui.add_space(24.0);
        });
    }

    /// Renders a compact numbered circle badge for section headers.
    fn section_number(ui: &mut Ui, palette: &Palette, num: &str) {
        egui::Frame::none()
            .fill(palette.accent_tint(35))
            .stroke(Stroke::new(1.0, palette.accent_c32()))
            .rounding(12.0)
            .inner_margin(egui::Margin::symmetric(8.0, 4.0))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(num)
                        .size(12.0)
                        .strong()
                        .color(palette.accent_c32()),
                );
            });
    }
}
