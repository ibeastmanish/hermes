//! Identity & Cryptography View
//! -----------------------------
//! PGP key generation, armored export, and standalone text sign/verify/encrypt/decrypt tools.

use crate::gui::palette::Palette;
use crate::ipc::Command;
use egui::{Color32, RichText, ScrollArea, Stroke, Ui};

pub struct IdentityView {
    pub new_user_id: String,
    pub new_passphrase: String,
    pub selected_algo: String,
    pub show_create_form: bool,

    // Standalone Crypto
    pub active_crypto_tool: String, // "sign", "verify", "encrypt", "decrypt"
    pub text_to_sign: String,
    pub signature_result: String,
    pub text_to_verify: String,
    pub signature_input: String,
    pub pub_key_input: String,
    pub verify_status: Option<String>,

    pub text_to_encrypt: String,
    pub recipient_key_armor: String,
    pub ciphertext_result: String,
    pub ciphertext_to_decrypt: String,
    pub decrypt_passphrase: String,
    pub plaintext_result: String,
}

impl IdentityView {
    pub fn new() -> Self {
        Self {
            new_user_id: String::new(),
            new_passphrase: String::new(),
            selected_algo: "Ed25519".to_string(),
            show_create_form: false,
            active_crypto_tool: "sign".to_string(),
            text_to_sign: String::new(),
            signature_result: String::new(),
            text_to_verify: String::new(),
            signature_input: String::new(),
            pub_key_input: String::new(),
            verify_status: None,
            text_to_encrypt: String::new(),
            recipient_key_armor: String::new(),
            ciphertext_result: String::new(),
            ciphertext_to_decrypt: String::new(),
            decrypt_passphrase: String::new(),
            plaintext_result: String::new(),
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        identity_name: Option<&str>,
        fingerprint: Option<&str>,
        pub_key_armor: Option<&str>,
        on_command: &mut dyn FnMut(Command),
    ) {
        ScrollArea::vertical().show(ui, |ui| {
            // ── Page Header Card ────────────────────────────────────────
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(18.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("🔑 SOVEREIGN IDENTITY")
                                .size(18.0)
                                .strong()
                                .color(palette.text_primary_c32()),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            // Status badge
                            egui::Frame::none()
                                .fill(palette.accent_tint(30))
                                .stroke(Stroke::new(1.0, palette.accent_c32()))
                                .rounding(4.0)
                                .inner_margin(egui::Margin::symmetric(8.0, 3.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("KEYSTORE")
                                            .size(10.0)
                                            .strong()
                                            .color(palette.accent_c32()),
                                    );
                                });
                        });
                    });

                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Cryptographic keys are generated and isolated inside the Core process memory space.")
                            .size(12.0)
                            .color(palette.text_dimmed_c32()),
                    );
                });

            ui.add_space(16.0);

            // ── Active Identity Card ────────────────────────────────────
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(18.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        // Section header
                        ui.label(
                            RichText::new("🛡 Active Identity")
                                .size(16.0)
                                .strong()
                                .color(palette.text_primary_c32()),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if identity_name.is_some() {
                                ui.colored_label(
                                    Palette::c32(palette.status_online),
                                    "● Active in Locked Memory",
                                );
                            } else {
                                ui.colored_label(
                                    palette.text_dimmed_c32(),
                                    "○ No Key in Memory",
                                );
                            }
                        });
                    });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(8.0);

                    if let (Some(name), Some(fp)) = (identity_name, fingerprint) {
                        // Two-column layout: avatar icon + identity info
                        ui.horizontal(|ui| {
                            // Avatar icon column
                            egui::Frame::none()
                                .fill(palette.accent_tint(25))
                                .stroke(Stroke::new(1.0, palette.accent_tint(60)))
                                .rounding(8.0)
                                .inner_margin(egui::Margin::same(14.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("🔑")
                                            .size(28.0),
                                    );
                                });

                            ui.add_space(12.0);

                            // Identity info column
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Identity Alias:")
                                        .size(12.0)
                                        .color(palette.text_dimmed_c32()),
                                );
                                ui.label(
                                    RichText::new(name)
                                        .size(16.0)
                                        .strong()
                                        .color(palette.accent_c32()),
                                );

                                ui.add_space(8.0);

                                ui.label(
                                    RichText::new("Fingerprint:")
                                        .size(12.0)
                                        .color(palette.text_dimmed_c32()),
                                );
                                egui::Frame::none()
                                    .fill(palette.panel_bg_c32())
                                    .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                                    .rounding(6.0)
                                    .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(fp)
                                                .monospace()
                                                .size(12.0)
                                                .color(palette.text_primary_c32()),
                                        );
                                    });
                            });
                        });

                        if let Some(armor) = pub_key_armor {
                            ui.add_space(12.0);
                            ui.collapsing("📋 View ASCII Armored Public Key", |ui| {
                                egui::Frame::none()
                                    .fill(palette.panel_bg_c32())
                                    .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                                    .rounding(6.0)
                                    .inner_margin(egui::Margin::same(10.0))
                                    .show(ui, |ui| {
                                        let mut armor_text = armor.to_string();
                                        ui.add(
                                            egui::TextEdit::multiline(&mut armor_text)
                                                .font(egui::TextStyle::Monospace)
                                                .desired_width(f32::INFINITY)
                                                .desired_rows(6),
                                        );
                                    });
                            });
                        }
                    } else {
                        ui.label(
                            RichText::new("No sovereign identity is currently active. Generate a key pair or import your vault container.")
                                .color(palette.text_dimmed_c32()),
                        );
                    }
                });

            ui.add_space(16.0);

            // ── Create New Identity Card ────────────────────────────────
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(18.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("✨ Create New Sovereign Identity")
                                .size(16.0)
                                .strong()
                                .color(palette.text_primary_c32()),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let toggle_text = if self.show_create_form {
                                "▲ Collapse"
                            } else {
                                "▼ Expand"
                            };

                            let toggle_btn = egui::Button::new(
                                RichText::new(toggle_text)
                                    .size(12.0)
                                    .color(palette.text_dimmed_c32()),
                            )
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                            .rounding(6.0);

                            if ui.add(toggle_btn).clicked() {
                                self.show_create_form = !self.show_create_form;
                            }
                        });
                    });

                    if self.show_create_form {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(12.0);

                        ui.label(
                            RichText::new("Identity Alias:")
                                .size(12.0)
                                .color(palette.text_dimmed_c32()),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_user_id)
                                .hint_text("e.g. Satoshi or SovereignPeer_01")
                                .desired_width(f32::INFINITY),
                        );

                        ui.add_space(8.0);

                        ui.label(
                            RichText::new("Passphrase (Argon2id Vault Protection):")
                                .size(12.0)
                                .color(palette.text_dimmed_c32()),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_passphrase)
                                .password(true)
                                .hint_text("Enter a strong passphrase")
                                .desired_width(f32::INFINITY),
                        );

                        ui.add_space(8.0);

                        ui.label(
                            RichText::new("Cryptographic Algorithm:")
                                .size(12.0)
                                .color(palette.text_dimmed_c32()),
                        );
                        ui.add_space(4.0);

                        // Algorithm selector pills
                        ui.horizontal(|ui| {
                            crypto_algo_pill(
                                ui,
                                &mut self.selected_algo,
                                "Ed25519",
                                "Ed25519 / Curve25519 (Fast & Modern)",
                                palette,
                            );
                            crypto_algo_pill(
                                ui,
                                &mut self.selected_algo,
                                "RSA4096",
                                "RSA 4096 (Legacy Compatible)",
                                palette,
                            );
                        });

                        ui.add_space(14.0);

                        let gen_btn = egui::Button::new(
                            RichText::new("Generate Sovereign Identity 🔒")
                                .strong()
                                .color(Color32::BLACK),
                        )
                        .fill(palette.accent_c32())
                        .rounding(8.0);

                        if ui.add(gen_btn).clicked() {
                            if !self.new_user_id.trim().is_empty() {
                                on_command(Command::CreateIdentity {
                                    user_id: self.new_user_id.clone(),
                                    passphrase: self.new_passphrase.clone(),
                                    algo: self.selected_algo.clone(),
                                });
                                self.new_passphrase.clear();
                                self.show_create_form = false;
                            }
                        }
                    }
                });

            ui.add_space(16.0);

            // ── Standalone Text Cryptography Tools Card ──────────────────
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(18.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("🛡 Standalone Text Cryptography")
                            .size(16.0)
                            .strong()
                            .color(palette.text_primary_c32()),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("Sign, verify, encrypt, or decrypt arbitrary text buffers using PGP.")
                            .size(12.0)
                            .color(palette.text_dimmed_c32()),
                    );

                    ui.add_space(12.0);

                    // Tool selector pill bar (matching settings view pattern)
                    egui::Frame::none()
                        .fill(palette.panel_bg_c32())
                        .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                        .rounding(8.0)
                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                crypto_tab_pill(ui, &mut self.active_crypto_tool, "sign", "✍ Sign Text", palette);
                                crypto_tab_pill(ui, &mut self.active_crypto_tool, "verify", "✓ Verify", palette);
                                crypto_tab_pill(ui, &mut self.active_crypto_tool, "encrypt", "🔒 Encrypt", palette);
                                crypto_tab_pill(ui, &mut self.active_crypto_tool, "decrypt", "🔓 Decrypt", palette);
                            });
                        });

                    ui.add_space(12.0);

                    // Tool content panel
                    egui::Frame::none()
                        .fill(palette.panel_bg_c32())
                        .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                        .rounding(8.0)
                        .inner_margin(egui::Margin::same(14.0))
                        .show(ui, |ui| {
                            match self.active_crypto_tool.as_str() {
                                "sign" => {
                                    self.show_sign_tool(ui, palette, on_command);
                                }
                                "verify" => {
                                    self.show_verify_tool(ui, palette, on_command);
                                }
                                "encrypt" => {
                                    self.show_encrypt_tool(ui, palette, on_command);
                                }
                                "decrypt" => {
                                    self.show_decrypt_tool(ui, palette, on_command);
                                }
                                _ => {}
                            }
                        });
                });
        });
    }

    /// Sign text tool panel content
    fn show_sign_tool(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        on_command: &mut dyn FnMut(Command),
    ) {
        ui.label(
            RichText::new("Message to Sign:")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.text_to_sign)
                .hint_text("Enter the text message to sign with your node key…")
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );

        ui.add_space(10.0);

        let sign_btn = egui::Button::new(
            RichText::new("Sign Message with Node Key ✍")
                .strong()
                .color(Color32::BLACK),
        )
        .fill(palette.accent_c32())
        .rounding(8.0);

        if ui.add(sign_btn).clicked() {
            on_command(Command::SignText {
                text: self.text_to_sign.clone(),
                passphrase: String::new(),
            });
        }

        if !self.signature_result.is_empty() {
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label(
                RichText::new("Generated PGP Signature:")
                    .size(12.0)
                    .color(palette.text_dimmed_c32()),
            );
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.signature_result)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(6),
            );
        }
    }

    /// Verify signature tool panel content
    fn show_verify_tool(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        on_command: &mut dyn FnMut(Command),
    ) {
        ui.label(
            RichText::new("Text Content:")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.text_to_verify)
                .hint_text("Paste the original signed text…")
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );

        ui.add_space(8.0);

        ui.label(
            RichText::new("PGP Signature Block:")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.signature_input)
                .hint_text("Paste the ASCII armored PGP signature…")
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );

        ui.add_space(8.0);

        ui.label(
            RichText::new("Signer's Public Key Armor:")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.pub_key_input)
                .hint_text("Paste the signer's ASCII armored public key…")
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );

        ui.add_space(10.0);

        let verify_btn = egui::Button::new(
            RichText::new("Verify Signature Authenticity ✓")
                .strong()
                .color(Color32::BLACK),
        )
        .fill(palette.accent_c32())
        .rounding(8.0);

        if ui.add(verify_btn).clicked() {
            on_command(Command::VerifyText {
                text: self.text_to_verify.clone(),
                signature: self.signature_input.clone(),
                pub_key_armor: self.pub_key_input.clone(),
            });
        }

        if let Some(ref status) = self.verify_status {
            ui.add_space(8.0);
            egui::Frame::none()
                .fill(palette.accent_tint(20))
                .stroke(Stroke::new(1.0, palette.accent_c32()))
                .rounding(6.0)
                .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(status)
                            .strong()
                            .color(palette.accent_c32()),
                    );
                });
        }
    }

    /// Encrypt text tool panel content
    fn show_encrypt_tool(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        on_command: &mut dyn FnMut(Command),
    ) {
        ui.label(
            RichText::new("Plaintext Message to Encrypt:")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.text_to_encrypt)
                .hint_text("Enter the plaintext message to encrypt…")
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );

        ui.add_space(8.0);

        ui.label(
            RichText::new("Recipient's Public Key Armor:")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.recipient_key_armor)
                .hint_text("Paste the recipient's ASCII armored public key…")
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );

        ui.add_space(10.0);

        let encrypt_btn = egui::Button::new(
            RichText::new("Encrypt Payload 🔒")
                .strong()
                .color(Color32::BLACK),
        )
        .fill(palette.accent_c32())
        .rounding(8.0);

        if ui.add(encrypt_btn).clicked() {
            on_command(Command::EncryptText {
                text: self.text_to_encrypt.clone(),
                recipient_pub_key_armor: self.recipient_key_armor.clone(),
            });
        }

        if !self.ciphertext_result.is_empty() {
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label(
                RichText::new("Ciphertext Output:")
                    .size(12.0)
                    .color(palette.text_dimmed_c32()),
            );
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.ciphertext_result)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(6),
            );
        }
    }

    /// Decrypt ciphertext tool panel content
    fn show_decrypt_tool(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        on_command: &mut dyn FnMut(Command),
    ) {
        ui.label(
            RichText::new("Ciphertext to Decrypt:")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.ciphertext_to_decrypt)
                .hint_text("Paste the ASCII armored PGP ciphertext…")
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );

        ui.add_space(8.0);

        ui.label(
            RichText::new("Passphrase (if key is protected):")
                .size(12.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.decrypt_passphrase)
                .password(true)
                .hint_text("Enter your private key passphrase…")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(10.0);

        let decrypt_btn = egui::Button::new(
            RichText::new("Decrypt Ciphertext 🔓")
                .strong()
                .color(Color32::BLACK),
        )
        .fill(palette.accent_c32())
        .rounding(8.0);

        if ui.add(decrypt_btn).clicked() {
            on_command(Command::DecryptText {
                ciphertext: self.ciphertext_to_decrypt.clone(),
                passphrase: self.decrypt_passphrase.clone(),
            });
        }

        if !self.plaintext_result.is_empty() {
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label(
                RichText::new("Decrypted Plaintext:")
                    .size(12.0)
                    .color(palette.text_dimmed_c32()),
            );
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.plaintext_result)
                    .desired_width(f32::INFINITY)
                    .desired_rows(6),
            );
        }
    }
}

// ── Helper: Crypto tool tab pill (matches settings_tab_pill pattern) ────
fn crypto_tab_pill(
    ui: &mut Ui,
    current: &mut String,
    target: &str,
    label: &str,
    palette: &Palette,
) {
    let is_selected = current == target;
    let (bg, stroke, text_color) = if is_selected {
        (
            palette.accent_tint(35),
            Stroke::new(1.0, palette.accent_c32()),
            palette.accent_c32(),
        )
    } else {
        (
            Color32::TRANSPARENT,
            Stroke::NONE,
            palette.text_dimmed_c32(),
        )
    };

    let btn = egui::Button::new(
        RichText::new(label)
            .size(12.5)
            .color(text_color),
    )
    .fill(bg)
    .stroke(stroke)
    .rounding(6.0);

    if ui.add(btn).clicked() {
        *current = target.to_string();
    }
}

// ── Helper: Algorithm selector pill ─────────────────────────────────────
fn crypto_algo_pill(
    ui: &mut Ui,
    current: &mut String,
    target: &str,
    label: &str,
    palette: &Palette,
) {
    let is_selected = current == target;
    let (bg, stroke, text_color) = if is_selected {
        (
            palette.accent_tint(35),
            Stroke::new(1.0, palette.accent_c32()),
            palette.accent_c32(),
        )
    } else {
        (
            Color32::TRANSPARENT,
            Stroke::new(1.0, palette.border_subtle_c32()),
            palette.text_dimmed_c32(),
        )
    };

    let btn = egui::Button::new(
        RichText::new(label)
            .size(12.0)
            .color(text_color),
    )
    .fill(bg)
    .stroke(stroke)
    .rounding(6.0);

    if ui.add(btn).clicked() {
        *current = target.to_string();
    }
}
