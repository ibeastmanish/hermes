//! Settings View
//! -------------
//! Tor bridges configuration, licensing / HWID, master lock, and embedded Palette Studio.

use crate::gui::palette::Palette;
use crate::gui::palette_studio::PaletteStudio;
use crate::ipc::{Command, LicenseStatusDto};
use egui::{Color32, RichText, ScrollArea, Stroke, Ui};

pub struct SettingsView {
    pub selected_bridge_mode: String,
    pub custom_bridges: String,
    pub license_token: String,
    pub master_lock_pwd: String,
    pub master_lock_confirm: String,
    pub active_settings_tab: String,
}

impl SettingsView {
    pub fn new() -> Self {
        Self {
            selected_bridge_mode: "vanilla".to_string(),
            custom_bridges: String::new(),
            license_token: String::new(),
            master_lock_pwd: String::new(),
            master_lock_confirm: String::new(),
            active_settings_tab: "palette".to_string(),
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        palette_studio: &mut PaletteStudio,
        license_status: Option<&LicenseStatusDto>,
        on_palette_changed: &mut dyn FnMut(&Palette),
        on_command: &mut dyn FnMut(Command),
    ) {
        ui.label(
            RichText::new("⚙ Sovereign Settings")
                .size(20.0)
                .strong()
                .color(palette_studio.current_palette.text_primary_c32()),
        );
        ui.label(
            RichText::new("Configure dynamic visual themes, censorship circumvention bridges, and node security.")
                .size(13.0)
                .color(palette_studio.current_palette.text_dimmed_c32()),
        );
        ui.add_space(16.0);

        // Sub-navigation pill bar
        egui::Frame::none()
            .fill(palette_studio.current_palette.card_bg_c32())
            .stroke(Stroke::new(1.0, palette_studio.current_palette.border_subtle_c32()))
            .rounding(8.0)
            .inner_margin(egui::Margin::symmetric(10.0, 6.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    settings_tab_pill(ui, &mut self.active_settings_tab, "palette", "🎨 Palette & Themes", &palette_studio.current_palette);
                    settings_tab_pill(ui, &mut self.active_settings_tab, "network", "🌐 Tor Bridges", &palette_studio.current_palette);
                    settings_tab_pill(ui, &mut self.active_settings_tab, "security", "🔒 Master Lock", &palette_studio.current_palette);
                    settings_tab_pill(ui, &mut self.active_settings_tab, "licensing", "🛡 Node License", &palette_studio.current_palette);
                });
            });

        ui.add_space(16.0);

        match self.active_settings_tab.as_str() {
            "palette" => {
                palette_studio.show(ui, on_palette_changed);
            }
            "network" => {
                ScrollArea::vertical().show(ui, |ui| {
                    egui::Frame::none()
                        .fill(palette_studio.current_palette.card_bg_c32())
                        .stroke(Stroke::new(1.0, palette_studio.current_palette.border_subtle_c32()))
                        .rounding(10.0)
                        .inner_margin(egui::Margin::same(18.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new("Pluggable Transport Bridges").size(15.0).strong());
                            ui.label(RichText::new("Bypass state-level DPI censorship and ISP Tor blocking.").color(palette_studio.current_palette.text_dimmed_c32()));
                            ui.add_space(12.0);

                            ui.radio_value(&mut self.selected_bridge_mode, "vanilla".to_string(), "Direct (Vanilla Tor - Fast & Reliable)");
                            ui.radio_value(&mut self.selected_bridge_mode, "snowflake".to_string(), "Snowflake (WebRTC Ephemeral Proxies)");
                            ui.radio_value(&mut self.selected_bridge_mode, "meek".to_string(), "Meek Azure (Domain Fronted CDN)");
                            ui.radio_value(&mut self.selected_bridge_mode, "obfs4".to_string(), "Custom Obfs4 Bridges");

                            if self.selected_bridge_mode == "obfs4" {
                                ui.add_space(8.0);
                                ui.label("Paste Obfs4 bridge lines:");
                                ui.text_edit_multiline(&mut self.custom_bridges);
                            }

                            ui.add_space(14.0);

                            let apply_btn = egui::Button::new(
                                RichText::new("Apply & Reconnect Tor 🔄")
                                    .strong()
                                    .color(Color32::BLACK),
                            )
                            .fill(palette_studio.current_palette.accent_c32())
                            .rounding(6.0);

                            if ui.add(apply_btn).clicked() {
                                let bridges: Vec<String> = self.custom_bridges.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                                on_command(Command::StartTor {
                                    bridge_mode: Some(self.selected_bridge_mode.clone()),
                                    custom_bridges: bridges,
                                });
                            }
                        });

                    ui.add_space(16.0);

                    egui::Frame::none()
                        .fill(palette_studio.current_palette.card_bg_c32())
                        .stroke(Stroke::new(1.0, palette_studio.current_palette.border_subtle_c32()))
                        .rounding(10.0)
                        .inner_margin(egui::Margin::same(18.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new("Tor Consensus Cache Reset").size(15.0).strong());
                            ui.label(RichText::new("Purge cached consensus directories, guard lists, and rebuild fresh circuits.").color(palette_studio.current_palette.text_dimmed_c32()));
                            ui.add_space(12.0);

                            if ui.button("⚠️ Fresh Start Tor").clicked() {
                                on_command(Command::FreshStartTor);
                            }
                        });
                });
            }
            "security" => {
                ScrollArea::vertical().show(ui, |ui| {
                    egui::Frame::none()
                        .fill(palette_studio.current_palette.card_bg_c32())
                        .stroke(Stroke::new(1.0, palette_studio.current_palette.border_subtle_c32()))
                        .rounding(10.0)
                        .inner_margin(egui::Margin::same(18.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new("Master Password Lock").size(15.0).strong());
                            ui.label(RichText::new("Set up a cryptographic master lock to guard your session on startup.").color(palette_studio.current_palette.text_dimmed_c32()));
                            ui.add_space(12.0);

                            ui.label("New Master Password:");
                            ui.add(egui::TextEdit::singleline(&mut self.master_lock_pwd).password(true).desired_width(f32::INFINITY));

                            ui.add_space(6.0);
                            ui.label("Confirm Master Password:");
                            ui.add(egui::TextEdit::singleline(&mut self.master_lock_confirm).password(true).desired_width(f32::INFINITY));

                            ui.add_space(14.0);

                            if ui.button("Set Master Password 🔒").clicked() {
                                if !self.master_lock_pwd.is_empty() && self.master_lock_pwd == self.master_lock_confirm {
                                    on_command(Command::SetupMasterLock {
                                        password: self.master_lock_pwd.clone(),
                                    });
                                    self.master_lock_pwd.clear();
                                    self.master_lock_confirm.clear();
                                }
                            }

                            ui.add_space(16.0);
                            ui.separator();
                            ui.add_space(12.0);

                            if ui.button("🔒 Lock Application View Now").clicked() {
                                on_command(Command::LockApp);
                            }
                        });
                });
            }
            "licensing" => {
                ScrollArea::vertical().show(ui, |ui| {
                    egui::Frame::none()
                        .fill(palette_studio.current_palette.card_bg_c32())
                        .stroke(Stroke::new(1.0, palette_studio.current_palette.border_subtle_c32()))
                        .rounding(10.0)
                        .inner_margin(egui::Margin::same(18.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new("Sovereign Node Hardware ID & Licensing").size(15.0).strong());
                            ui.add_space(12.0);

                            if let Some(lic) = license_status {
                                ui.label(RichText::new("Hardware ID (HWID):").color(palette_studio.current_palette.text_dimmed_c32()));
                                egui::Frame::none()
                                    .fill(palette_studio.current_palette.panel_bg_c32())
                                    .stroke(Stroke::new(1.0, palette_studio.current_palette.border_subtle_c32()))
                                    .rounding(6.0)
                                    .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                                    .show(ui, |ui| {
                                        ui.label(RichText::new(&lic.hwid).monospace().size(12.0));
                                    });

                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    ui.label("License Tier:");
                                    ui.label(RichText::new(&lic.tier).strong().color(palette_studio.current_palette.accent_c32()));
                                });

                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    ui.label("Status:");
                                    if lic.active {
                                        ui.colored_label(Palette::c32(palette_studio.current_palette.status_online), "● ACTIVE (Sovereign Lifetime)");
                                    } else {
                                        ui.colored_label(Palette::c32(palette_studio.current_palette.status_error), "○ UNLICENSED (Community Mode)");
                                    }
                                });
                            }

                            ui.add_space(14.0);
                            ui.separator();
                            ui.add_space(12.0);

                            ui.label("Enter Activation Token:");
                            ui.add(egui::TextEdit::singleline(&mut self.license_token).hint_text("Paste token here").desired_width(f32::INFINITY));
                            ui.add_space(8.0);
                            if ui.button("Activate License Token").clicked() {
                                if !self.license_token.trim().is_empty() {
                                    on_command(Command::ActivateLicense {
                                        token: self.license_token.trim().to_string(),
                                    });
                                    self.license_token.clear();
                                }
                            }
                        });
                });
            }
            _ => {}
        }
    }
}

fn settings_tab_pill(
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
