//! Secure P2P Chat View
//! ----------------------
//! Renders contact lists, presence indicators, verified message bubbles,
//! real-time disappearing countdown bars, and chunked file transfer progress.

use crate::gui::palette::Palette;
use crate::ipc::{Command, ContactDto, TransferDirection, TransferId};
use egui::{Color32, RichText, ScrollArea, Stroke, Ui};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct ChatMessage {
    pub id: String,
    pub is_self: bool,
    pub text: String,
    pub verified: bool,
    pub timer_seconds: Option<u32>,
    pub created_at: std::time::Instant,
    pub timestamp_str: String,
}

#[derive(Clone, Debug)]
pub struct ActiveTransfer {
    pub id: TransferId,
    pub file_name: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub direction: TransferDirection,
    pub completed: bool,
    pub error: Option<String>,
}

pub struct ChatView {
    pub selected_contact: Option<String>, // Onion address
    pub input_text: String,
    pub selected_timer: Option<u32>, // None = Off
    pub add_contact_input: String,
    pub show_add_contact_dialog: bool,
    pub contact_search: String,
}

impl ChatView {
    pub fn new() -> Self {
        Self {
            selected_contact: None,
            input_text: String::new(),
            selected_timer: None,
            add_contact_input: String::new(),
            show_add_contact_dialog: false,
            contact_search: String::new(),
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        contacts: &[ContactDto],
        messages: &mut HashMap<String, Vec<ChatMessage>>,
        transfers: &HashMap<TransferId, ActiveTransfer>,
        on_command: &mut dyn FnMut(Command),
    ) {
        // Prune expired disappearing messages
        for msg_list in messages.values_mut() {
            msg_list.retain(|m| {
                if let Some(secs) = m.timer_seconds {
                    m.created_at.elapsed().as_secs() < secs as u64
                } else {
                    true
                }
            });
        }

        ui.horizontal(|ui| {
            // =========================================================
            // Left Column: Contact List Card (Width: 280px)
            // =========================================================
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(14.0))
                .show(ui, |ui| {
                    ui.set_width(280.0);
                    ui.set_height(ui.available_height());

                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Contacts").size(16.0).strong().color(palette.text_primary_c32()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let btn_text = if self.show_add_contact_dialog { "Cancel" } else { "＋ Add" };
                            if ui.button(btn_text).clicked() {
                                self.show_add_contact_dialog = !self.show_add_contact_dialog;
                            }
                        });
                    });

                    ui.add_space(8.0);

                    if self.show_add_contact_dialog {
                        egui::Frame::none()
                            .fill(palette.panel_bg_c32())
                            .stroke(Stroke::new(1.0, palette.border_active_c32()))
                            .rounding(8.0)
                            .inner_margin(egui::Margin::same(10.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new("Add Peer Onion:").size(11.0).color(palette.text_dimmed_c32()));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.add_contact_input)
                                        .hint_text("Paste .onion or Hermes ID")
                                        .desired_width(f32::INFINITY),
                                );
                                ui.add_space(6.0);
                                if ui.button("Connect Peer ➤").clicked() {
                                    if !self.add_contact_input.trim().is_empty() {
                                        on_command(Command::AddContact {
                                            hermes_id_or_onion: self.add_contact_input.trim().to_string(),
                                            label: None,
                                        });
                                        self.add_contact_input.clear();
                                        self.show_add_contact_dialog = false;
                                    }
                                }
                            });
                        ui.add_space(8.0);
                    }

                    // Contact Search input
                    ui.add(
                        egui::TextEdit::singleline(&mut self.contact_search)
                            .hint_text("🔍 Search contacts...")
                            .desired_width(f32::INFINITY),
                    );

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);

                    // Filtered Contact Cards
                    let filtered: Vec<&ContactDto> = contacts
                        .iter()
                        .filter(|c| {
                            if self.contact_search.is_empty() {
                                true
                            } else {
                                c.label.to_lowercase().contains(&self.contact_search.to_lowercase())
                                    || c.onion.contains(&self.contact_search)
                            }
                        })
                        .collect();

                    ScrollArea::vertical().show(ui, |ui| {
                        if filtered.is_empty() {
                            ui.vertical_centered(|ui| {
                                ui.add_space(20.0);
                                ui.label(RichText::new("No contacts found.").color(palette.text_dimmed_c32()));
                            });
                        }

                        for c in filtered {
                            let is_selected = self.selected_contact.as_deref() == Some(&c.onion);
                            let card_bg = if is_selected {
                                palette.accent_tint(35)
                            } else {
                                palette.panel_bg_c32()
                            };

                            let card_stroke = if is_selected {
                                Stroke::new(1.0, palette.accent_c32())
                            } else {
                                Stroke::new(1.0, palette.border_subtle_c32())
                            };

                            let display_name = if !c.label.is_empty() {
                                &c.label
                            } else if c.onion.len() > 16 {
                                &c.onion[..16]
                            } else {
                                &c.onion
                            };

                            let initial = display_name.chars().next().unwrap_or('?').to_uppercase().to_string();

                            let response = egui::Frame::none()
                                .fill(card_bg)
                                .stroke(card_stroke)
                                .rounding(8.0)
                                .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        // Avatar circle
                                        egui::Frame::none()
                                            .fill(palette.card_bg_c32())
                                            .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                                            .rounding(16.0)
                                            .inner_margin(egui::Margin::symmetric(8.0, 4.0))
                                            .show(ui, |ui| {
                                                ui.label(RichText::new(&initial).strong().color(palette.accent_c32()));
                                            });

                                        ui.vertical(|ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new(display_name).strong().color(palette.text_primary_c32()));
                                                let dot_color = if c.online {
                                                    Palette::c32(palette.status_online)
                                                } else {
                                                    Palette::c32(palette.status_offline)
                                                };
                                                ui.colored_label(dot_color, "●");
                                            });

                                            let onion_snippet = if c.onion.len() > 18 {
                                                format!("{}...", &c.onion[..18])
                                            } else {
                                                c.onion.clone()
                                            };
                                            ui.label(RichText::new(onion_snippet).monospace().size(10.0).color(palette.text_dimmed_c32()));
                                        });
                                    });
                                });

                            if response.response.interact(egui::Sense::click()).clicked() {
                                self.selected_contact = Some(c.onion.clone());
                            }

                            ui.add_space(4.0);
                        }
                    });
                });

            ui.add_space(8.0);

            // =========================================================
            // Right Column: Active Conversation Card
            // =========================================================
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(16.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.set_height(ui.available_height());

                    if let Some(ref contact_onion) = self.selected_contact {
                        // Conversation Header Bar
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("💬").size(18.0));
                            ui.vertical(|ui| {
                                ui.label(RichText::new(format!("Peer: {}", contact_onion)).strong().color(palette.text_primary_c32()));
                                ui.label(RichText::new("🔒 End-to-End PGP Encrypted • Tor Onion Circuit Active").size(11.0).color(palette.accent_c32()));
                            });

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("📎 Attach File").clicked() {
                                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                                        if let Some(path_str) = path.to_str() {
                                            on_command(Command::SendFile {
                                                to_onion: contact_onion.clone(),
                                                file_path: path_str.to_string(),
                                            });
                                        }
                                    }
                                }
                            });
                        });

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(8.0);

                        // Active File Transfers for this peer
                        for transfer in transfers.values() {
                            egui::Frame::none()
                                .fill(palette.panel_bg_c32())
                                .stroke(Stroke::new(1.0, palette.accent_c32()))
                                .rounding(8.0)
                                .inner_margin(egui::Margin::same(10.0))
                                .show(ui, |ui| {
                                    let pct = if transfer.total_bytes > 0 {
                                        transfer.bytes_transferred as f32 / transfer.total_bytes as f32
                                    } else {
                                        0.0
                                    };
                                    let dir_str = match transfer.direction {
                                        TransferDirection::Sending => "Uploading File",
                                        TransferDirection::Receiving => "Downloading File",
                                    };
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(format!("{}: {}", dir_str, transfer.file_name)).strong());
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            ui.label(format!("{:.1} KB/s", transfer.speed_bps as f64 / 1024.0));
                                        });
                                    });
                                    ui.add_space(4.0);
                                    ui.add(egui::ProgressBar::new(pct).show_percentage());
                                });
                            ui.add_space(6.0);
                        }

                        // Message Scroll Area (takes available vertical space minus input bar)
                        let avail_h = ui.available_height() - 56.0;
                        let chat_messages = messages.entry(contact_onion.clone()).or_default();

                        ScrollArea::vertical()
                            .max_height(avail_h)
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                if chat_messages.is_empty() {
                                    ui.vertical_centered(|ui| {
                                        ui.add_space(60.0);
                                        ui.label(RichText::new("No messages yet. Send an encrypted greeting to start chatting!").color(palette.text_dimmed_c32()));
                                    });
                                }
                                for m in chat_messages.iter() {
                                    render_bubble(ui, m, palette);
                                }
                            });

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(8.0);

                        // Bottom Input Bar
                        ui.horizontal(|ui| {
                            // Disappearing timer dropdown
                            egui::ComboBox::from_id_salt("timer_select")
                                .selected_text(match self.selected_timer {
                                    None => "⏱ Timer: Off",
                                    Some(30) => "⏱ 30s",
                                    Some(300) => "⏱ 5m",
                                    Some(3600) => "⏱ 1h",
                                    Some(86400) => "⏱ 24h",
                                    Some(_s) => "⏱ Custom",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.selected_timer, None, "Off");
                                    ui.selectable_value(&mut self.selected_timer, Some(30), "30s");
                                    ui.selectable_value(&mut self.selected_timer, Some(300), "5m");
                                    ui.selectable_value(&mut self.selected_timer, Some(3600), "1h");
                                    ui.selectable_value(&mut self.selected_timer, Some(86400), "24h");
                                });

                            let response = ui.add(
                                egui::TextEdit::singleline(&mut self.input_text)
                                    .hint_text("Type an encrypted message... (Press Enter to send)")
                                    .desired_width(ui.available_width() - 90.0),
                            );

                            let enter_pressed = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            
                            let send_btn = egui::Button::new(
                                RichText::new("Send ➤")
                                    .strong()
                                    .color(Color32::BLACK),
                            )
                            .fill(palette.accent_c32())
                            .rounding(6.0);

                            let send_clicked = ui.add(send_btn).clicked();

                            if (send_clicked || enter_pressed) && !self.input_text.trim().is_empty() {
                                on_command(Command::SendChat {
                                    to_onion: contact_onion.clone(),
                                    text: self.input_text.clone(),
                                    timer_seconds: self.selected_timer,
                                });
                                self.input_text.clear();
                                response.request_focus();
                            }
                        });
                    } else {
                        ui.vertical_centered(|ui| {
                            ui.add_space(100.0);
                            ui.label(RichText::new("💬").size(36.0));
                            ui.add_space(8.0);
                            ui.label(RichText::new("Sovereign Peer-to-Peer Messaging").size(18.0).strong().color(palette.text_primary_c32()));
                            ui.label(RichText::new("Select a peer from the left or click '＋ Add' to connect to an onion address.").color(palette.text_dimmed_c32()));
                        });
                    }
                });
        });
    }
}

fn render_bubble(ui: &mut Ui, msg: &ChatMessage, palette: &Palette) {
    let align = if msg.is_self {
        egui::Align::RIGHT
    } else {
        egui::Align::LEFT
    };

    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 0.0), egui::Layout::top_down(align), |ui| {
        let bubble_bg = if msg.is_self {
            palette.accent_tint(30)
        } else {
            palette.panel_bg_c32()
        };

        let stroke_color = if msg.is_self {
            palette.accent_c32()
        } else if msg.verified {
            Palette::c32(palette.border_active)
        } else {
            Palette::c32(palette.border_subtle)
        };

        egui::Frame::none()
            .fill(bubble_bg)
            .stroke(Stroke::new(1.0, stroke_color))
            .rounding(10.0)
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if msg.verified {
                        ui.colored_label(palette.accent_c32(), "✓ PGP Verified");
                    }
                    ui.label(RichText::new(&msg.timestamp_str).size(10.5).color(palette.text_dimmed_c32()));

                    // Disappearing countdown bar
                    if let Some(total_secs) = msg.timer_seconds {
                        let elapsed = msg.created_at.elapsed().as_secs();
                        let remaining = total_secs.saturating_sub(elapsed as u32);
                        ui.colored_label(palette.accent_c32(), format!("⏱ {}s", remaining));
                    }
                });

                ui.add_space(4.0);
                ui.label(RichText::new(&msg.text).size(13.5).color(palette.text_primary_c32()));
            });
    });
    ui.add_space(8.0);
}
