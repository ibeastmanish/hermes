//! Modal Overlays: App Lock & Activation
//! ---------------------------------------
//! Centered modal overlays rendered directly on top of the egui viewport.

use crate::gui::palette::Palette;
use crate::ipc::Command;
use egui::{Align2, Color32, Vec2};

pub struct ModalState {
    pub unlock_password: String,
    pub unlock_error: Option<String>,
}

impl ModalState {
    pub fn new() -> Self {
        Self {
            unlock_password: String::new(),
            unlock_error: None,
        }
    }

    pub fn show_lock_modal(
        &mut self,
        ctx: &egui::Context,
        palette: &Palette,
        on_command: &mut dyn FnMut(Command),
    ) {
        egui::Area::new(egui::Id::new("app_lock_backdrop"))
            .fixed_pos(egui::pos2(0.0, 0.0))
            .show(ctx, |ui| {
                let screen_rect = ctx.screen_rect();
                ui.painter().rect_filled(
                    screen_rect,
                    0.0,
                    Color32::from_black_alpha(200),
                );
            });

        egui::Window::new("🔒 Hermes Master Lock")
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(340.0, 180.0))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(8.0);
                    ui.label("Enter your master password to unlock Hermes:");
                    ui.add_space(8.0);

                    let _response = ui.add(
                        egui::TextEdit::singleline(&mut self.unlock_password)
                            .password(true)
                            .desired_width(240.0),
                    );

                    if ui.input(|i| i.key_pressed(egui::Key::Enter)) || ui.button("Unlock 🔓").clicked() {
                        if !self.unlock_password.is_empty() {
                            on_command(Command::UnlockMasterLock {
                                password: self.unlock_password.clone(),
                            });
                            self.unlock_password.clear();
                        }
                    }

                    if let Some(ref err) = self.unlock_error {
                        ui.add_space(6.0);
                        ui.colored_label(Palette::c32(palette.status_error), err);
                    }
                });
            });
    }
}
