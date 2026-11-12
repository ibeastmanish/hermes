//! Palette Studio: Interactive Color Customizer
//! ---------------------------------------------
//! Provides live color pickers, real-time UI swatch previews, and
//! preset management so users can design their own themes.

use super::palette::Palette;
use egui::{RichText, Stroke, Ui, Widget};

pub struct PaletteStudio {
    pub current_palette: Palette,
    pub is_dirty: bool,
    pub status_msg: Option<String>,
}

impl PaletteStudio {
    pub fn new(palette: Palette) -> Self {
        Self {
            current_palette: palette,
            is_dirty: false,
            status_msg: None,
        }
    }

    pub fn show(&mut self, ui: &mut Ui, on_palette_changed: &mut dyn FnMut(&Palette)) {
        ui.label(
            RichText::new("🎨 Palette Studio & Custom Themes")
                .size(20.0)
                .strong()
                .color(self.current_palette.text_primary_c32()),
        );
        ui.label(
            RichText::new("Customize every surface, accent, and status color across Hermes. Updates apply instantly in real time.")
                .size(13.0)
                .color(self.current_palette.text_dimmed_c32()),
        );
        ui.add_space(16.0);

        // Preset selector bar card
        egui::Frame::none()
            .fill(self.current_palette.card_bg_c32())
            .stroke(Stroke::new(1.0, self.current_palette.border_subtle_c32()))
            .rounding(8.0)
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Load Preset:").size(11.0).strong().color(self.current_palette.text_dimmed_c32()));
                    if ui.button("Sonar Ultraviolet").clicked() {
                        self.current_palette = Palette::sonar_violet();
                        self.is_dirty = true;
                        on_palette_changed(&self.current_palette);
                        self.status_msg = Some("Loaded Sonar Ultraviolet preset".to_string());
                    }
                    if ui.button("Abstract Minimalist").clicked() {
                        self.current_palette = Palette::abstract_monochrome();
                        self.is_dirty = true;
                        on_palette_changed(&self.current_palette);
                        self.status_msg = Some("Loaded Abstract Minimalist preset".to_string());
                    }
                    if ui.button("Obsidian Verdigris").clicked() {
                        self.current_palette = Palette::obsidian();
                        self.is_dirty = true;
                        on_palette_changed(&self.current_palette);
                        self.status_msg = Some("Loaded Obsidian Verdigris preset".to_string());
                    }
                    if ui.button("Cyber Blue").clicked() {
                        self.current_palette = Palette::cyber_blue();
                        self.is_dirty = true;
                        on_palette_changed(&self.current_palette);
                        self.status_msg = Some("Loaded Cyber Blue preset".to_string());
                    }
                    if ui.button("Patina Blueprint").clicked() {
                        self.current_palette = Palette::patina();
                        self.is_dirty = true;
                        on_palette_changed(&self.current_palette);
                        self.status_msg = Some("Loaded Patina Blueprint preset".to_string());
                    }
                });
            });

        ui.add_space(14.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Theme Details Card
            egui::Frame::none()
                .fill(self.current_palette.card_bg_c32())
                .stroke(Stroke::new(1.0, self.current_palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(16.0))
                .show(ui, |ui| {
                    ui.label(RichText::new("Theme Configuration").size(15.0).strong());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label("Theme Name:");
                        ui.text_edit_singleline(&mut self.current_palette.name);
                    });
                    ui.add_space(12.0);

                    let mut changed = false;

                    ui.label(RichText::new("Surfaces & Backgrounds").strong().color(self.current_palette.accent_c32()));
                    ui.add_space(4.0);
                    changed |= color_row(ui, "Window Background", &mut self.current_palette.window_bg);
                    changed |= color_row(ui, "Panel Background", &mut self.current_palette.panel_bg);
                    changed |= color_row(ui, "Card Background", &mut self.current_palette.card_bg);
                    changed |= color_row(ui, "Modal Background", &mut self.current_palette.modal_bg);

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(12.0);

                    ui.label(RichText::new("Accents & Interactivity").strong().color(self.current_palette.accent_c32()));
                    ui.add_space(4.0);
                    changed |= color_row(ui, "Primary Accent Color", &mut self.current_palette.accent);
                    changed |= color_row(ui, "Accent Hover Glow", &mut self.current_palette.accent_hover);
                    changed |= color_row(ui, "Accent Active Press", &mut self.current_palette.accent_active);

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(12.0);

                    ui.label(RichText::new("Typography").strong().color(self.current_palette.accent_c32()));
                    ui.add_space(4.0);
                    changed |= color_row(ui, "Primary Text Color", &mut self.current_palette.text_primary);
                    changed |= color_row(ui, "Dimmed Text Color", &mut self.current_palette.text_dimmed);

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(12.0);

                    ui.label(RichText::new("Borders & Dividers").strong().color(self.current_palette.accent_c32()));
                    ui.add_space(4.0);
                    changed |= color_row(ui, "Subtle Frame Border", &mut self.current_palette.border_subtle);
                    changed |= color_row(ui, "Active Glowing Border", &mut self.current_palette.border_active);

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(12.0);

                    ui.label(RichText::new("Statuses & Circuit Graph").strong().color(self.current_palette.accent_c32()));
                    ui.add_space(4.0);
                    changed |= color_row(ui, "Online Status Dot", &mut self.current_palette.status_online);
                    changed |= color_row(ui, "Offline Status Dot", &mut self.current_palette.status_offline);
                    changed |= color_row(ui, "Error Status Indicator", &mut self.current_palette.status_error);
                    changed |= color_row(ui, "Tor Node Wire", &mut self.current_palette.circuit_wire);

                    if changed {
                        self.is_dirty = true;
                        on_palette_changed(&self.current_palette);
                    }
                });

            ui.add_space(16.0);

            // Preview card
            egui::Frame::none()
                .fill(self.current_palette.card_bg_c32())
                .stroke(Stroke::new(1.0, self.current_palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(16.0))
                .show(ui, |ui| {
                    ui.label(RichText::new("Live Swatch Preview").size(15.0).strong());
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let _ = egui::Button::new("Primary Action Button").ui(ui);
                        ui.label("Sample text paragraph");
                        ui.colored_label(Palette::c32(self.current_palette.status_online), "● Online Peer");
                        ui.colored_label(self.current_palette.accent_c32(), "✓ PGP Verified");
                    });
                });

            if let Some(ref msg) = self.status_msg {
                ui.add_space(10.0);
                ui.label(RichText::new(msg).strong().color(self.current_palette.accent_c32()));
            }
        });
    }
}

fn color_row(ui: &mut Ui, label: &str, rgba: &mut [u8; 4]) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let mut c = Palette::c32(*rgba);
        if egui::color_picker::color_edit_button_srgba(
            ui,
            &mut c,
            egui::color_picker::Alpha::Opaque,
        )
        .changed()
        {
            *rgba = [c.r(), c.g(), c.b(), c.a()];
            changed = true;
        }
        ui.label(label);
    });
    changed
}
