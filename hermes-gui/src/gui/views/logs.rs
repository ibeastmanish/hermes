//! System & Tor Audit Logs View
//! -----------------------------
//! High-performance virtualized log console for real-time telemetry inspection.

use crate::gui::palette::Palette;
use egui::{Color32, RichText, ScrollArea, Stroke, Ui};

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub level: String,
    pub category: String,
    pub message: String,
    pub timestamp_str: String,
}

pub struct LogsView {
    pub filter_level: String,
    pub filter_text: String,
    pub auto_scroll: bool,
}

impl LogsView {
    pub fn new() -> Self {
        Self {
            filter_level: "ALL".to_string(),
            filter_text: String::new(),
            auto_scroll: true,
        }
    }

    pub fn show(&mut self, ui: &mut Ui, palette: &Palette, logs: &[LogEntry]) {
        ui.label(
            RichText::new("🖥 System & Audit Logs")
                .size(20.0)
                .strong()
                .color(palette.text_primary_c32()),
        );
        ui.label(
            RichText::new("Real-time telemetry stream from Core daemon and Tor engine.")
                .size(13.0)
                .color(palette.text_dimmed_c32()),
        );
        ui.add_space(16.0);

        // Filter Controls Card
        egui::Frame::none()
            .fill(palette.card_bg_c32())
            .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
            .rounding(8.0)
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Filter:").size(11.0).strong().color(palette.text_dimmed_c32()));
                    for lvl in ["ALL", "INFO", "WARN", "ERROR", "SECURITY", "TOR"] {
                        let is_sel = self.filter_level == lvl;
                        if ui.selectable_label(is_sel, lvl).clicked() {
                            self.filter_level = lvl.to_string();
                        }
                    }

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(12.0);

                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter_text)
                            .hint_text("🔍 Filter log entries...")
                            .desired_width(220.0),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.checkbox(&mut self.auto_scroll, "Auto-scroll to bottom");
                    });
                });
            });

        ui.add_space(12.0);

        // Terminal Log Container
        egui::Frame::none()
            .fill(palette.panel_bg_c32())
            .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
            .rounding(10.0)
            .inner_margin(egui::Margin::same(14.0))
            .show(ui, |ui| {
                let filtered_logs: Vec<&LogEntry> = logs
                    .iter()
                    .filter(|l| {
                        if self.filter_level != "ALL" && l.level != self.filter_level && l.category != self.filter_level {
                            return false;
                        }
                        if !self.filter_text.is_empty() && !l.message.to_lowercase().contains(&self.filter_text.to_lowercase()) {
                            return false;
                        }
                        true
                    })
                    .collect();

                ScrollArea::vertical()
                    .stick_to_bottom(self.auto_scroll)
                    .show(ui, |ui| {
                        if filtered_logs.is_empty() {
                            ui.vertical_centered(|ui| {
                                ui.add_space(40.0);
                                ui.label(RichText::new("No matching log events recorded.").color(palette.text_dimmed_c32()));
                            });
                        }

                        for log in filtered_logs {
                            let level_color = match log.level.as_str() {
                                "ERROR" => Palette::c32(palette.status_error),
                                "WARN" => Color32::from_rgb(251, 191, 36),
                                "SECURITY" => palette.accent_c32(),
                                "TOR" => Color32::from_rgb(96, 165, 250),
                                _ => palette.text_dimmed_c32(),
                            };

                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&log.timestamp_str).size(11.0).monospace().color(palette.text_dimmed_c32()));
                                ui.colored_label(level_color, RichText::new(format!("[{:^8}]", log.level)).size(11.0).monospace().strong());
                                ui.label(RichText::new(format!("[{:^10}]", log.category)).size(11.0).monospace().color(palette.text_dimmed_c32()));
                                ui.label(RichText::new(&log.message).size(12.0).monospace().color(palette.text_primary_c32()));
                            });
                        }
                    });
            });
    }
}
