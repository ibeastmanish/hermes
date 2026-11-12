//! Tor Circuit Vector Visualizer & 3D Particle Mesh Globe
//! --------------------------------------------------------
//! Directly paints Tor circuit hops and interactive 3D particle sphere via egui::Painter.

use super::particle_sphere::ParticleSphere;
use crate::gui::palette::Palette;
use egui::{Pos2, RichText, Stroke, Ui, Vec2};

pub struct CircuitVisualizer {
    pub pulse_phase: f32,
    pub sphere: ParticleSphere,
    pub view_mode: String, // "sphere" or "vector"
}

impl CircuitVisualizer {
    pub fn new() -> Self {
        Self {
            pulse_phase: 0.0,
            sphere: ParticleSphere::new(),
            view_mode: "sphere".to_string(),
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        bootstrap_pct: u8,
        onion_address: Option<&str>,
        relay_count: usize,
        circuit_count: usize,
    ) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("🌐 Tor Circuit & Global Mesh Visualizer")
                        .size(20.0)
                        .strong()
                        .color(palette.text_primary_c32()),
                );
                ui.label(
                    RichText::new("Real-time GPU accelerated network visualization and interactive 3D point cloud.")
                        .size(13.0)
                        .color(palette.text_dimmed_c32()),
                );
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let is_vector = self.view_mode == "vector";
                if ui.selectable_label(is_vector, "⚡ 2D Hop Diagram").clicked() {
                    self.view_mode = "vector".to_string();
                }
                let is_sphere = self.view_mode == "sphere";
                if ui.selectable_label(is_sphere, "🌐 3D Particle Globe").clicked() {
                    self.view_mode = "sphere".to_string();
                }
            });
        });

        ui.add_space(14.0);

        // Telemetry Stat Cards
        ui.horizontal(|ui| {
            stat_card(ui, palette, "BOOTSTRAP PROGRESS", &format!("{}%", bootstrap_pct), true);
            stat_card(ui, palette, "KNOWN RELAYS", &format!("{}", relay_count), false);
            stat_card(ui, palette, "ACTIVE CIRCUITS", &format!("{}", circuit_count), false);
        });

        ui.add_space(16.0);

        if self.view_mode == "sphere" {
            // Interactive 3D Particle Sphere View
            self.sphere.show(ui, palette);
        } else {
            // 2D Vector Hop Diagram
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(16.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("LIVE HOP ROUTING GRAPH").size(11.0).strong().color(palette.text_dimmed_c32()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if bootstrap_pct == 100 {
                                ui.colored_label(Palette::c32(palette.status_online), "● 3-Hop Circuit Established");
                            } else {
                                ui.colored_label(palette.text_dimmed_c32(), "○ Building Circuit...");
                            }
                        });
                    });

                    ui.add_space(12.0);

                    let (response, painter) = ui.allocate_painter(
                        Vec2::new(ui.available_width(), 200.0),
                        egui::Sense::hover(),
                    );

                    let rect = response.rect;
                    let bg_stroke = Stroke::new(1.0, palette.border_subtle_c32());
                    painter.rect(rect, 8.0, palette.panel_bg_c32(), bg_stroke);

                    let y = rect.center().y;
                    let x_start = rect.min.x + 90.0;
                    let x_end = rect.max.x - 90.0;
                    let step = (x_end - x_start) / 3.0;

                    let nodes = [
                        (Pos2::new(x_start, y), "Local Client", true),
                        (Pos2::new(x_start + step, y), "Guard Relay", bootstrap_pct >= 40),
                        (Pos2::new(x_start + step * 2.0, y), "Middle Relay", bootstrap_pct >= 80),
                        (Pos2::new(x_end, y), "Onion Service", bootstrap_pct == 100),
                    ];

                    self.pulse_phase = (self.pulse_phase + 0.03) % 1.0;

                    let wire_color = Palette::c32(palette.circuit_wire);
                    let wire_stroke = Stroke::new(2.0, wire_color);

                    for i in 0..nodes.len() - 1 {
                        let p1 = nodes[i].0;
                        let p2 = nodes[i + 1].0;
                        painter.line_segment([p1, p2], wire_stroke);

                        if nodes[i + 1].2 {
                            let t = (self.pulse_phase + (i as f32 * 0.33)) % 1.0;
                            let packet_pos = p1 + (p2 - p1) * t;
                            painter.circle_filled(packet_pos, 5.0, palette.accent_c32());
                        }
                    }

                    for (pos, label, active) in nodes.iter() {
                        let node_color = if *active {
                            palette.accent_c32()
                        } else {
                            palette.text_dimmed_c32()
                        };

                        // Outer pulse halo
                        if *active {
                            painter.circle_stroke(*pos, 22.0, Stroke::new(1.0, palette.accent_tint(50)));
                        }
                        // Outer ring
                        painter.circle_stroke(*pos, 16.0, Stroke::new(2.0, node_color));
                        // Inner core
                        painter.circle_filled(*pos, 8.0, node_color);

                        let text_pos = Pos2::new(pos.x, pos.y + 26.0);
                        painter.text(
                            text_pos,
                            egui::Align2::CENTER_TOP,
                            label,
                            egui::FontId::proportional(12.5),
                            palette.text_primary_c32(),
                        );
                    }
                });
        }

        if let Some(onion) = onion_address {
            ui.add_space(16.0);
            egui::Frame::none()
                .fill(palette.card_bg_c32())
                .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                .rounding(10.0)
                .inner_margin(egui::Margin::same(16.0))
                .show(ui, |ui| {
                    ui.label(RichText::new("YOUR SOVEREIGN ONION ADDRESS").size(11.0).strong().color(palette.text_dimmed_c32()));
                    ui.add_space(6.0);
                    egui::Frame::none()
                        .fill(palette.panel_bg_c32())
                        .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
                        .rounding(6.0)
                        .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new(onion).size(13.0).monospace().color(palette.accent_c32()));
                        });
                });
        }

        ui.ctx().request_repaint();
    }
}

fn stat_card(ui: &mut Ui, palette: &Palette, label: &str, value: &str, is_accent: bool) {
    egui::Frame::none()
        .fill(palette.card_bg_c32())
        .stroke(Stroke::new(1.0, palette.border_subtle_c32()))
        .rounding(8.0)
        .inner_margin(egui::Margin::symmetric(18.0, 14.0))
        .show(ui, |ui| {
            ui.set_width(180.0);
            ui.label(RichText::new(label).size(10.5).strong().color(palette.text_dimmed_c32()));
            ui.add_space(4.0);
            let val_color = if is_accent { palette.accent_c32() } else { palette.text_primary_c32() };
            ui.label(RichText::new(value).size(18.0).strong().color(val_color));
        });
}
