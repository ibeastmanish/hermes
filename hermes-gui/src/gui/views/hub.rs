//! Hermes Sovereign Hub View (Abstract Aesthetic)
//! ---------------------------------------------
//! Recreates the luxury minimalist hero layout featuring the interactive
//! 3D particle sphere as the central visual centerpiece with radial sonar waves.

use super::particle_sphere::{ParticleSphere, SphereColorMode};
use crate::gui::palette::Palette;
use crate::gui::NavigationTab;
use egui::{Color32, Pos2, Rect, Sense, Stroke, Ui, Vec2};

pub struct HubView {
    pub sphere: ParticleSphere,
}

impl HubView {
    pub fn new() -> Self {
        Self {
            sphere: ParticleSphere::new(),
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        active_tab: &mut NavigationTab,
    ) {
        let avail_size = ui.available_size();

        // Canvas for the 3D particle sphere and deep-space background
        let (response, painter) = ui.allocate_painter(avail_size, Sense::click_and_drag());
        let rect = response.rect;
        let center = rect.center();

        // 1. Fill deep matte space
        painter.rect_filled(rect, 0.0, Color32::from_rgb(5, 5, 8));

        // 2. Handle Mouse Drag on the 3D Sphere
        if response.dragged() {
            let drag_delta = response.drag_delta();
            self.sphere.vel_yaw = drag_delta.x * 0.007;
            self.sphere.vel_pitch = -drag_delta.y * 0.007;
            self.sphere.yaw += self.sphere.vel_yaw;
            self.sphere.pitch += self.sphere.vel_pitch;
        }

        let hover_pos = ui.input(|i| i.pointer.hover_pos());
        let base_radius = (rect.width().min(rect.height()) * 0.36) * self.sphere.zoom;

        // Render cyber background matrix, ambient starry dust, sonar rings & 3D particle sphere
        self.sphere.render_to_painter(&painter, rect, center, base_radius, hover_pos, palette);

        // Handle scroll zoom
        let scroll_delta = ui.input(|i| i.raw_scroll_delta.y);
        if response.hovered() && scroll_delta.abs() > 0.0 {
            self.sphere.zoom = (self.sphere.zoom + scroll_delta * 0.0015).clamp(0.6, 2.2);
        }

        let modes = [
            SphereColorMode::SonarViolet,
            SphereColorMode::MonochromeWhite,
            SphereColorMode::CyberAccent,
            SphereColorMode::ElectricBlue,
        ];

        // 3. Carousel side arrows (Left and Right subtle buttons)
        let left_arrow_center = Pos2::new(rect.min.x + 36.0, center.y);
        let right_arrow_center = Pos2::new(rect.max.x - 36.0, center.y);

        let left_rect = Rect::from_center_size(left_arrow_center, Vec2::splat(36.0));
        let left_hovered = hover_pos.map_or(false, |p| left_rect.contains(p));
        let left_clicked = left_hovered && ui.input(|i| i.pointer.button_clicked(egui::PointerButton::Primary));

        let right_rect = Rect::from_center_size(right_arrow_center, Vec2::splat(36.0));
        let right_hovered = hover_pos.map_or(false, |p| right_rect.contains(p));
        let right_clicked = right_hovered && ui.input(|i| i.pointer.button_clicked(egui::PointerButton::Primary));

        if left_clicked {
            let curr_idx = modes.iter().position(|m| *m == self.sphere.color_mode).unwrap_or(0);
            let new_idx = if curr_idx == 0 { modes.len() - 1 } else { curr_idx - 1 };
            self.sphere.color_mode = modes[new_idx];
            self.sphere.trigger_sonar(left_arrow_center);
        }
        if right_clicked {
            let curr_idx = modes.iter().position(|m| *m == self.sphere.color_mode).unwrap_or(0);
            let new_idx = (curr_idx + 1) % modes.len();
            self.sphere.color_mode = modes[new_idx];
            self.sphere.trigger_sonar(right_arrow_center);
        }

        let left_circle_stroke = if left_hovered { Stroke::new(1.5, Color32::WHITE) } else { Stroke::new(1.0, Color32::from_white_alpha(60)) };
        let left_text_c = if left_hovered { Color32::WHITE } else { Color32::from_white_alpha(180) };
        painter.circle_stroke(left_arrow_center, 18.0, left_circle_stroke);
        painter.text(left_arrow_center, egui::Align2::CENTER_CENTER, "‹", egui::FontId::proportional(18.0), left_text_c);

        let right_circle_stroke = if right_hovered { Stroke::new(1.5, Color32::WHITE) } else { Stroke::new(1.0, Color32::from_white_alpha(60)) };
        let right_text_c = if right_hovered { Color32::WHITE } else { Color32::from_white_alpha(180) };
        painter.circle_stroke(right_arrow_center, 18.0, right_circle_stroke);
        painter.text(right_arrow_center, egui::Align2::CENTER_CENTER, "›", egui::FontId::proportional(18.0), right_text_c);

        // 4. Centerpiece Typography Overlay
        let title_pos = Pos2::new(center.x, center.y - 10.0);
        painter.text(
            title_pos,
            egui::Align2::CENTER_CENTER,
            "H  E  R  M  E  S",
            egui::FontId::proportional(38.0),
            Color32::from_rgb(248, 250, 252),
        );

        // Thin divider
        let div_w = 180.0;
        let div_y = title_pos.y + 30.0;
        painter.line_segment(
            [Pos2::new(center.x - div_w / 2.0, div_y), Pos2::new(center.x + div_w / 2.0, div_y)],
            Stroke::new(1.0, Color32::from_white_alpha(45)),
        );

        // Subtitle
        let sub_y = div_y + 18.0;
        painter.text(
            Pos2::new(center.x, sub_y),
            egui::Align2::CENTER_CENTER,
            "SOVEREIGN  CRYPTOGRAPHIC  MESH",
            egui::FontId::proportional(11.0),
            Color32::from_rgb(148, 155, 168),
        );

        // 5. Interactive Action Buttons (Overlayed below title)
        let btn_y = sub_y + 36.0;
        let btn_w = 210.0;
        let btn_h = 38.0;
        let btn_rect = Rect::from_center_size(Pos2::new(center.x, btn_y + 14.0), Vec2::new(btn_w, btn_h));

        let btn_hovered = hover_pos.map_or(false, |p| btn_rect.contains(p));
        let btn_clicked = btn_hovered && ui.input(|i| i.pointer.button_clicked(egui::PointerButton::Primary));

        let (btn_fill, btn_stroke, text_c) = if btn_hovered {
            (Color32::from_rgb(245, 247, 250), Stroke::new(1.0, Color32::WHITE), Color32::BLACK)
        } else {
            (Color32::TRANSPARENT, Stroke::new(1.2, Color32::from_white_alpha(200)), Color32::from_rgb(245, 247, 250))
        };

        painter.rect(btn_rect, 20.0, btn_fill, btn_stroke);
        painter.text(
            btn_rect.center(),
            egui::Align2::CENTER_CENTER,
            "ENTER SECURE CHAT",
            egui::FontId::proportional(11.5),
            text_c,
        );

        if btn_clicked {
            self.sphere.trigger_sonar(btn_rect.center());
            *active_tab = NavigationTab::Messaging;
        }

        // Secondary quick pills
        let sec_btn_rect = Rect::from_center_size(Pos2::new(center.x, btn_rect.max.y + 26.0), Vec2::new(140.0, 28.0));
        let sec_hovered = hover_pos.map_or(false, |p| sec_btn_rect.contains(p));
        let sec_clicked = sec_hovered && ui.input(|i| i.pointer.button_clicked(egui::PointerButton::Primary));

        let sec_text_c = if sec_hovered { Color32::WHITE } else { Color32::from_white_alpha(140) };
        painter.text(
            sec_btn_rect.center(),
            egui::Align2::CENTER_CENTER,
            "OPEN KEYSTORE 🔑",
            egui::FontId::proportional(11.0),
            sec_text_c,
        );

        if sec_clicked {
            self.sphere.trigger_sonar(sec_btn_rect.center());
            *active_tab = NavigationTab::Identity;
        }

        // 6. Bottom Pagination Indicator Dots
        let dot_y = rect.max.y - 28.0;
        for (i, mode) in modes.iter().enumerate() {
            let dot_x = center.x - 30.0 + (i as f32 * 20.0);
            let dot_pos = Pos2::new(dot_x, dot_y);
            let is_active = self.sphere.color_mode == *mode;
            let dot_rect = Rect::from_center_size(dot_pos, Vec2::splat(16.0));
            let dot_hovered = hover_pos.map_or(false, |p| dot_rect.contains(p));
            if dot_hovered && ui.input(|i| i.pointer.button_clicked(egui::PointerButton::Primary)) {
                self.sphere.color_mode = *mode;
                self.sphere.trigger_sonar(dot_pos);
            }
            let (radius, alpha) = if is_active {
                (3.5, 245)
            } else if dot_hovered {
                (3.0, 160)
            } else {
                (2.3, 60)
            };
            painter.circle_filled(dot_pos, radius, Color32::from_white_alpha(alpha));
        }

        // 7. General Canvas Click -> Trigger Sonar Radial Wave
        let canvas_clicked = response.clicked()
            || (response.hovered() && ui.input(|i| i.pointer.button_clicked(egui::PointerButton::Primary)));

        if canvas_clicked {
            if let Some(pos) = hover_pos {
                let on_ui = left_rect.contains(pos)
                    || right_rect.contains(pos)
                    || btn_rect.contains(pos)
                    || sec_btn_rect.contains(pos)
                    || pos.y > rect.max.y - 45.0;

                if !on_ui {
                    self.sphere.trigger_sonar(pos);
                }
            }
        }

        ui.ctx().request_repaint();
    }
}
