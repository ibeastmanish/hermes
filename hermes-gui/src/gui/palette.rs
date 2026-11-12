//! Dynamic Palette & Theming Engine
//! ---------------------------------
//! Enables full user customization of colors, borders, and visual styles
//! with real-time zero-restart updates into egui::Visuals.

use egui::{Color32, Stroke, Visuals};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Palette {
    pub name: String,
    // Core surfaces & backgrounds
    pub window_bg: [u8; 4],
    pub panel_bg: [u8; 4],
    pub card_bg: [u8; 4],
    pub modal_bg: [u8; 4],
    // Accents & interactive highlights
    pub accent: [u8; 4],
    pub accent_hover: [u8; 4],
    pub accent_active: [u8; 4],
    // Typography
    pub text_primary: [u8; 4],
    pub text_dimmed: [u8; 4],
    // Borders & strokes
    pub border_subtle: [u8; 4],
    pub border_active: [u8; 4],
    // Status badges
    pub status_online: [u8; 4],
    pub status_offline: [u8; 4],
    pub status_error: [u8; 4],
    // Tor circuit vector visualizer
    pub circuit_node: [u8; 4],
    pub circuit_wire: [u8; 4],
}

impl Palette {
    pub fn c32(rgba: [u8; 4]) -> Color32 {
        Color32::from_rgba_premultiplied(rgba[0], rgba[1], rgba[2], rgba[3])
    }

    /// Abstract Monochrome (Inspired by modern sculptural minimalism)
    pub fn abstract_monochrome() -> Self {
        Self {
            name: "Abstract Minimalist".to_string(),
            window_bg: [8, 9, 12, 255],         // #08090c Deepest space obsidian
            panel_bg: [12, 14, 18, 255],        // #0c0e12
            card_bg: [18, 21, 28, 255],         // #12151c
            modal_bg: [10, 11, 15, 245],
            accent: [245, 247, 250, 255],       // #f5f7fa Platinum Luminescent White
            accent_hover: [255, 255, 255, 255],
            accent_active: [210, 215, 222, 255],
            text_primary: [245, 247, 250, 255], // Pure crisp white
            text_dimmed: [135, 142, 153, 255],  // #878e99 Silver mist
            border_subtle: [28, 32, 42, 255],   // #1c202a
            border_active: [240, 242, 245, 180],
            status_online: [56, 214, 172, 255],
            status_offline: [90, 96, 108, 255],
            status_error: [244, 63, 94, 255],
            circuit_node: [245, 247, 250, 255],
            circuit_wire: [130, 140, 155, 140],
        }
    }

    /// Sonar Ultraviolet (Inspired by cyber acoustic matrix & reference design)
    pub fn sonar_violet() -> Self {
        Self {
            name: "Sonar Ultraviolet".to_string(),
            window_bg: [6, 6, 10, 255],         // #06060a Deep space obsidian
            panel_bg: [12, 11, 18, 255],        // #0c0b12
            card_bg: [18, 16, 28, 255],         // #12101c
            modal_bg: [10, 8, 16, 245],
            accent: [232, 121, 249, 255],       // #e879f9 Neon ultraviolet / fuchsia
            accent_hover: [245, 158, 255, 255],
            accent_active: [192, 90, 215, 255],
            text_primary: [250, 245, 255, 255], // Pure luminescent lavender-white
            text_dimmed: [147, 138, 168, 255],  // #938aa8 Soft violet-silver
            border_subtle: [36, 30, 52, 255],   // #241e34
            border_active: [232, 121, 249, 190],
            status_online: [56, 214, 172, 255],
            status_offline: [95, 90, 115, 255],
            status_error: [244, 63, 94, 255],
            circuit_node: [232, 121, 249, 255],
            circuit_wire: [168, 85, 247, 150],
        }
    }

    /// Obsidian Verdigris (Hermes Legacy Theme)
    pub fn obsidian() -> Self {
        Self {
            name: "Obsidian Verdigris".to_string(),
            window_bg: [10, 14, 20, 255],       // #0a0e14
            panel_bg: [17, 24, 34, 255],        // #111822
            card_bg: [24, 33, 47, 255],         // #18212f
            modal_bg: [14, 20, 28, 240],        // #0e141c w/ alpha
            accent: [56, 214, 172, 255],        // #38d6ac (Neon Verdigris)
            accent_hover: [72, 235, 192, 255],
            accent_active: [40, 180, 145, 255],
            text_primary: [232, 236, 233, 255], // #e8ece9
            text_dimmed: [120, 138, 150, 255],
            border_subtle: [35, 48, 68, 255],
            border_active: [56, 214, 172, 200],
            status_online: [56, 214, 172, 255],
            status_offline: [100, 116, 139, 255],
            status_error: [239, 68, 68, 255],
            circuit_node: [56, 214, 172, 255],
            circuit_wire: [56, 214, 172, 160],
        }
    }

    /// Cyber Blue (Midnight Navy & Electric Blue)
    pub fn cyber_blue() -> Self {
        Self {
            name: "Cyber Blue".to_string(),
            window_bg: [11, 15, 25, 255],       // #0b0f19
            panel_bg: [18, 24, 38, 255],        // #121826
            card_bg: [26, 36, 56, 255],
            modal_bg: [14, 19, 32, 240],
            accent: [59, 130, 246, 255],        // #3b82f6 (Electric Blue)
            accent_hover: [96, 165, 250, 255],
            accent_active: [37, 99, 235, 255],
            text_primary: [248, 250, 252, 255],
            text_dimmed: [148, 163, 184, 255],
            border_subtle: [30, 41, 59, 255],
            border_active: [59, 130, 246, 200],
            status_online: [59, 130, 246, 255],
            status_offline: [100, 116, 139, 255],
            status_error: [239, 68, 68, 255],
            circuit_node: [59, 130, 246, 255],
            circuit_wire: [59, 130, 246, 160],
        }
    }

    /// Patina Blueprint
    pub fn patina() -> Self {
        Self {
            name: "Patina Blueprint".to_string(),
            window_bg: [11, 14, 13, 255],
            panel_bg: [17, 21, 20, 255],
            card_bg: [25, 33, 30, 255],
            modal_bg: [13, 17, 16, 240],
            accent: [53, 194, 156, 255],
            accent_hover: [69, 219, 179, 255],
            accent_active: [38, 163, 130, 255],
            text_primary: [232, 236, 232, 255],
            text_dimmed: [135, 150, 140, 255],
            border_subtle: [34, 46, 42, 255],
            border_active: [53, 194, 156, 200],
            status_online: [53, 194, 156, 255],
            status_offline: [110, 125, 120, 255],
            status_error: [239, 68, 68, 255],
            circuit_node: [53, 194, 156, 255],
            circuit_wire: [53, 194, 156, 160],
        }
    }

    pub fn accent_c32(&self) -> Color32 {
        Self::c32(self.accent)
    }

    pub fn accent_tint(&self, alpha: u8) -> Color32 {
        Color32::from_rgba_unmultiplied(self.accent[0], self.accent[1], self.accent[2], alpha)
    }

    pub fn text_primary_c32(&self) -> Color32 {
        Self::c32(self.text_primary)
    }

    pub fn text_dimmed_c32(&self) -> Color32 {
        Self::c32(self.text_dimmed)
    }

    pub fn card_bg_c32(&self) -> Color32 {
        Self::c32(self.card_bg)
    }

    pub fn panel_bg_c32(&self) -> Color32 {
        Self::c32(self.panel_bg)
    }

    pub fn border_subtle_c32(&self) -> Color32 {
        Self::c32(self.border_subtle)
    }

    pub fn border_active_c32(&self) -> Color32 {
        Self::c32(self.border_active)
    }

    /// Translates this custom palette into egui::Visuals without requiring a restart.
    pub fn to_egui_visuals(&self) -> Visuals {
        let mut v = Visuals::dark();

        v.panel_fill = Self::c32(self.panel_bg);
        v.window_fill = Self::c32(self.card_bg);
        v.window_stroke = Stroke::new(1.0, Self::c32(self.border_subtle));

        // Non-interactive widgets
        v.widgets.noninteractive.bg_fill = Self::c32(self.panel_bg);
        v.widgets.noninteractive.weak_bg_fill = Self::c32(self.window_bg);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Self::c32(self.border_subtle));
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Self::c32(self.text_primary));
        v.widgets.noninteractive.rounding = egui::Rounding::same(6.0);

        // Inactive widgets (buttons, inputs resting)
        v.widgets.inactive.bg_fill = Self::c32(self.card_bg);
        v.widgets.inactive.weak_bg_fill = Self::c32(self.card_bg);
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, Self::c32(self.border_subtle));
        v.widgets.inactive.fg_stroke = Stroke::new(1.0, Self::c32(self.text_primary));
        v.widgets.inactive.rounding = egui::Rounding::same(7.0);

        // Hovered widgets
        v.widgets.hovered.bg_fill = Self::c32(self.card_bg);
        v.widgets.hovered.weak_bg_fill = Self::c32(self.card_bg);
        v.widgets.hovered.bg_stroke = Stroke::new(1.2, Self::c32(self.accent_hover));
        v.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.hovered.rounding = egui::Rounding::same(7.0);

        // Active / Clicked widgets
        v.widgets.active.bg_fill = self.accent_tint(50);
        v.widgets.active.weak_bg_fill = self.accent_tint(50);
        v.widgets.active.bg_stroke = Stroke::new(1.5, Self::c32(self.border_active));
        v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.active.rounding = egui::Rounding::same(7.0);

        // Selection / Accent highlights (subtle translucent glow, not harsh opaque block)
        v.selection.bg_fill = self.accent_tint(45);
        v.selection.stroke = Stroke::new(1.0, Self::c32(self.accent));

        v.window_rounding = egui::Rounding::same(10.0);
        v.menu_rounding = egui::Rounding::same(8.0);
        v.override_text_color = None;

        v
    }

    pub fn save_to_file(&self, path: &Path) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, json)
    }

    pub fn load_from_file(path: &Path) -> std::io::Result<Self> {
        let data = fs::read_to_string(path)?;
        serde_json::from_str(&data).map_err(std::io::Error::other)
    }
}
