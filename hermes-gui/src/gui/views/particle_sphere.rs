//! Interactive 3D Particle Sphere Visualizer with Radial Sonar Shockwaves
//! ----------------------------------------------------------------------
//! Projects a 3D volumetric point cloud sphere onto egui::Painter with:
//! - Fibonacci sphere distribution with mixed cyber glyphs (dots, rings, crosses, diagonals)
//! - Interactive radial sonar shockwaves triggered on mouse click
//! - Expanding wave crest illumination, bloom sizing, and elastic lattice ripple
//! - High-tech background digital matrix field (matching radar/sonar concept)
//! - 3D yaw/pitch inertial momentum rotation and scroll zoom

use crate::gui::palette::Palette;
use egui::{Color32, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use std::f32::consts::PI;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SphereColorMode {
    MonochromeWhite, // Sculptural monochrome white
    SonarViolet,     // Exact ultraviolet & magenta sonar from reference photo
    CyberAccent,     // Matches active palette (e.g. Neon Verdigris)
    ElectricBlue,    // Deep space blue
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GlyphKind {
    Dot,
    Ring,
    Cross,
    Diagonal,
}

pub struct Particle {
    pub orig_x: f32,
    pub orig_y: f32,
    pub orig_z: f32,
    pub cur_x: f32,
    pub cur_y: f32,
    pub cur_z: f32,
    pub base_size: f32,
    pub brightness_bias: f32,
    pub glyph: GlyphKind,
}

pub struct BackgroundDust {
    pub norm_x: f32,
    pub norm_y: f32,
    pub size: f32,
    pub base_alpha: f32,
    pub speed: f32,
}

pub struct MatrixNode {
    pub norm_x: f32,
    pub norm_y: f32,
    pub glyph: GlyphKind,
    pub base_alpha: u8,
    pub base_size: f32,
    pub pulse_offset: f32,
}

#[derive(Clone, Debug)]
pub struct SonarWave {
    pub origin: Pos2,
    pub radius: f32,
    pub max_radius: f32,
    pub speed: f32,
    pub thickness: f32,
    pub intensity: f32,
}

pub struct ParticleSphere {
    pub particles: Vec<Particle>,
    pub bg_dust: Vec<BackgroundDust>,
    pub matrix_nodes: Vec<MatrixNode>,
    pub sonar_waves: Vec<SonarWave>,
    pub yaw: f32,
    pub pitch: f32,
    pub vel_yaw: f32,
    pub vel_pitch: f32,
    pub zoom: f32,
    pub auto_rotate: bool,
    pub color_mode: SphereColorMode,
    pub repel_force: f32,
    pub time_elapsed: f32,
    pub last_sonar_time: f32,
}

impl ParticleSphere {
    pub fn new() -> Self {
        let count = 2400;
        let mut particles = Vec::with_capacity(count);

        // Golden ratio for Fibonacci sphere distribution
        let phi = PI * (3.0 - (5.0_f32).sqrt());

        for i in 0..count {
            let y_norm = 1.0 - (i as f32 / (count - 1) as f32) * 2.0;
            let radius_at_y = (1.0 - y_norm * y_norm).max(0.0).sqrt();
            let theta = phi * (i as f32);

            let mut x = theta.cos() * radius_at_y;
            let mut y = y_norm;
            let mut z = theta.sin() * radius_at_y;

            let radial_scale = if i % 5 == 0 {
                // 20% interior core haze particles
                0.78 + ((i * 17) % 23) as f32 * 0.01
            } else {
                // 80% surface shell particles with sculptural organic variance
                0.97 + ((i * 31) % 11) as f32 * 0.006
            };

            x *= radial_scale;
            y *= radial_scale;
            z *= radial_scale;

            let base_size = if i % 7 == 0 {
                1.9
            } else if i % 3 == 0 {
                1.4
            } else {
                1.0
            };

            let brightness_bias = 0.75 + ((i * 23) % 25) as f32 * 0.01;

            // Glyph variety matching reference image (o, +, x, ·)
            let glyph = match i % 8 {
                0 | 3 => GlyphKind::Ring,     // o
                1 | 5 => GlyphKind::Cross,    // +
                2 => GlyphKind::Diagonal,     // x
                _ => GlyphKind::Dot,          // ·
            };

            particles.push(Particle {
                orig_x: x,
                orig_y: y,
                orig_z: z,
                cur_x: x,
                cur_y: y,
                cur_z: z,
                base_size,
                brightness_bias,
                glyph,
            });
        }

        // Ambient floating stars
        let mut bg_dust = Vec::with_capacity(160);
        for i in 0..160 {
            let norm_x = ((i * 37 + 13) % 1000) as f32 / 1000.0;
            let norm_y = ((i * 73 + 29) % 1000) as f32 / 1000.0;
            let size = if i % 11 == 0 { 1.4 } else if i % 4 == 0 { 0.9 } else { 0.6 };
            let base_alpha = 0.15 + ((i * 19) % 45) as f32 * 0.01;
            let speed = 0.00015 + ((i * 7) % 10) as f32 * 0.00007;

            bg_dust.push(BackgroundDust {
                norm_x,
                norm_y,
                size,
                base_alpha,
                speed,
            });
        }

        // Cyber Background Matrix Field (matching sonar screenshot)
        let cols = 28;
        let rows = 18;
        let mut matrix_nodes = Vec::with_capacity(cols * rows);
        for r in 0..rows {
            for c in 0..cols {
                let base_x = (c as f32 + 0.5) / cols as f32;
                let base_y = (r as f32 + 0.5) / rows as f32;
                let hash = (r * 83 + c * 47 + 19) % 100;
                let jitter_x = ((hash as f32 - 50.0) / 50.0) * (0.35 / cols as f32);
                let jitter_y = ((((hash * 17) % 100) as f32 - 50.0) / 50.0) * (0.35 / rows as f32);

                let glyph = match hash % 6 {
                    0 => GlyphKind::Ring,
                    1 => GlyphKind::Cross,
                    2 => GlyphKind::Diagonal,
                    _ => GlyphKind::Dot,
                };

                let base_alpha = if hash % 7 == 0 { 28 } else if hash % 3 == 0 { 18 } else { 10 };
                let base_size = if hash % 5 == 0 { 1.7 } else { 1.15 };

                matrix_nodes.push(MatrixNode {
                    norm_x: (base_x + jitter_x).clamp(0.01, 0.99),
                    norm_y: (base_y + jitter_y).clamp(0.01, 0.99),
                    glyph,
                    base_alpha,
                    base_size,
                    pulse_offset: hash as f32 * 0.1,
                });
            }
        }

        Self {
            particles,
            bg_dust,
            matrix_nodes,
            sonar_waves: Vec::new(),
            yaw: 0.0,
            pitch: 0.2,
            vel_yaw: 0.0035,
            vel_pitch: 0.0,
            zoom: 1.0,
            auto_rotate: true,
            color_mode: SphereColorMode::SonarViolet, // Default to vibrant sonar ultraviolet!
            repel_force: 0.0,
            time_elapsed: 0.0,
            last_sonar_time: 0.0,
        }
    }

    /// Triggers a radial sonar wave originating from `origin` (e.g. mouse click location)
    pub fn trigger_sonar(&mut self, origin: Pos2) {
        self.sonar_waves.push(SonarWave {
            origin,
            radius: 0.0,
            max_radius: 950.0,
            speed: 400.0,
            thickness: 46.0,
            intensity: 1.0,
        });

        // Cap concurrent waves
        if self.sonar_waves.len() > 6 {
            self.sonar_waves.remove(0);
        }

        self.last_sonar_time = self.time_elapsed;
    }

    pub fn render_to_painter(
        &mut self,
        painter: &egui::Painter,
        rect: Rect,
        center: Pos2,
        base_radius: f32,
        hover_pos: Option<Pos2>,
        palette: &Palette,
    ) {
        let dt = 0.016;
        self.time_elapsed += dt;

        // Periodic ambient sonar pulse from sphere center if idle for 6 seconds
        if self.time_elapsed - self.last_sonar_time > 6.0 {
            self.trigger_sonar(center);
        }

        // Advance active sonar waves
        for wave in self.sonar_waves.iter_mut() {
            wave.radius += wave.speed * dt;
            let progress = (wave.radius / wave.max_radius).clamp(0.0, 1.0);
            wave.intensity = (1.0 - progress.powf(1.3)).max(0.0);
        }
        self.sonar_waves.retain(|w| w.radius < w.max_radius && w.intensity > 0.01);

        // =========================================================================
        // 1. Render Background Cyber Matrix Field
        // =========================================================================
        for node in &self.matrix_nodes {
            let screen_pos = Pos2::new(
                rect.min.x + node.norm_x * rect.width(),
                rect.min.y + node.norm_y * rect.height(),
            );

            // Calculate sonar wave illumination crest
            let mut wave_crest = 0.0_f32;
            for wave in &self.sonar_waves {
                let dist = (screen_pos - wave.origin).length();
                let diff = (dist - wave.radius).abs();
                if diff < wave.thickness {
                    let crest = (1.0 - (diff / wave.thickness).powi(2)).max(0.0) * wave.intensity;
                    if crest > wave_crest {
                        wave_crest = crest;
                    }
                }
            }

            let alpha = if wave_crest > 0.0 {
                let boost = wave_crest * (255.0 - node.base_alpha as f32);
                ((node.base_alpha as f32 + boost).min(255.0)) as u8
            } else {
                let twinkle = (self.time_elapsed * 1.5 + node.pulse_offset).sin() * 0.2 + 0.8;
                ((node.base_alpha as f32 * twinkle).clamp(4.0, 255.0)) as u8
            };

            let render_size = if wave_crest > 0.0 {
                node.base_size * (1.0 + wave_crest * 1.5)
            } else {
                node.base_size
            };

            let base_color = match self.color_mode {
                SphereColorMode::MonochromeWhite => Color32::from_rgba_unmultiplied(160, 170, 185, alpha),
                SphereColorMode::SonarViolet => Color32::from_rgba_unmultiplied(88, 70, 130, alpha),
                SphereColorMode::CyberAccent => {
                    let c = palette.accent;
                    Color32::from_rgba_unmultiplied(c[0] / 2, c[1] / 2, c[2] / 2, alpha)
                }
                SphereColorMode::ElectricBlue => Color32::from_rgba_unmultiplied(50, 90, 160, alpha),
            };

            let final_color = if wave_crest > 0.0 {
                let glow_target = match self.color_mode {
                    SphereColorMode::MonochromeWhite => Color32::WHITE,
                    SphereColorMode::SonarViolet => Color32::from_rgb(250, 215, 255),
                    SphereColorMode::CyberAccent => Color32::from_rgb(200, 255, 235),
                    SphereColorMode::ElectricBlue => Color32::from_rgb(205, 235, 255),
                };
                lerp_color(base_color, glow_target, wave_crest * 0.95)
            } else {
                base_color
            };

            draw_glyph(painter, node.glyph, screen_pos, render_size, final_color);
        }

        // =========================================================================
        // 2. Ambient Floating Starry Dust
        // =========================================================================
        for dust in self.bg_dust.iter_mut() {
            dust.norm_y = (dust.norm_y - dust.speed + 1.0) % 1.0;
            let sx = rect.min.x + dust.norm_x * rect.width();
            let sy = rect.min.y + dust.norm_y * rect.height();
            let twinkle = (self.time_elapsed * 2.0 + dust.norm_x * 12.0).sin() * 0.25 + 0.75;
            let a = ((dust.base_alpha * twinkle).clamp(0.04, 0.9) * 255.0) as u8;
            painter.circle_filled(
                Pos2::new(sx, sy),
                dust.size,
                Color32::from_rgba_unmultiplied(225, 230, 242, a),
            );
        }

        // =========================================================================
        // 3. Render Expanding Sonar Vector Shockwave Rings
        // =========================================================================
        for wave in &self.sonar_waves {
            let ring_alpha = ((wave.intensity.powi(2) * 115.0).clamp(0.0, 255.0)) as u8;
            if ring_alpha > 4 {
                let (ring_r, ring_g, ring_b) = match self.color_mode {
                    SphereColorMode::MonochromeWhite => (245, 247, 250),
                    SphereColorMode::SonarViolet => (232, 121, 249), // Neon ultraviolet/fuchsia
                    SphereColorMode::CyberAccent => (palette.accent[0], palette.accent[1], palette.accent[2]),
                    SphereColorMode::ElectricBlue => (96, 165, 250),
                };

                let ring_c = Color32::from_rgba_unmultiplied(ring_r, ring_g, ring_b, ring_alpha);
                painter.circle_stroke(wave.origin, wave.radius, Stroke::new(1.3, ring_c));

                // Secondary harmonic echo ring
                if wave.radius > 26.0 {
                    let echo_c = Color32::from_rgba_unmultiplied(ring_r, ring_g, ring_b, ring_alpha / 3);
                    painter.circle_stroke(wave.origin, wave.radius - 22.0, Stroke::new(0.8, echo_c));
                }
            }
        }

        // Apply inertial momentum to 3D sphere
        if self.auto_rotate {
            self.yaw += self.vel_yaw;
            self.pitch += self.vel_pitch;
            self.vel_yaw = self.vel_yaw * 0.96 + 0.003 * 0.04;
            self.vel_pitch *= 0.95;
        } else {
            self.yaw += self.vel_yaw;
            self.pitch += self.vel_pitch;
            self.vel_yaw *= 0.94;
            self.vel_pitch *= 0.94;
        }

        self.pitch = self.pitch.clamp(-PI * 0.48, PI * 0.48);

        let cos_yaw = self.yaw.cos();
        let sin_yaw = self.yaw.sin();
        let cos_pitch = self.pitch.cos();
        let sin_pitch = self.pitch.sin();
        let camera_dist = 3.2;

        // =========================================================================
        // 4. Render 3D Volumetric Particle Sphere
        // =========================================================================
        for p in self.particles.iter_mut() {
            let x1 = p.cur_x * cos_yaw + p.cur_z * sin_yaw;
            let y1 = p.cur_y;
            let z1 = -p.cur_x * sin_yaw + p.cur_z * cos_yaw;

            let x_rot = x1;
            let y_rot = y1 * cos_pitch - z1 * sin_pitch;
            let z_rot = y1 * sin_pitch + z1 * cos_pitch;

            let perspective = camera_dist / (camera_dist + z_rot);
            let screen_x = center.x + x_rot * base_radius * perspective;
            let screen_y = center.y + y_rot * base_radius * perspective;
            let screen_pos = Pos2::new(screen_x, screen_y);

            // Cursor magnetic interaction
            if let Some(mouse) = hover_pos {
                let dx = screen_pos.x - mouse.x;
                let dy = screen_pos.y - mouse.y;
                let dist_sq = dx * dx + dy * dy;
                let repel_radius = 85.0;

                if dist_sq < repel_radius * repel_radius && dist_sq > 1.0 {
                    let dist = dist_sq.sqrt();
                    let force = (1.0 - dist / repel_radius) * 0.04;
                    p.cur_x += (dx / dist) * force;
                    p.cur_y += (dy / dist) * force;
                }
            }

            // Sonar radial wave ripple & illumination on the 3D sphere
            let mut wave_factor = 0.0_f32;
            let mut push_x = 0.0_f32;
            let mut push_y = 0.0_f32;

            for wave in &self.sonar_waves {
                let d_vec = screen_pos - wave.origin;
                let dist = d_vec.length();
                let diff = (dist - wave.radius).abs();
                if diff < wave.thickness {
                    let crest = (1.0 - (diff / wave.thickness).powi(2)).max(0.0) * wave.intensity;
                    if crest > wave_factor {
                        wave_factor = crest;
                    }
                    if dist > 1.0 {
                        let dir = d_vec / dist;
                        push_x += dir.x * crest * 0.035;
                        push_y += dir.y * crest * 0.035;
                    }
                }
            }

            // Apply acoustic wave push
            p.cur_x += push_x;
            p.cur_y += push_y;

            // Elastic snap-back
            p.cur_x += (p.orig_x - p.cur_x) * 0.06;
            p.cur_y += (p.orig_y - p.cur_y) * 0.06;
            p.cur_z += (p.orig_z - p.cur_z) * 0.06;

            let depth_factor = (z_rot + 1.2) / 2.4;
            let base_alpha = (depth_factor.clamp(0.12, 1.0) * p.brightness_bias * 255.0) as u8;

            let alpha = if wave_factor > 0.0 {
                let boost = wave_factor * (255.0 - base_alpha as f32);
                ((base_alpha as f32 + boost).min(255.0)) as u8
            } else {
                base_alpha
            };

            let base_color = match self.color_mode {
                SphereColorMode::MonochromeWhite => {
                    let gray = ((depth_factor * 180.0 + 75.0).min(255.0)) as u8;
                    Color32::from_rgba_unmultiplied(gray, gray, gray, alpha)
                }
                SphereColorMode::SonarViolet => {
                    // Deep muted indigo/violet lattice from uploaded photo
                    let r = (depth_factor * 85.0 + 40.0) as u8;
                    let g = (depth_factor * 45.0 + 20.0) as u8;
                    let b = (depth_factor * 130.0 + 85.0) as u8;
                    Color32::from_rgba_unmultiplied(r, g, b, alpha)
                }
                SphereColorMode::CyberAccent => {
                    let base_c = palette.accent;
                    Color32::from_rgba_unmultiplied(base_c[0], base_c[1], base_c[2], alpha)
                }
                SphereColorMode::ElectricBlue => {
                    let r = (depth_factor * 80.0) as u8;
                    let g = (depth_factor * 160.0 + 60.0) as u8;
                    let b = 255;
                    Color32::from_rgba_unmultiplied(r, g, b, alpha)
                }
            };

            let particle_color = if wave_factor > 0.0 {
                // High-intensity radiant crest illumination
                let target_glow = match self.color_mode {
                    SphereColorMode::MonochromeWhite => Color32::WHITE,
                    SphereColorMode::SonarViolet => Color32::from_rgb(255, 238, 255), // Radiant lavender & pure white
                    SphereColorMode::CyberAccent => Color32::from_rgb(220, 255, 240),
                    SphereColorMode::ElectricBlue => Color32::from_rgb(215, 245, 255),
                };
                lerp_color(base_color, target_glow, wave_factor * 0.96)
            } else {
                base_color
            };

            let size_factor = if wave_factor > 0.0 {
                1.0 + wave_factor * 1.35
            } else {
                1.0
            };

            let render_radius = (p.base_size * perspective * (0.6 + depth_factor * 0.8) * size_factor).max(0.65);
            draw_glyph(painter, p.glyph, screen_pos, render_radius, particle_color);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, palette: &Palette) {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Color Mode:").strong().color(palette.text_dimmed_c32()));
            if ui.selectable_label(self.color_mode == SphereColorMode::SonarViolet, "🟣 Sonar Ultraviolet").clicked() {
                self.color_mode = SphereColorMode::SonarViolet;
            }
            if ui.selectable_label(self.color_mode == SphereColorMode::MonochromeWhite, "⚪ Monochrome White").clicked() {
                self.color_mode = SphereColorMode::MonochromeWhite;
            }
            if ui.selectable_label(self.color_mode == SphereColorMode::CyberAccent, "🟢 Cyber Accent").clicked() {
                self.color_mode = SphereColorMode::CyberAccent;
            }
            if ui.selectable_label(self.color_mode == SphereColorMode::ElectricBlue, "🔵 Electric Blue").clicked() {
                self.color_mode = SphereColorMode::ElectricBlue;
            }

            ui.add_space(16.0);
            ui.checkbox(&mut self.auto_rotate, "Auto Spin");
            ui.label(
                egui::RichText::new("• Click anywhere to trigger Sonar Radial Waves • Drag to rotate in 3D")
                    .size(11.5)
                    .color(palette.text_dimmed_c32()),
            );
        });

        ui.add_space(8.0);

        let (response, painter) = ui.allocate_painter(
            Vec2::new(ui.available_width(), (ui.available_height() - 20.0).max(400.0)),
            Sense::click_and_drag(),
        );

        let rect = response.rect;
        let center = rect.center();
        let base_radius = (rect.width().min(rect.height()) * 0.38) * self.zoom;

        painter.rect_filled(rect, 10.0, Color32::from_rgb(6, 7, 10));
        painter.rect_stroke(rect, 10.0, Stroke::new(1.0, palette.border_subtle_c32()));

        if response.dragged() {
            let drag_delta = response.drag_delta();
            self.vel_yaw = drag_delta.x * 0.008;
            self.vel_pitch = -drag_delta.y * 0.008;
            self.yaw += self.vel_yaw;
            self.pitch += self.vel_pitch;
        }

        let hover_pos = ui.input(|i| i.pointer.hover_pos());

        if response.clicked() {
            if let Some(pos) = hover_pos {
                self.trigger_sonar(pos);
            }
        }

        self.render_to_painter(&painter, rect, center, base_radius, hover_pos, palette);

        let scroll_delta = ui.input(|i| i.raw_scroll_delta.y);
        if response.hovered() && scroll_delta.abs() > 0.0 {
            self.zoom = (self.zoom + scroll_delta * 0.0015).clamp(0.5, 2.5);
        }
    }
}

fn draw_glyph(
    painter: &egui::Painter,
    kind: GlyphKind,
    pos: Pos2,
    radius: f32,
    color: Color32,
) {
    match kind {
        GlyphKind::Dot => {
            painter.circle_filled(pos, radius, color);
        }
        GlyphKind::Ring => {
            let stroke_w = (radius * 0.45).clamp(0.8, 1.6);
            painter.circle_stroke(pos, radius.max(1.0), Stroke::new(stroke_w, color));
        }
        GlyphKind::Cross => {
            let s = radius * 1.05;
            let stroke_w = (radius * 0.4).clamp(0.8, 1.5);
            painter.line_segment(
                [Pos2::new(pos.x - s, pos.y), Pos2::new(pos.x + s, pos.y)],
                Stroke::new(stroke_w, color),
            );
            painter.line_segment(
                [Pos2::new(pos.x, pos.y - s), Pos2::new(pos.x, pos.y + s)],
                Stroke::new(stroke_w, color),
            );
        }
        GlyphKind::Diagonal => {
            let s = radius * 0.82;
            let stroke_w = (radius * 0.4).clamp(0.8, 1.5);
            painter.line_segment(
                [Pos2::new(pos.x - s, pos.y - s), Pos2::new(pos.x + s, pos.y + s)],
                Stroke::new(stroke_w, color),
            );
            painter.line_segment(
                [Pos2::new(pos.x - s, pos.y + s), Pos2::new(pos.x + s, pos.y - s)],
                Stroke::new(stroke_w, color),
            );
        }
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let inv = 1.0 - t;
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 * inv + b.r() as f32 * t) as u8,
        (a.g() as f32 * inv + b.g() as f32 * t) as u8,
        (a.b() as f32 * inv + b.b() as f32 * t) as u8,
        (a.a() as f32 * inv + b.a() as f32 * t) as u8,
    )
}
