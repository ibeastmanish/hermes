//! Hermes Sovereign Application
//! ----------------------------
//! Self-Spawning Architecture:
//! - Default execution starts in Core Parent mode (privileged engine, Arti, keys).
//! - Core spawns itself with `--gui` over anonymous inherited pipes (stdin/stdout).
//! - GUI mode renders pure native GPU interface via egui + eframe + wgpu.

pub mod core;
pub mod gui;
pub mod ipc;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Check for supervisor health check flag
    if args.iter().any(|a| a == "--health-check-child") {
        eprintln!("[HERMES] Health check OK");
    }

    if args.iter().any(|a| a == "--gui") {
        gui::run_gui();
    } else {
        core::run_core();
    }
}
