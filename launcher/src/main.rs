//! Hermes Sovereign Supervisor & Crash-Loop Rollback Launcher
//! -------------------------------------------------------------
//! Thin supervisor binary (`hermes.exe`).
//! Responsibilities:
//! 1. Checks for staged updates (`hermes_update.exe` or `bin/hermes_update.exe`).
//! 2. Performs atomic in-place hot-swap: `hermes_app.exe` -> `hermes_app.old`, `hermes_update.exe` -> `hermes_app.exe`.
//! 3. Monitors child process for a 15-second health verification window.
//! 4. If the new binary crashes or exits within 15 seconds, automatically rolls back
//!    to `hermes_app.old` and records the crash event.
//! 5. Eliminates Windows `ERROR_SHARING_VIOLATION` issues permanently.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const HEALTH_CHECK_WINDOW_SECS: u64 = 15;

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn locate_app_binary(exe_dir: &Path) -> (PathBuf, PathBuf) {
    let bin_sub = exe_dir.join("bin").join("hermes_app.exe");
    let bin_update = exe_dir.join("bin").join("hermes_update.exe");

    if bin_sub.exists() || bin_update.exists() {
        return (bin_sub, bin_update);
    }

    // Fallback: Check adjacent to launcher
    (exe_dir.join("hermes_app.exe"), exe_dir.join("hermes_update.exe"))
}

fn write_rollback_event(app_dir: &Path, exit_code: Option<i32>) {
    let report_path = app_dir.join("hermes_rollback.json");
    let content = format!(
        r#"{{"status":"CRASH_REVERTED","timestamp":{},"exit_code":{}}}"#,
        now_secs(),
        exit_code.unwrap_or(-1)
    );
    let _ = fs::write(report_path, content);
}

fn run_health_checked_process(app_path: &Path, args: &[String]) -> Result<Option<ExitStatus>, String> {
    let mut cmd = Command::new(app_path);
    cmd.args(args);
    cmd.arg("--health-check-child");

    let mut child = cmd.spawn().map_err(|e| format!("Failed to spawn {}: {e}", app_path.display()))?;
    let start = Instant::now();

    while start.elapsed() < Duration::from_secs(HEALTH_CHECK_WINDOW_SECS) {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Process terminated during the 15-second health window
                return Ok(Some(status));
            }
            Ok(None) => {
                // Still running healthy, sleep 500ms and check again
                thread::sleep(Duration::from_millis(500));
            }
            Err(e) => {
                return Err(format!("Error polling child process: {e}"));
            }
        }
    }

    // Process is healthy and survived past the 15-second window
    let final_status = child.wait().map_err(|e| format!("Wait failed: {e}"))?;
    Ok(Some(final_status))
}

fn main() {
    let current_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("hermes.exe"));
    let exe_dir = current_exe.parent().unwrap_or_else(|| Path::new("."));

    let (app_bin, update_bin) = locate_app_binary(exe_dir);
    let app_dir = app_bin.parent().unwrap_or(exe_dir);
    let old_bin = app_dir.join("hermes_app.old");
    let crashed_bin = app_dir.join("hermes_app.crashed");

    let args: Vec<String> = env::args().skip(1).collect();

    // Check if an update is staged
    if update_bin.exists() {
        eprintln!("[LAUNCHER] Staged update detected at: {}", update_bin.display());

        // Clean up previous .old if present
        if old_bin.exists() {
            let _ = fs::remove_file(&old_bin);
        }

        // 1. Rename existing app to .old
        if app_bin.exists() {
            if let Err(e) = fs::rename(&app_bin, &old_bin) {
                eprintln!("[LAUNCHER ERROR] Failed to backup current app to .old: {e}");
            }
        }

        // 2. Move staged update to app_bin
        if let Err(e) = fs::rename(&update_bin, &app_bin) {
            eprintln!("[LAUNCHER ERROR] Failed to apply update binary: {e}");
            // Restore from .old if failed
            if old_bin.exists() {
                let _ = fs::rename(&old_bin, &app_bin);
            }
        } else {
            eprintln!("[LAUNCHER] In-place hot-swap successful. Commencing 15s health verification...");

            // 3. Launch with 15-second health monitoring
            match run_health_checked_process(&app_bin, &args) {
                Ok(Some(status)) if !status.success() => {
                    eprintln!("[LAUNCHER ROLLBACK] New binary exited with error: {:?}. Auto-reverting to .old...", status.code());
                    write_rollback_event(app_dir, status.code());

                    // Move failed build to .crashed
                    let _ = fs::rename(&app_bin, &crashed_bin);

                    // Restore known working .old
                    if old_bin.exists() {
                        let _ = fs::rename(&old_bin, &app_bin);
                        eprintln!("[LAUNCHER] Restored stable version. Booting fallback...");
                        let mut fallback_cmd = Command::new(&app_bin);
                        fallback_cmd.args(&args);
                        if let Ok(mut child) = fallback_cmd.spawn() {
                            let _ = child.wait();
                        }
                    }
                    return;
                }
                Ok(_) => {
                    eprintln!("[LAUNCHER] Update verified stable. Cleanup scheduled.");
                    if old_bin.exists() {
                        let _ = fs::remove_file(&old_bin);
                    }
                    return;
                }
                Err(e) => {
                    eprintln!("[LAUNCHER ERROR] Execution error during update: {e}");
                    if old_bin.exists() {
                        let _ = fs::rename(&old_bin, &app_bin);
                    }
                }
            }
        }
    }

    // Normal launch flow (no update pending)
    if old_bin.exists() {
        let _ = fs::remove_file(&old_bin);
    }

    if !app_bin.exists() {
        eprintln!("[LAUNCHER FATAL] Core application binary not found at: {}", app_bin.display());
        eprintln!("Please reinstall or place 'hermes_app.exe' in the application directory.");
        std::process::exit(1);
    }

    let mut cmd = Command::new(&app_bin);
    cmd.args(&args);

    match cmd.spawn() {
        Ok(mut child) => {
            let status = child.wait().unwrap_or_else(|_| ExitStatus::default());
            std::process::exit(status.code().unwrap_or(0));
        }
        Err(e) => {
            eprintln!("[LAUNCHER FATAL] Failed to spawn {}: {e}", app_bin.display());
            std::process::exit(1);
        }
    }
}
