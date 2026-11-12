---
name: sync-macos
description: Syncs shared code from main into the macos branch by merging, then finishes any macOS-specific work (platform/macos.rs, sandboxing, packaging). Use when the user says "sync macos", "update the macos branch", or "port main to mac".
---

# Sync macOS branch

`main` is the source of truth for shared code (currently Windows-primary).
`macos` = `main` + macOS-only code. Never copy files between branches by hand.

## Step 1: Pre-flight
1. `git status`. If the working tree is dirty, stop and tell the user.
2. `git fetch origin`
3. `git log macos..main --oneline` and show the user what is about to be merged.
   If nothing is new, say so and skip to Step 4.

## Step 2: Merge (never rebase, never force-push)
1. `git switch macos`
2. `git merge main --no-ff -m "Merge main into macos"`
3. On conflicts, resolve by these rules:
   - **Shared files** (aura, ipc.rs, Arti, sequoia, egui UI, protocol code): take main's version.
   - **macOS-only files** (`platform/macos.rs`, `packaging/macos/*`, entitlements, Info.plist, LaunchAgent plist): keep the macos branch's version.
   - **Mixed files** (Cargo.toml, build scripts, CI workflows): merge by hand, keeping main's shared dependencies and macOS-only `[target.'cfg(target_os = "macos")'.dependencies]` entries.
   - If unsure, stop and ask the user. Do not guess.
4. Never edit `platform/windows.rs` or Windows-only packaging on this branch.

## Step 3: Check the platform boundary
The shared code calls into `platform::*`. After the merge:
1. Compare the public function signatures in `platform/windows.rs` against `platform/macos.rs`.
2. If main added or changed a function (e.g. `sandbox_gui_child`, `data_dir`, `lock_memory`), implement or update the macOS version in `platform/macos.rs`.
3. Check for any new `#[cfg(windows)]` code in shared files that has no macOS counterpart, and list it.

## Step 4: macOS-only work checklist
Report the status of each item (done / missing / needs user input):
- GUI sandboxing: App Sandbox or `sandbox-exec` profile, entitlements
- Memory locking via `mlock` (same crate abstraction as Windows)
- Keychain storage (only if main uses DPAPI / Credential Manager)
- Data paths via the `dirs` crate (`~/Library/Application Support`)
- Packaging: `.app` bundle, `.dmg`
- Developer ID signing + notarization
- wgpu on Metal, menu-bar / window conventions
- Autostart via LaunchAgent plist

## Step 5: Verify
1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo test`
4. If running on Windows, try `cargo check --target aarch64-apple-darwin`. It may fail on C dependencies. If it can't be verified locally, say so explicitly and rely on the macOS CI job. Never claim it builds when it was not checked.

## Security invariants (must hold after every sync)
- The GUI process only sends `Command` intents and receives `Event`s.
- `verified` and signature results flow core -> GUI only. No `Command` can set them.
- The GUI mode never holds private keys, and nothing in `ipc.rs` contains key material.
- Every `Command` handler in the core validates its own bounds and formats.
If the merge touches any of these, flag it clearly to the user.

## Step 6: Report
Output:
- Commits merged from main
- Conflicts and how each was resolved
- macOS-only code added or changed
- Remaining macOS TODOs
- What was NOT verified

Do not push. Wait for the user to review and push.
