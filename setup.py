import os
import re
import subprocess
import sys
import shutil
from pathlib import Path

# Ensure unbuffered, real-time output in all terminals and redirected pipes
try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass

# Minimum version requirements
MIN_RUST = (1, 92, 0)
MIN_NODE = (18, 0, 0)

# Colors for terminal output
def colorize(text, code):
    if sys.platform == "win32":
        # Enable ANSI terminal processing on Windows if possible
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass
    return f"\033[{code}m{text}\033[0m"

def print_header(msg):
    print(colorize(f"\n=== {msg} ===", "1;35"))

def print_step(msg):
    print(colorize(f"[*] {msg}", "1;36"))

def print_success(msg):
    print(colorize(f"[+] {msg}", "1;32"))

def print_warning(msg):
    print(colorize(f"[!] {msg}", "1;33"))

def print_error(msg):
    print(colorize(f"[-] {msg}", "1;31"))

def find_in_candidates(candidates):
    for c in candidates:
        if c and os.path.exists(c):
            return c
    return None

def auto_discover_paths():
    """Ensure standard tool paths are added to PATH if not already present."""
    paths_to_add = []
    
    # 1. Cargo / Rust paths
    cargo_bin = os.path.expanduser("~/.cargo/bin")
    if os.path.isdir(cargo_bin) and cargo_bin not in os.environ.get("PATH", ""):
        paths_to_add.append(cargo_bin)
        
    cargo_home = os.environ.get("CARGO_HOME")
    if cargo_home:
        cargo_home_bin = os.path.join(cargo_home, "bin")
        if os.path.isdir(cargo_home_bin) and cargo_home_bin not in os.environ.get("PATH", ""):
            paths_to_add.append(cargo_home_bin)

    # 2. Node.js standard Windows installation paths
    if sys.platform == "win32":
        node_candidates = [
            os.path.expandvars(r"%ProgramFiles%\nodejs"),
            os.path.expandvars(r"%ProgramFiles(x86)%\nodejs"),
            os.path.expandvars(r"%LOCALAPPDATA%\Programs\node"),
            os.path.expandvars(r"%APPDATA%\npm")
        ]
        for p in node_candidates:
            if os.path.isdir(p) and p not in os.environ.get("PATH", ""):
                paths_to_add.append(p)

    if paths_to_add:
        separator = ";" if sys.platform == "win32" else ":"
        os.environ["PATH"] = separator.join(paths_to_add) + separator + os.environ.get("PATH", "")

def find_executable(cmd):
    """Find an executable in PATH or standard installation directories."""
    path = shutil.which(cmd)
    if path:
        return path

    # Check Windows extensions if needed
    if sys.platform == "win32" and not cmd.endswith((".exe", ".cmd", ".bat")):
        for ext in [".exe", ".cmd", ".bat"]:
            path = shutil.which(cmd + ext)
            if path:
                return path

    return None

def check_command(cmd, name, install_url, reason=None, optional=False):
    """Verify command exists in PATH or standard paths."""
    print_step(f"Checking for {name}...")
    path = find_executable(cmd)
    if path is None:
        if optional:
            print_warning(f"{name} not found (optional).")
            if reason:
                print(f"    {colorize('Info:', '1;33')} {reason}")
            return None
        print_error(f"{name} is not installed or not in PATH.")
        if reason:
            print(f"    {colorize('Why it is needed:', '1;33')} {reason}")
        print(f"    {colorize('Action:', '1;33')} Install it from {install_url}")
        print(f"    {colorize('Note:', '1;31')} Be sure to check 'Add to PATH' during installation, or restart your shell.")
        sys.exit(1)
    print_success(f"{name} found at: {path}")
    return path

def check_rust(rustc_path):
    """Rigorously identify Rust compiler version, toolchain, and host target."""
    print_step("Identifying Rust toolchain and version...")
    try:
        proc = subprocess.run([rustc_path, "-vV"], capture_output=True, text=True)
    except Exception as e:
        print_error(f"Failed to execute rustc ({rustc_path}): {e}")
        sys.exit(1)

    if proc.returncode != 0:
        err_msg = proc.stderr.strip() or proc.stdout.strip()
        print_error(f"rustc returned error code {proc.returncode}:")
        print(f"    {err_msg}")
        if "no default toolchain configured" in err_msg.lower():
            print(f"    {colorize('Fix:', '1;33')} Run `rustup default stable` to configure a default toolchain.")
        else:
            print(f"    {colorize('Fix:', '1;33')} Run `rustup update stable` or reinstall Rust via https://rustup.rs/")
        sys.exit(1)

    output = proc.stdout
    # Extract version
    version_match = re.search(r"release:\s*(\d+)\.(\d+)(?:\.(\d+))?", output)
    if not version_match:
        # Fallback to standard rustc output regex
        version_match = re.search(r"rustc\s+(\d+)\.(\d+)(?:\.(\d+))?", output)

    if not version_match:
        print_error(f"Could not parse Rust version from rustc output:\n{output}")
        sys.exit(1)

    major = int(version_match.group(1))
    minor = int(version_match.group(2))
    patch = int(version_match.group(3)) if version_match.group(3) else 0
    current_rust = (major, minor, patch)

    # Extract host target triple
    host_match = re.search(r"host:\s*(\S+)", output)
    host_triple = host_match.group(1) if host_match else "unknown"

    if current_rust < MIN_RUST:
        print_error(f"Rust {MIN_RUST[0]}.{MIN_RUST[1]}.{MIN_RUST[2]} or newer is required.")
        print(f"    Found: Rust {major}.{minor}.{patch} (host: {host_triple})")
        print(f"    {colorize('Action:', '1;33')} Run `rustup update stable`, then run this script again.")
        sys.exit(1)

    print_success(f"Rust {major}.{minor}.{patch} ({host_triple}) is compatible (>= {MIN_RUST[0]}.{MIN_RUST[1]}).")

    # On Windows, verify MSVC toolchain
    if sys.platform == "win32" and "gnu" in host_triple:
        print_warning(f"Detected GNU toolchain ({host_triple}) on Windows.")
        print("    Tauri 2 and Sequoia CNG cryptography prefer the MSVC toolchain (x86_64-pc-windows-msvc).")
        print("    If you encounter build/link errors, run:")
        print("      rustup default stable-x86_64-pc-windows-msvc")

    return host_triple

def check_node(node_path):
    """Verify Node.js version meets minimum requirements."""
    print_step("Checking Node.js version...")
    try:
        proc = subprocess.run([node_path, "--version"], capture_output=True, text=True)
    except Exception as e:
        print_error(f"Failed to execute node: {e}")
        sys.exit(1)

    out = proc.stdout.strip()
    match = re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", out)
    if not match:
        print_warning(f"Could not parse Node.js version (output: {out}). Proceeding anyway.")
        return

    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) else 0
    current_node = (major, minor, patch)

    if current_node < MIN_NODE:
        print_error(f"Node.js {MIN_NODE[0]}.x or newer is required (found: {out}).")
        print(f"    {colorize('Action:', '1;33')} Please upgrade Node.js from https://nodejs.org/")
        sys.exit(1)

    print_success(f"Node.js {out} satisfies requirement (>= v{MIN_NODE[0]}).")

def check_platform_build_tools():
    """Verify platform C/C++ compilation toolchain (MSVC on Windows, build-essential on Linux, Xcode on macOS)."""
    print_step("Checking platform native build tools...")
    if sys.platform == "win32":
        # Check for link.exe or cl.exe in PATH
        has_linker = shutil.which("link") is not None or shutil.which("cl") is not None
        vswhere_exe = os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe")
        has_vc_tools = False
        
        if os.path.exists(vswhere_exe):
            try:
                out = subprocess.run(
                    [vswhere_exe, "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "displayName"],
                    capture_output=True, text=True
                ).stdout.strip()
                if out:
                    has_vc_tools = True
                    print_success(f"Visual Studio C++ Build Tools detected: {out}")
            except Exception:
                pass

        if not has_linker and not has_vc_tools:
            print_warning("Visual Studio C++ Build Tools was not found.")
            print("    If Rust compilation fails with 'link.exe not found', install the")
            print("    'Desktop development with C++' workload from:")
            print("    https://visualstudio.microsoft.com/visual-cpp-build-tools/")
        elif has_linker and not has_vc_tools:
            print_success("MSVC linker (link.exe / cl.exe) found in PATH.")

        # Check for WebView2
        webview2_path = os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\EdgeWebView\Application")
        if os.path.isdir(webview2_path):
            print_success("Microsoft Edge WebView2 runtime is installed.")
        else:
            print_warning("Microsoft Edge WebView2 runtime directory not detected in standard location.")
            print("    If the app fails to start, install WebView2 from:")
            print("    https://developer.microsoft.com/en-us/microsoft-edge/webview2/")

    elif sys.platform.startswith("linux"):
        for tool in ["gcc", "clang"]:
            if shutil.which(tool):
                print_success(f"C compiler ({tool}) found.")
                break
        else:
            print_warning("No C compiler (gcc/clang) found in PATH. Install build-essential / base-devel.")

        if shutil.which("pkg-config") is None:
            print_warning("pkg-config not found. On Debian/Ubuntu run: sudo apt install pkg-config libwebkit2gtk-4.1-dev libssl-dev")

    elif sys.platform == "darwin":
        try:
            subprocess.run(["xcode-select", "-p"], capture_output=True, check=True)
            print_success("Xcode Command Line Tools detected.")
        except Exception:
            print_warning("Xcode Command Line Tools not detected. Run `xcode-select --install` if build fails.")

        # Sequoia OpenPGP on macOS builds against OpenSSL via crypto-openssl
        openssl_configured = False
        brew = find_executable("brew")
        if brew:
            for formula in ["openssl@3", "openssl@1.1", "openssl"]:
                try:
                    res = subprocess.run([brew, "--prefix", formula], capture_output=True, text=True)
                    candidate = res.stdout.strip()
                    if res.returncode == 0 and candidate and os.path.isdir(candidate):
                        os.environ["OPENSSL_ROOT_DIR"] = candidate
                        pkg_cfg = os.path.join(candidate, "lib", "pkgconfig")
                        if os.path.isdir(pkg_cfg):
                            prev_pkg = os.environ.get("PKG_CONFIG_PATH", "")
                            os.environ["PKG_CONFIG_PATH"] = f"{pkg_cfg}:{prev_pkg}" if prev_pkg else pkg_cfg
                        print_success(f"Configured OpenSSL from Homebrew ({formula}): {candidate}")
                        openssl_configured = True
                        break
                except Exception:
                    pass

        if not openssl_configured:
            # Fallback check standard Apple Silicon (/opt/homebrew) and Intel (/usr/local) paths
            for candidate in ["/opt/homebrew/opt/openssl@3", "/usr/local/opt/openssl@3", "/opt/homebrew/opt/openssl", "/usr/local/opt/openssl"]:
                if os.path.isdir(candidate):
                    os.environ["OPENSSL_ROOT_DIR"] = candidate
                    pkg_cfg = os.path.join(candidate, "lib", "pkgconfig")
                    if os.path.isdir(pkg_cfg):
                        prev_pkg = os.environ.get("PKG_CONFIG_PATH", "")
                        os.environ["PKG_CONFIG_PATH"] = f"{pkg_cfg}:{prev_pkg}" if prev_pkg else pkg_cfg
                    print_success(f"Found OpenSSL at {candidate} and set OPENSSL_ROOT_DIR.")
                    openssl_configured = True
                    break

        if not openssl_configured:
            print_warning("OpenSSL development headers not detected.")
            print("    Sequoia OpenPGP on macOS requires OpenSSL headers.")
            print("    Please run: brew install openssl@3 pkg-config")
            print("    Then export: export OPENSSL_ROOT_DIR=$(brew --prefix openssl@3)")

def verify_project_files(project_root, host_triple):
    """Check that all required directories, config files, patches, and sidecars exist."""
    print_step("Validating project structure and upcoming files...")
    
    # 1. Core directories
    critical_dirs = [
        ("pgp-ui", "Frontend & Tauri UI"),
        ("aura", "Aura Tor / Cryptography engine"),
        ("patches", "Vendor patches for Tor crates"),
        ("data", "GeoIP databases and runtime assets")
    ]
    for d, desc in critical_dirs:
        path = os.path.join(project_root, d)
        if not os.path.isdir(path):
            print_error(f"Missing directory '{d}' ({desc}).")
            sys.exit(1)

    # 2. Critical files
    critical_files = [
        os.path.join("aura", "Cargo.toml"),
        os.path.join("aura", "src", "lib.rs"),
        os.path.join("aura", "src", "mesh_engine.rs"),
        os.path.join("pgp-ui", "package.json"),
        os.path.join("pgp-ui", "vite.config.js"),
        os.path.join("pgp-ui", "src-tauri", "tauri.conf.json"),
        os.path.join("pgp-ui", "src-tauri", "Cargo.toml"),
        os.path.join("pgp-ui", "src-tauri", "src", "lib.rs"),
    ]
    for f in critical_files:
        full_path = os.path.join(project_root, f)
        if not os.path.exists(full_path):
            print_error(f"Missing required file: {f}")
            sys.exit(1)

    # 3. Patch crates (tor-dirclient, tor-guardmgr, tor-dirmgr, tor-netdoc)
    patch_crates = ["tor-dirclient", "tor-guardmgr", "tor-dirmgr", "tor-netdoc"]
    for crate in patch_crates:
        manifest = os.path.join(project_root, "patches", crate, "Cargo.toml")
        if not os.path.exists(manifest):
            print_error(f"Missing patched crate manifest: {manifest}")
            print(f"    {colorize('Action:', '1;33')} Verify git submodules or patches directory.")
            sys.exit(1)
        readme = os.path.join(project_root, "patches", crate, "README.md")
        if not os.path.exists(readme):
            try:
                with open(readme, "w", encoding="utf-8") as rf:
                    rf.write(f"# {crate}\n\nPatched Tor crate for Hermes privacy engine.\n")
            except Exception:
                pass
    print_success(f"All {len(patch_crates)} Tor patch crates verified (tor-dirclient, tor-guardmgr, tor-dirmgr, tor-netdoc).")

    # 4. GeoIP data files
    geoip_files = [os.path.join("data", "geoip"), os.path.join("data", "geoip6")]
    for gf in geoip_files:
        full_path = os.path.join(project_root, gf)
        if not os.path.exists(full_path):
            print_warning(f"GeoIP database '{gf}' not found. Tor relay country lookup may be unavailable.")
        else:
            print_success(f"Found GeoIP database: {gf}")

    # 5. Check Pluggable Transport sidecars (lyrebird)
    bin_dir = os.path.join(project_root, "pgp-ui", "src-tauri", "binaries")
    ext = ".exe" if sys.platform == "win32" else ""
    expected_sidecar = os.path.join(bin_dir, f"lyrebird-{host_triple}{ext}")
    sidecar_exists = os.path.exists(expected_sidecar)

    if sidecar_exists:
        print_success(f"Pluggable transport sidecar found: lyrebird-{host_triple}{ext}")
    else:
        print_warning(f"Pluggable transport sidecar not found: lyrebird-{host_triple}{ext}")
        print("    Tor bridge circumvention (obfs4, Snowflake, Webtunnel) requires this sidecar.")
        fetch_script = os.path.join(project_root, "pgp-ui", "scripts", "fetch-sidecars.mjs")
        if os.path.exists(fetch_script):
            print_step("Attempting to automatically fetch sidecar via fetch-sidecars.mjs...")
            node = find_executable("node")
            if node:
                try:
                    subprocess.run([node, fetch_script, "--allow-missing"], cwd=os.path.join(project_root, "pgp-ui"), check=True)
                    if os.path.exists(expected_sidecar):
                        print_success("Lyrebird sidecar downloaded successfully.")
                    else:
                        print_warning("Sidecar download completed with placeholder or skipped.")
                except Exception as e:
                    print_warning(f"Could not automatically fetch sidecar: {e}")
                    print("    Run `npm run sidecars` inside `pgp-ui` when internet access to dist.torproject.org is available.")

def install_dependencies(pgp_ui_dir, npm_path, skip_install=False):
    """Install frontend dependencies using npm."""
    node_modules_dir = os.path.join(pgp_ui_dir, "node_modules")
    
    if skip_install:
        print_step("Skipping npm install (--skip-install specified).")
        return

    if os.path.isdir(node_modules_dir):
        print_success("Frontend node_modules already exists.")
        print_step("Verifying / updating npm packages...")
    else:
        print_step("Installing frontend dependencies (npm install)...")

    try:
        subprocess.run([npm_path, "install"], cwd=pgp_ui_dir, check=True, shell=(sys.platform == "win32"))
        print_success("Frontend dependencies are ready.")
    except subprocess.CalledProcessError:
        print_error("`npm install` failed. Please check network connectivity or npm configuration.")
        sys.exit(1)

def launch_tauri(pgp_ui_dir, npm_path):
    """Launch Tauri in development mode."""
    print_header("Launching Hermes / Aura Privacy Engine")
    print(colorize("Note:", "1;33") + " The initial compile of the Tor engine and cryptography may take a few minutes.")
    print("Subsequent launches start in seconds.")
    print(colorize("Press Ctrl+C to stop the application.\n", "1;36"))

    try:
        subprocess.run([npm_path, "run", "tauri", "dev"], cwd=pgp_ui_dir, check=True, shell=(sys.platform == "win32"))
    except KeyboardInterrupt:
        print_success("\nHermes shut down gracefully.")
    except subprocess.CalledProcessError as e:
        print_error(f"Tauri dev server exited with error code {e.returncode}.")
        sys.exit(e.returncode)

def main():
    print(colorize("===================================================", "1;32"))
    print(colorize("  Hermes / Aura Privacy Engine - Project Setup     ", "1;32"))
    print(colorize("===================================================", "1;32"))

    # Parse command line flags
    check_only = "--check-only" in sys.argv
    no_launch = "--no-launch" in sys.argv
    skip_install = "--skip-install" in sys.argv
    fetch_sidecars_flag = "--fetch-sidecars" in sys.argv

    if "-h" in sys.argv or "--help" in sys.argv:
        print("""
Usage: python setup.py [OPTIONS]

Options:
  --check-only      Verify environment, tools, and files without modifying or launching.
  --no-launch       Install dependencies and verify files without starting the dev server.
  --skip-install    Skip running `npm install` if node_modules already exists.
  --fetch-sidecars  Fetch or update Tor pluggable transport sidecar binaries (lyrebird).
  -h, --help        Show this help message and exit.
""")
        sys.exit(0)

    # 1. Automatically discover tools in standard non-PATH locations
    auto_discover_paths()

    # 2. Check Core Tool Requirements
    print_header("1. Checking Core Tool Requirements")
    node_path = check_command("node", "Node.js", "https://nodejs.org/")
    check_node(node_path)
    
    npm_path = check_command("npm", "NPM", "https://nodejs.org/")
    
    cargo_path = check_command("cargo", "Rust / Cargo", "https://rustup.rs/")
    rustc_path = check_command("rustc", "Rust compiler", "https://rustup.rs/")
    host_triple = check_rust(rustc_path)

    # 3. Native platform compilers / build tools
    print_header("2. Checking Native Platform Toolchain")
    check_platform_build_tools()

    # 4. Project files & Upcoming files validation
    print_header("3. Validating Project Structure & Crates")
    project_root = os.path.dirname(os.path.abspath(__file__))
    pgp_ui_dir = os.path.join(project_root, "pgp-ui")
    verify_project_files(project_root, host_triple)

    # Explicit sidecar fetch if requested
    if fetch_sidecars_flag:
        print_step("Fetching sidecars as requested...")
        fetch_script = os.path.join(pgp_ui_dir, "scripts", "fetch-sidecars.mjs")
        if os.path.exists(fetch_script):
            subprocess.run([node_path, fetch_script], cwd=pgp_ui_dir, check=True)

    if check_only:
        print_header("Setup Check Complete")
        print_success("All system requirements, toolchains, and project files are in order!")
        return

    # 5. Frontend Dependencies
    print_header("4. Frontend Dependencies")
    install_dependencies(pgp_ui_dir, npm_path, skip_install=skip_install)

    if no_launch:
        print_header("Setup Complete")
        print_success("Environment is configured and ready. You can run `npm run tauri dev` in `pgp-ui` anytime!")
        return

    # 6. Launch Tauri Development Server
    print_header("5. Launching Application")
    launch_tauri(pgp_ui_dir, npm_path)

if __name__ == "__main__":
    main()
