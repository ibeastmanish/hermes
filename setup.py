import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

if sys.version_info < (3, 8):
    sys.exit("Python 3.8 or newer is required to run this script.")

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

MIN_RUST = (1, 92, 0)
MIN_NODE = (18, 0, 0)  # raised automatically if pgp-ui/package.json "engines" asks for more
TOOLS_DIR = Path.home() / ".hermes-tools"  # where a portable Node is placed if needed

DRY_RUN = False

# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(line_buffering=True, errors="replace")
    except Exception:
        pass


def _enable_ansi():
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if IS_WIN:
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            handle = k32.GetStdHandle(-11)
            mode = ctypes.c_ulong()
            if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
                return False
            # OR the flag in; don't overwrite the console's other mode bits.
            return bool(k32.SetConsoleMode(handle, mode.value | 0x0004))
        except Exception:
            return False
    return True


USE_COLOR = _enable_ansi()


def colorize(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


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


def die(msg, code=1):
    print_error(msg)
    sys.exit(code)


# --------------------------------------------------------------------------- #
# Process / PATH helpers
# --------------------------------------------------------------------------- #
def _shell_needed(cmd):
    # npm / winget shims on Windows are .cmd/.bat files
    return IS_WIN and str(cmd[0]).lower().endswith((".cmd", ".bat"))


def _format_cmd(cmd, shell):
    """Format command for subprocess. On Windows with shell=True, format into a string to prevent quote-stripping issues."""
    cmd_strs = [str(c) for c in cmd]
    if shell and IS_WIN:
        return subprocess.list2cmdline(cmd_strs)
    return cmd_strs


def query(cmd, cwd=None):
    """Run a read-only command, capture output. Returns (returncode, stdout, stderr)."""
    cmd = [str(c) for c in cmd]
    shell = _shell_needed(cmd)
    command_input = _format_cmd(cmd, shell)
    try:
        p = subprocess.run(
            command_input,
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
            shell=shell,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except (OSError, subprocess.SubprocessError) as e:
        return 127, "", str(e)


def run(cmd, cwd=None, sudo=False):
    """Run a command that changes things, streaming its output. Returns the exit code."""
    cmd = [str(c) for c in cmd]
    if sudo and hasattr(os, "geteuid") and os.geteuid() != 0:
        if not shutil.which("sudo"):
            print_error("This step needs root and `sudo` isn't available. Re-run as root.")
            return 1
        cmd = ["sudo"] + cmd
    print("    " + colorize("$ " + " ".join(cmd), "2"))
    if DRY_RUN:
        return 0
    shell = _shell_needed(cmd)
    command_input = _format_cmd(cmd, shell)
    try:
        return subprocess.run(command_input, cwd=cwd, shell=shell).returncode
    except OSError as e:
        print_error(f"Could not run {cmd[0]}: {e}")
        return 127


def parse_version(text):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    if not m:
        return None
    return tuple(int(g) if g else 0 for g in m.groups())


def fmt(v):
    return ".".join(str(x) for x in v)


def prepend_path(*dirs):
    current = os.environ.get("PATH", "").split(os.pathsep)
    seen = {os.path.normcase(os.path.normpath(p)) for p in current if p}
    add = [
        d for d in dirs
        if d and os.path.isdir(d) and os.path.normcase(os.path.normpath(d)) not in seen
    ]
    if add:
        os.environ["PATH"] = os.pathsep.join(add + current)


def refresh_windows_path():
    """Pick up PATH changes made by installers that ran during this script."""
    if not IS_WIN:
        return
    try:
        import winreg
        parts = []
        for hive, sub in (
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            (winreg.HKEY_CURRENT_USER, "Environment"),
        ):
            try:
                with winreg.OpenKey(hive, sub) as key:
                    value, _ = winreg.QueryValueEx(key, "Path")
                    parts += os.path.expandvars(value).split(";")
            except OSError:
                pass
        prepend_path(*[p for p in parts if p])
    except Exception:
        pass


def discover_paths():
    """Make sure tools installed in standard-but-not-on-PATH places are found."""
    refresh_windows_path()
    cargo_home = os.environ.get("CARGO_HOME") or str(Path.home() / ".cargo")
    dirs = [os.path.join(cargo_home, "bin"), str(Path.home() / ".volta" / "bin")]
    node_dir = TOOLS_DIR / "node"
    dirs.append(str(node_dir if IS_WIN else node_dir / "bin"))
    if IS_WIN:
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        dirs += [
            os.path.expandvars(r"%ProgramFiles%\nodejs"),
            os.path.expandvars(r"%ProgramFiles(x86)%\nodejs"),
            os.path.expandvars(r"%LOCALAPPDATA%\Programs\nodejs"),
            os.path.expandvars(r"%LOCALAPPDATA%\Programs\node"),
            os.path.expandvars(r"%APPDATA%\npm"),
            os.path.join(local_appdata, "Microsoft", "WindowsApps") if local_appdata else "",
        ]
    elif IS_MAC:
        dirs += ["/opt/homebrew/bin", "/usr/local/bin"]
    prepend_path(*dirs)


def download(url, name):
    dest = Path(tempfile.mkdtemp(prefix="hermes-setup-")) / name
    print_step(f"Downloading {url}")
    if DRY_RUN:
        return str(dest)
    req = urllib.request.Request(url, headers={"User-Agent": "hermes-setup"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)
    return str(dest)


def confirm(prompt, assume_yes):
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print_error("Non-interactive session: re-run with --yes to allow installs.")
        return False
    try:
        return input(f"{prompt} [Y/n] ").strip().lower() in ("", "y", "yes")
    except EOFError:
        return False


# --------------------------------------------------------------------------- #
# Node.js
# --------------------------------------------------------------------------- #
def required_node(ui_dir):
    try:
        pkg_json = ui_dir / "package.json"
        if pkg_json.exists():
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            v = parse_version(data.get("engines", {}).get("node", ""))
            if v and v > MIN_NODE:
                return v
    except Exception:
        pass
    return MIN_NODE


def node_status(min_node):
    node, npm = shutil.which("node"), shutil.which("npm")
    if not node or not npm:
        return node, npm, "not installed", None
    rc, out, _ = query([node, "--version"])
    v = parse_version(out)
    if rc != 0 or v is None:
        return node, npm, "installed but not runnable", None
    if v < min_node:
        return node, npm, f"too old ({out.strip()})", v
    return node, npm, "ok", v


def install_node_portable():
    """User-level Node LTS from nodejs.org (no admin / package manager needed)."""
    plat = {"win32": "win", "darwin": "darwin"}.get(sys.platform, "linux")
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "x64"
    ext = "zip" if IS_WIN else "tar.gz"
    if DRY_RUN:
        print_step(f"(dry-run) would download latest Node LTS ({plat}-{arch}) into {TOOLS_DIR / 'node'}")
        return True
    with urllib.request.urlopen("https://nodejs.org/dist/index.json", timeout=60) as r:
        index = json.load(r)
    version = next(e["version"] for e in index if e.get("lts"))
    fname = f"node-{version}-{plat}-{arch}.{ext}"
    archive = download(f"https://nodejs.org/dist/{version}/{fname}", fname)

    # Verify checksum
    with urllib.request.urlopen(f"https://nodejs.org/dist/{version}/SHASUMS256.txt", timeout=60) as r:
        sums = r.read().decode()
    expected = next((l.split()[0] for l in sums.splitlines() if l.endswith(fname)), None)
    h = hashlib.sha256()
    with open(archive, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if expected and h.hexdigest() != expected:
        raise RuntimeError("Node.js download failed checksum verification")

    out_dir = Path(tempfile.mkdtemp(prefix="hermes-node-"))
    if IS_WIN:
        with zipfile.ZipFile(archive) as z:
            z.extractall(out_dir)
    else:
        with tarfile.open(archive, "r:gz") as t:
            if hasattr(tarfile, "data_filter"):
                t.extractall(out_dir, filter="data")
            else:
                t.extractall(out_dir)
    top = next(out_dir.iterdir())
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(TOOLS_DIR / "node", ignore_errors=True)
    shutil.move(str(top), str(TOOLS_DIR / "node"))
    print_success(f"Installed Node {version} to {TOOLS_DIR / 'node'}")
    return True


def winget_install(pkg_id, override=None):
    winget = shutil.which("winget") or "winget"
    cmd = [winget, "install", "--id", pkg_id, "-e",
           "--accept-package-agreements", "--accept-source-agreements"]
    if override:
        cmd += ["--force", "--override", override]
    else:
        cmd += ["--silent"]
    return run(cmd)


def install_node():
    if IS_WIN and shutil.which("winget"):
        winget_install("OpenJS.NodeJS.LTS")
        discover_paths()
        if shutil.which("node"):
            return True
    if IS_MAC and shutil.which("brew"):
        if run(["brew", "install", "node"]) == 0:
            return True
    return install_node_portable()


# --------------------------------------------------------------------------- #
# Rust
# --------------------------------------------------------------------------- #
def rust_status(cwd):
    cargo, rustc = shutil.which("cargo"), shutil.which("rustc")
    if not cargo or not rustc:
        return "not installed", None, None
    rc, out, err = query([rustc, "-vV"], cwd=cwd)
    if rc != 0:
        msg = (err or out).lower()
        if "no default" in msg:
            return "no default toolchain configured", None, None
        return "installed but not runnable", None, None
    m = re.search(r"release:\s*(\d+)\.(\d+)(?:\.(\d+))?", out)
    if not m:
        return "version could not be parsed", None, None
    v = tuple(int(g) if g else 0 for g in m.groups())
    host = re.search(r"host:\s*(\S+)", out)
    host = host.group(1) if host else "unknown"
    if v < MIN_RUST:
        return f"too old ({fmt(v)})", v, host
    return "ok", v, host


def install_rust():
    rustup = shutil.which("rustup")
    if rustup:
        run([rustup, "default", "stable"])
        return run([rustup, "update", "stable"]) == 0
    if IS_WIN:
        arch = "aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64"
        exe = download(f"https://static.rust-lang.org/rustup/dist/{arch}-pc-windows-msvc/rustup-init.exe",
                       "rustup-init.exe")
        return run([exe, "-y", "--default-toolchain", "stable"]) == 0
    script = download("https://sh.rustup.rs", "rustup-init.sh")
    return run(["sh", script, "-y", "--default-toolchain", "stable"]) == 0


# --------------------------------------------------------------------------- #
# Windows native prerequisites
# --------------------------------------------------------------------------- #
def vs_build_tools():
    vswhere = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                           "Microsoft Visual Studio", "Installer", "vswhere.exe")
    if os.path.exists(vswhere):
        rc, out, _ = query([vswhere, "-latest", "-products", "*", "-requires",
                             "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                             "-property", "displayName"])
        if rc == 0 and out.strip():
            return out.strip().splitlines()[0]
    # NOTE: `link.exe` on PATH is NOT a valid signal - Git for Windows ships a
    # GNU `link.exe` that would give a false positive. Only trust `cl.exe`.
    if shutil.which("cl"):
        return "cl.exe on PATH"
    return None


def install_vs_build_tools():
    if not shutil.which("winget"):
        print_error("winget not found. Install the 'Desktop development with C++' workload from "
                    "https://visualstudio.microsoft.com/visual-cpp-build-tools/ then re-run.")
        return False
    print_warning("Installing Visual Studio Build Tools (several GB, needs admin - accept the UAC prompt).")
    winget_install(
        "Microsoft.VisualStudio.2022.BuildTools",
        override="--wait --passive --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended",
    )
    return vs_build_tools() is not None


def webview2_version():
    if not IS_WIN:
        return None
    try:
        import winreg
        guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        for hive, sub in (
            (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{guid}"),
            (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}"),
            (winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\EdgeUpdate\Clients\{guid}"),
        ):
            try:
                with winreg.OpenKey(hive, sub) as key:
                    pv, _ = winreg.QueryValueEx(key, "pv")
                    if pv and pv != "0.0.0.0":
                        return pv
            except OSError:
                continue
    except Exception:
        pass
    return None


def install_webview2():
    if shutil.which("winget"):
        winget_install("Microsoft.EdgeWebView2Runtime")
    else:
        print_error("winget not found. Install WebView2 from "
                    "https://developer.microsoft.com/microsoft-edge/webview2/")
    return webview2_version() is not None


# --------------------------------------------------------------------------- #
# Linux native prerequisites (Tauri 2)
# --------------------------------------------------------------------------- #
LINUX_PACKAGES = {
    "apt": ["build-essential", "curl", "wget", "file", "pkg-config", "libwebkit2gtk-4.1-dev",
            "libxdo-dev", "libssl-dev", "libayatana-appindicator3-dev", "librsvg2-dev"],
    "dnf": ["gcc", "gcc-c++", "make", "curl", "wget", "file", "pkgconf-pkg-config",
            "webkit2gtk4.1-devel", "openssl-devel", "libappindicator-gtk3-devel",
            "librsvg2-devel", "libxdo-devel"],
    "pacman": ["base-devel", "curl", "wget", "file", "webkit2gtk-4.1", "openssl",
               "appmenu-gtk-module", "libappindicator-gtk3", "librsvg", "xdotool"],
}


def linux_manager():
    for exe, key in (("apt-get", "apt"), ("dnf", "dnf"), ("pacman", "pacman")):
        if shutil.which(exe):
            return key
    return None


def linux_missing():
    missing = []
    if not (shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")):
        missing.append("C compiler")
    if not shutil.which("pkg-config"):
        return missing + ["pkg-config"]
    for lib in ("webkit2gtk-4.1", "openssl", "librsvg-2.0"):
        if query(["pkg-config", "--exists", lib])[0] != 0:
            missing.append(lib)
    return missing


def install_linux_packages():
    mgr = linux_manager()
    if not mgr:
        print_error("Unsupported distro for auto-install. See "
                    "https://v2.tauri.app/start/prerequisites/#linux for the package list.")
        return False
    pkgs = LINUX_PACKAGES[mgr]
    if mgr == "apt":
        run(["apt-get", "update"], sudo=True)
        return run(["apt-get", "install", "-y", *pkgs], sudo=True) == 0
    if mgr == "dnf":
        return run(["dnf", "install", "-y", *pkgs], sudo=True) == 0
    return run(["pacman", "-S", "--needed", "--noconfirm", *pkgs], sudo=True) == 0


# --------------------------------------------------------------------------- #
# macOS native prerequisites
# --------------------------------------------------------------------------- #
def xcode_clt_installed():
    return query(["xcode-select", "-p"])[0] == 0


def install_xcode_clt():
    run(["xcode-select", "--install"])
    if DRY_RUN:
        return True
    print_warning("A macOS dialog should have opened - click Install. I'll continue when it finishes.")
    deadline = time.time() + 30 * 60
    while time.time() < deadline:
        if xcode_clt_installed():
            return True
        time.sleep(10)
    return False


def configure_openssl_mac():
    """Locate Homebrew OpenSSL and export the env vars Sequoia/openssl-sys need."""
    candidates = []
    brew = shutil.which("brew")
    if brew:
        for formula in ("openssl@3", "openssl"):
            rc, out, _ = query([brew, "--prefix", formula])
            if rc == 0 and out.strip():
                candidates.append(out.strip())
    candidates += ["/opt/homebrew/opt/openssl@3", "/usr/local/opt/openssl@3",
                   "/opt/homebrew/opt/openssl", "/usr/local/opt/openssl"]
    for c in candidates:
        if os.path.isdir(c):
            os.environ["OPENSSL_DIR"] = c
            os.environ["OPENSSL_ROOT_DIR"] = c
            os.environ["OPENSSL_INCLUDE_DIR"] = os.path.join(c, "include")
            os.environ["OPENSSL_LIB_DIR"] = os.path.join(c, "lib")
            pc = os.path.join(c, "lib", "pkgconfig")
            if os.path.isdir(pc):
                prev = os.environ.get("PKG_CONFIG_PATH", "")
                if pc not in prev.split(":"):
                    os.environ["PKG_CONFIG_PATH"] = f"{pc}:{prev}" if prev else pc
            return c
    return None


def install_openssl_mac():
    brew = shutil.which("brew")
    if not brew:
        print_error("Homebrew not found. Install it from https://brew.sh then re-run.")
        return False
    run([brew, "install", "openssl@3", "pkg-config"])
    return configure_openssl_mac() is not None


# --------------------------------------------------------------------------- #
# Project structure & patch crate self-healing
# --------------------------------------------------------------------------- #
CRITICAL_DIRS = ["pgp-ui", "aura", "patches", "data"]
CRITICAL_FILES = [
    os.path.join("aura", "Cargo.toml"),
    os.path.join("aura", "src", "lib.rs"),
    os.path.join("aura", "src", "mesh_engine.rs"),
    os.path.join("pgp-ui", "package.json"),
    os.path.join("pgp-ui", "vite.config.js"),
    os.path.join("pgp-ui", "src-tauri", "tauri.conf.json"),
    os.path.join("pgp-ui", "src-tauri", "Cargo.toml"),
    os.path.join("pgp-ui", "src-tauri", "src", "lib.rs"),
]
PATCH_CRATES = ["tor-dirclient", "tor-guardmgr", "tor-dirmgr", "tor-netdoc"]


def heal_patch_crates(root):
    """Ensure all patch crates have a README.md to prevent cargo doc / include_str compile failures."""
    patches_dir = root / "patches"
    if not patches_dir.exists():
        return
    for c in PATCH_CRATES:
        c_dir = patches_dir / c
        if c_dir.is_dir() and (c_dir / "Cargo.toml").exists():
            readme = c_dir / "README.md"
            if not readme.exists():
                try:
                    readme.write_text(f"# {c}\n\nPatched Tor crate for Hermes privacy engine.\n", encoding="utf-8")
                except Exception:
                    pass


def project_missing(root):
    missing = [d for d in CRITICAL_DIRS if not (root / d).is_dir()]
    missing += [f for f in CRITICAL_FILES if not (root / f).exists()]
    missing += [os.path.join("patches", c, "Cargo.toml") for c in PATCH_CRATES
                if not (root / "patches" / c / "Cargo.toml").exists()]
    return missing


def ensure_project(root, check_only):
    (root / "data").mkdir(exist_ok=True)
    heal_patch_crates(root)
    # Self-heal GeoIP from system or Homebrew tor if available
    for gf_name in ("geoip", "geoip6"):
        target = root / "data" / gf_name
        if not target.exists():
            candidates = [
                Path("/opt/homebrew/opt/tor/share/tor") / gf_name,
                Path("/usr/local/opt/tor/share/tor") / gf_name,
                Path("/usr/share/tor") / gf_name,
            ]
            brew = shutil.which("brew")
            if brew:
                rc, out, _ = query([brew, "--prefix", "tor"])
                if rc == 0 and out.strip():
                    candidates.insert(0, Path(out.strip()) / "share" / "tor" / gf_name)
            for c in candidates:
                if c.exists():
                    try:
                        shutil.copy2(c, target)
                        break
                    except Exception:
                        pass
    missing = project_missing(root)
    if missing and (root / ".gitmodules").exists() and not check_only:
        if shutil.which("git"):
            print_step("Required files are missing - fetching git submodules...")
            run(["git", "submodule", "update", "--init", "--recursive"], cwd=root)
            heal_patch_crates(root)
            missing = project_missing(root)
        else:
            print_error("git is required to fetch submodules. Install it from https://git-scm.com/")
    if missing:
        print_error("Project is incomplete. Missing:")
        for m in missing:
            print(f"    - {m}")
        print("    Make sure you cloned with `git clone --recurse-submodules` "
              "and that you are running this script from the repo root.")
        sys.exit(1)
    print_success(f"Project structure OK ({len(PATCH_CRATES)} Tor patch crates present).")

    for gf in (root / "data" / "geoip", root / "data" / "geoip6"):
        if gf.exists():
            print_success(f"Found GeoIP database: {gf.relative_to(root)}")
        else:
            print_warning(f"GeoIP database '{gf.relative_to(root)}' not found. Tor relay country lookup may be unavailable.")


def sidecar_path(root, host):
    ext = ".exe" if IS_WIN else ""
    if not host or host == "unknown":
        if IS_WIN:
            host = "x86_64-pc-windows-msvc"
        elif IS_MAC:
            host = "aarch64-apple-darwin" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64-apple-darwin"
        else:
            host = "x86_64-unknown-linux-gnu"
    return root / "pgp-ui" / "src-tauri" / "binaries" / f"lyrebird-{host}{ext}"


def fetch_sidecars(root, node, force=False):
    if not node:
        print_warning("Node.js is not available; skipping sidecar fetch.")
        return False
    ui = root / "pgp-ui"
    script = ui / "scripts" / "fetch-sidecars.mjs"
    if not script.exists():
        return False
    cmd = [node, str(script)] + ([] if force else ["--allow-missing"])
    print_step("Fetching Tor pluggable-transport sidecar (lyrebird)...")
    if run(cmd, cwd=ui) != 0:
        print_warning("Sidecar fetch failed. Bridges (obfs4/Snowflake/Webtunnel) won't work until you run "
                      "`npm run sidecars` in pgp-ui with access to dist.torproject.org.")
        return False
    return True


# --------------------------------------------------------------------------- #
# Dependencies & launch
# --------------------------------------------------------------------------- #
def deps_up_to_date(ui):
    marker = ui / "node_modules" / ".package-lock.json"
    if not marker.exists():
        return False
    stamp = marker.stat().st_mtime
    for name in ("package.json", "package-lock.json"):
        p = ui / name
        if p.exists() and p.stat().st_mtime > stamp:
            return False
    return True


def install_dependencies(ui, npm, skip):
    if skip:
        print_step("Skipping npm install (--skip-install).")
        return
    if not npm:
        die("npm is not available to install frontend dependencies.")
    if deps_up_to_date(ui):
        print_success("Frontend packages already up to date.")
        return
    print_step("Installing frontend packages (npm install)...")
    if run([npm, "install", "--no-audit", "--no-fund"], cwd=ui) != 0:
        die("`npm install` failed. Check your network connection / npm config.")
    marker = ui / "node_modules" / ".package-lock.json"
    if marker.exists() and not DRY_RUN:
        try:
            os.utime(marker, None)
        except OSError:
            pass
    print_success("Frontend packages are ready.")


def launch_tauri(ui, npm):
    print_header("Launching Hermes / Aura Privacy Engine")
    print(colorize("Note:", "1;33") + " The first compile of the Tor engine and crypto stack can take several minutes.")
    print("Later launches start in seconds.")
    print(colorize("Press Ctrl+C to stop.\n", "1;36"))
    if DRY_RUN:
        print_step("(dry-run) would run: npm run tauri dev")
        return
    if not npm:
        die("npm is not available to start Tauri.")
    cmd = [npm, "run", "tauri", "dev"]
    shell = _shell_needed(cmd)
    command_input = _format_cmd(cmd, shell)
    try:
        rc = subprocess.run(command_input, cwd=ui, shell=shell).returncode
    except KeyboardInterrupt:
        print_success("\nHermes shut down.")
        return
    if rc != 0:
        die(f"Tauri dev exited with code {rc}.", rc)


# --------------------------------------------------------------------------- #
# Environment inspection
# --------------------------------------------------------------------------- #
def inspect_environment(root, min_node, state):
    """Print status for every prerequisite; return [(label, fix_fn, detail)] for what's missing."""
    needs = []

    print_step("Native build prerequisites")
    if IS_WIN:
        vs = vs_build_tools()
        if vs:
            print_success(f"Visual Studio C++ Build Tools: {vs}")
        else:
            needs.append(("Visual Studio C++ Build Tools", install_vs_build_tools,
                          "needed by Rust to link on Windows (large download, UAC prompt)"))
        wv = webview2_version()
        if wv:
            print_success(f"WebView2 runtime {wv}")
        else:
            needs.append(("WebView2 runtime", install_webview2, "needed to display the app window"))
        state["has_msvc"] = bool(vs)
    elif IS_LINUX:
        missing = linux_missing()
        if missing:
            needs.append(("Linux system libraries (Tauri/WebKitGTK)", install_linux_packages,
                          "missing: " + ", ".join(missing)))
        else:
            print_success("Compiler, pkg-config, WebKitGTK 4.1, OpenSSL and librsvg found.")
    elif IS_MAC:
        if xcode_clt_installed():
            print_success("Xcode Command Line Tools detected.")
        else:
            needs.append(("Xcode Command Line Tools", install_xcode_clt, "not installed"))
        prefix = configure_openssl_mac()
        if prefix:
            print_success(f"OpenSSL configured: {prefix}")
        elif shutil.which("brew"):
            needs.append(("OpenSSL + pkg-config (Homebrew)", install_openssl_mac,
                          "needed by Sequoia OpenPGP"))
        else:
            print_warning("OpenSSL not found and Homebrew isn't installed. Install Homebrew from "
                          "https://brew.sh, then re-run so I can set up OpenSSL.")

    print_step("Node.js")
    node, npm, status, v = node_status(min_node)
    if status == "ok":
        print_success(f"Node {fmt(v)} at {node}")
    else:
        needs.append((f"Node.js >= {fmt(min_node)}", install_node, status))
    state.update(node=node, npm=npm)

    print_step("Rust")
    status, v, host = rust_status(root)
    if status == "ok":
        print_success(f"Rust {fmt(v)} ({host})")
    else:
        needs.append((f"Rust >= {fmt(MIN_RUST)}", install_rust, status))
    state["host"] = host
    return needs


def fix_windows_gnu_toolchain(root, state):
    host = state.get("host") or ""
    if IS_WIN and "gnu" in host:
        if state.get("has_msvc"):
            print_warning(f"Rust is using the GNU toolchain ({host}); Tauri 2 needs MSVC. Switching...")
            run(["rustup", "default", "stable-x86_64-pc-windows-msvc"])
            _, _, state["host"] = rust_status(root)
        else:
            print_warning(f"GNU Rust toolchain ({host}) detected but MSVC isn't installed; "
                          "builds may fail to link.")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
HELP = """
Usage: python setup.py [OPTIONS]

By default: detect -> install anything missing -> npm install -> fetch sidecar -> launch.

Options:
  -y, --yes           Don't ask before installing missing tools.
  --check-only        Report what's missing; change nothing, launch nothing (exit 1 if anything's missing).
  --no-auto-install   Never install system tools; just report and stop.
  --no-launch         Set everything up but don't start the dev server.
  --skip-install      Skip `npm install`.
  --fetch-sidecars    Force re-download of the Tor pluggable-transport sidecar (lyrebird).
  --dry-run           Print every command that would run without running it.
  -h, --help          Show this message.
"""
KNOWN_FLAGS = {"-y", "--yes", "--check-only", "--no-auto-install", "--no-launch",
               "--skip-install", "--fetch-sidecars", "--dry-run", "-h", "--help"}


def main():
    global DRY_RUN
    args = set(sys.argv[1:])
    if args & {"-h", "--help"}:
        print(HELP)
        return
    unknown = args - KNOWN_FLAGS
    if unknown:
        die(f"Unknown option(s): {' '.join(sorted(unknown))}. Use --help.")

    DRY_RUN = "--dry-run" in args
    assume_yes = bool(args & {"-y", "--yes"})
    check_only = "--check-only" in args

    print(colorize("===================================================", "1;32"))
    print(colorize("  Hermes / Aura Privacy Engine - Project Setup     ", "1;32"))
    print(colorize("===================================================", "1;32"))

    root = Path(__file__).resolve().parent
    ui = root / "pgp-ui"
    min_node = required_node(ui)
    state = {}

    discover_paths()

    print_header("1. Inspecting environment")
    needs = inspect_environment(root, min_node, state)

    if needs:
        print_header("Missing or outdated")
        for label, _, detail in needs:
            print(f"  - {label}: {detail}")

        if check_only or "--no-auto-install" in args:
            print_error("Install the items above (or re-run without --check-only / --no-auto-install).")
            sys.exit(1)
        if not confirm("\nInstall these now?", assume_yes or DRY_RUN):
            sys.exit(1)

        print_header("2. Installing")
        for label, fix, _ in needs:
            print_step(f"Setting up {label}...")
            try:
                fix()
            except Exception as e:  # keep going; the re-check below is the source of truth
                print_error(f"{label}: {e}")
            discover_paths()

        if DRY_RUN:
            print_success("Dry run finished - nothing was installed.")
            return

        print_header("3. Re-checking")
        needs = inspect_environment(root, min_node, state)
        if needs:
            print_error("Still not satisfied after installing:")
            for label, _, detail in needs:
                print(f"  - {label}: {detail}")
            print("    If an installer just finished, open a NEW terminal and run this script again "
                  "(PATH changes sometimes need a fresh shell).")
            sys.exit(1)

    fix_windows_gnu_toolchain(root, state)

    print_header("Project files")
    ensure_project(root, check_only)

    sidecar = sidecar_path(root, state.get("host"))
    if sidecar.exists():
        print_success(f"Pluggable-transport sidecar present: {sidecar.name}")
    else:
        print_warning(f"Sidecar missing: {sidecar.name} (needed for Tor bridges and by the Tauri build)")

    if check_only:
        print_header("Check Complete")
        print_success("Everything is in order.")
        return

    print_header("Frontend dependencies")
    npm_bin = state.get("npm") or shutil.which("npm")
    install_dependencies(ui, npm_bin, skip="--skip-install" in args)

    if "--fetch-sidecars" in args or not sidecar.exists():
        node_bin = state.get("node") or shutil.which("node")
        fetch_sidecars(root, node_bin, force="--fetch-sidecars" in args)

    if str(TOOLS_DIR) in (state.get("node") or ""):
        print_warning(f"Node was installed to {TOOLS_DIR / 'node'}. Running this script again always finds it; "
                      "add it to your PATH to use npm directly.")

    if "--no-launch" in args:
        print_header("Setup Complete")
        print_success("Ready. Start the app any time with `npm run tauri dev` inside pgp-ui.")
        return

    launch_tauri(ui, npm_bin)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print_error("\nInterrupted.")
        sys.exit(130)
