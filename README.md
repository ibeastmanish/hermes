<!-- Improved compatibility of back to top link -->
<a id="readme-top"></a>

<!-- PROJECT SHIELDS -->
<div align="center">

[![Rust][Rust-shield]][Rust-url]
[![Tauri][Tauri-shield]][Tauri-url]
[![React][React-shield]][React-url]
[![Vite][Vite-shield]][Vite-url]
[![Tor][Tor-shield]][Tor-url]
[![Sequoia][Sequoia-shield]][Sequoia-url]

</div>

<!-- PROJECT LOGO -->
<br />
<div align="center">
  <a href="https://github.com/ibeastmanish/hermes">
    <img src="pgp-ui/src-tauri/icons/128x128.png" alt="Hermes Logo" width="100" height="100">
  </a>

  <h1 align="center">HERMES</h1>

  <p align="center">
    <strong>Decentralized, Peer-to-Peer Encrypted Messaging and Cryptographic Vault Powered by Tor Onion Services & Sequoia OpenPGP</strong>
    <br />
    <em>Peer to peer messages over Tor onion services. Messages never touch a central server.</em>
    <br />
    <br />
    <a href="#about-the-project"><strong>Explore Overview »</strong></a>
    &middot;
    <a href="wiki/Home.md"><strong>Aura Engine Wiki »</strong></a>
    &middot;
    <a href="#how-to-build-your-own-after-clone"><strong>Build Guide »</strong></a>
    &middot;
    <a href="#troubleshooting"><strong>Troubleshooting »</strong></a>
    &middot;
    <a href="https://github.com/ibeastmanish/hermes/issues">Report Bug</a>
  </p>
</div>

---

<!-- TABLE OF CONTENTS -->
<details open>
  <summary><strong>Table of Contents</strong></summary>
  <ol>
    <li>
      <a href="#about-the-project">About The Project</a>
      <ul>
        <li><a href="#why-hermes">Why Hermes?</a></li>
        <li><a href="#core-architectural-pillars">Core Architectural Pillars</a></li>
        <li><a href="#key-security-features">Key Security Features</a></li>
        <li><a href="#repository-structure">Repository Structure</a></li>
      </ul>
    </li>
    <li><a href="wiki/Home.md"><strong>Aura Engine Wiki & Developer Guide</strong></a></li>
    <li>
      <a href="#how-to-build-your-own-after-clone">How to Build Your Own After Clone</a>
      <ul>
        <li><a href="#system-prerequisites">System Prerequisites</a></li>
        <li><a href="#platform-specific-dependencies">Platform-Specific Dependencies</a></li>
        <li><a href="#dedicated-macos-build--setup-guide-apple-silicon--intel">Dedicated macOS Build & Setup Guide (Apple Silicon & Intel)</a></li>
        <li><a href="#option-1-one-click-automated-setup-recommended">Option 1: One-Click Automated Setup (Recommended)</a></li>
        <li><a href="#option-2-manual-step-by-step-developer-build">Option 2: Manual Step-by-Step Developer Build</a></li>
        <li><a href="#option-3-standalone-ui-playground-browser-testing">Option 3: Standalone UI Playground (Browser Testing)</a></li>
        <li><a href="#building-production-installers--binaries">Building Production Installers & Binaries</a></li>
      </ul>
    </li>
    <li><a href="#usage-guide">Usage Guide</a></li>
    <li><a href="#troubleshooting">Troubleshooting</a></li>
    <li><a href="#security-model--design-principles">Security Model & Design Principles</a></li>
    <li><a href="#roadmap">Roadmap</a></li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
    <li><a href="#acknowledgments">Acknowledgments</a></li>
  </ol>
</details>

---

<!-- ABOUT THE PROJECT -->
## About The Project

**Hermes** is an advanced, privacy-first desktop application engineered for secure, surveillance-resistant communication and cryptographic secret management in hostile and adversarial network environments.

Traditional messaging platforms—even those offering end-to-end encryption—rely on central servers to manage accounts, resolve directories, broker handshakes, route packets, and send push notifications. These central hubs create inescapable vectors for metadata harvesting, correlation attacks, phone number tracking, and government-mandated service blocking.

**Hermes eliminates central infrastructure entirely.** Every instance of Hermes embeds a full-featured Tor client (**Arti**, written natively in Rust) that hosts an authenticated v3 Onion Service (`.onion`). Peers establish direct, end-to-end encrypted Tor rendezvous circuits to exchange messages and cryptographic payloads.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Why Hermes?

* **No Accounts or Phone Numbers:** Your identity is anchored strictly in cryptographic keypairs and your unique 56-character v3 `.onion` service address.
* **No Message Servers or Relays:** Messages, files and connection requests travel peer to peer across the Tor network. The only server Hermes talks to is a small license server, reached over Tor, which receives a hardware ID, license key and app version for license checks and updates. It never sees messages, contacts or keys.
* **Fail Closed Networking:** Hermes sends no clearnet traffic of its own. If Tor consensus is unreachable or a circuit fails, no fallback connections occur.
* **Zero Cloud Storage:** Chat logs, identities, and contacts reside exclusively on your local filesystem inside an authenticated, encrypted local vault.
* **Memory & Forensic Hardening:** RAM obfuscation via random XOR pads, memory zeroization on drop, and anti-debugging protections defend against physical memory dumps.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Core Architectural Pillars

```mermaid
graph TD
    subgraph Frontend ["Desktop Frontend (pgp-ui)"]
        UI[React 19 + Vite]
        Glass[Glassmorphism 2.0 Engine]
        Playground[UI Playground & Mock IPC]
        Visualizer[Tor Circuit Visualizer & Telemetry]
    end

    subgraph DesktopShell ["Native Desktop Shell (Tauri v2)"]
        IPC[Tauri IPC Bridge / Rust Bindings]
        Sidecar[Lyrebird PT Sidecar Manager]
    end

    subgraph CoreEngine ["Aura Cryptographic & Network Core (Rust)"]
        Arti[Embedded Arti Tor Client v0.47]
        Onion[v3 Onion Service Listener & Client]
        Sequoia[Sequoia OpenPGP Engine]
        Vault[Argon2id + XChaCha20-Poly1305 Vault]
        Defense[Anti-Forensics & MaskedMemory]
    end

    subgraph Network ["Decentralized Tor Network"]
        Guard[Guard Relays / PT Bridges]
        Middle[Middle Relays]
        Rend[Tor Rendezvous Circuit]
        Peer[Peer Hermes Onion Service]
    end

    UI --> IPC
    IPC --> CoreEngine
    Sidecar --> Arti
    CoreEngine --> Guard
    Guard --> Middle
    Middle --> Rend
    Rend --> Peer
```

* **`aura` (Backend Core):** High-performance Rust library providing Arti Tor lifecycle management, hidden service publication, P2P framing, Sequoia OpenPGP integration, Argon2id key derivation, and anti-tamper defenses.
* **`pgp-ui` (Frontend Desktop App):** Modern, reactive UI built with React 19, Vite, Lucide icons, and Anime.js, packaged via Tauri v2 for minimal memory overhead and cross-platform native execution.
* **`patches/` (Vendor Patches):** Custom patches for upstream Tor crates (`tor-dirclient`, `tor-guardmgr`, `tor-dirmgr`, `tor-netdoc`) delivering adaptive consensus retry logic and resilient bridge reconnection under unstable network conditions.
* **`data/` (GeoIP Databases):** Offline MaxMind GeoIP databases enabling private Tor relay country lookups without leaking DNS or IP queries.

> [!TIP]
> **Lift-and-Drop Modularity:** The `aura` crate is completely decoupled from Tauri and the UI. You can lift `aura` out of this repository and drop it directly into your own headless daemons, CLI tools, microservices, or bots to instantly embed Tor v3 onion services and OpenPGP encryption into your system.
>
> 📖 See our comprehensive **[Aura Engine Wiki](wiki/Home.md)** and the **[Developer Integration Guide](wiki/Developer-Integration-Guide.md)** for runnable Rust recipes.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Key Security Features

* **Embedded Tor Onion Services (Arti 0.47):** Publishes ephemeral or persistent v3 hidden services (`.onion`) directly from the client without requiring an external Tor Browser or system Tor daemon.
* **Pluggable Transports Integration:** Bundles `lyrebird` sidecars to bypass state-level censorship via `obfs4`, `Snowflake`, `Webtunnel`, and `meek_lite` bridge protocols.
* **Sequoia OpenPGP Cryptography:** Native support for modern **Curve25519** (Ed25519 signatures & X25519 encryption), **RSA-4096**, and **NIST P-384** key generation, signing, and packet encryption.
* **Authenticated Encrypted Vault:** Encrypts identities, private keys, contact phonebooks, and chat journals with **Argon2id** password hashing (memory-hard, GPU-resistant) and **XChaCha20-Poly1305** authenticated symmetric encryption.
* **Anti-Forensic Defense & RAM Hardening:**
  * Sensitive byte buffers use `MaskedMemory` with random XOR bitmasks to mitigate cold-boot attacks and RAM dumping.
  * Automatic heap zeroization upon variable drop (`ZeroizeOnDrop`).
  * Process anti-debugging checks on Windows to frustrate memory attach attempts.
* **Live Network Telemetry & Circuit Visualizer:** Real-time 3-hop circuit inspector detailing relay nicknames, flags, latency, cloaked IPs, and GeoIP country resolution.
* **Disappearing Messages:** Configurable burn timers for ephemeral messaging conversations.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Repository Structure

```text
hermes/
├── aura/                     # Core Rust cryptographic & Tor mesh engine
│   ├── src/
│   │   ├── lib.rs            # Public API exports & error definitions
│   │   ├── mesh_engine.rs    # Arti Tor bootstrap, Onion listener, P2P circuits
│   │   ├── pgp_engine.rs     # Sequoia OpenPGP cryptographic primitives
│   │   ├── storage.rs        # Argon2id + XChaCha20-Poly1305 encrypted vault
│   │   └── memory_guard.rs   # Anti-debugging & XOR MaskedMemory protection
│   └── Cargo.toml            # Engine dependencies & platform crypto backends
├── pgp-ui/                   # Frontend workspace & Tauri v2 application
│   ├── src/                  # React 19 application components
│   │   ├── components/       # SecureChat, CircuitVisualizer, NodeStatusDrawer, etc.
│   │   ├── animations/       # Cipher scramble & UI animation hooks
│   │   └── App.jsx           # Root view controller and state router
│   ├── src-tauri/            # Tauri native shell & Rust desktop bridge
│   │   ├── src/lib.rs        # Tauri IPC commands & backend events
│   │   ├── binaries/         # Pluggable transport sidecar binaries (lyrebird)
│   │   └── tauri.conf.json   # Tauri build and security configuration
│   ├── scripts/              # Build utilities (fetch-sidecars.mjs)
│   └── package.json          # Node dependencies & npm scripts
├── patches/                  # Upstream Tor crate vendor patches
│   ├── tor-dirclient/        # Adaptive timeout patch for consensus downloads
│   ├── tor-guardmgr/         # Bridge retry resiliency patch
│   ├── tor-dirmgr/           # Directory manager fallback enhancements
│   └── tor-netdoc/           # Network document parsing enhancements
├── data/                     # GeoIP & GeoIPv6 database files
├── tests/
│   └── ui-playground/        # Standalone mock Tauri UI testing environment
├── setup.py                  # All-in-one environment checker, installer & runner
├── setup_and_run.bat         # One-click Windows runner
├── setup_and_run.sh          # One-click Linux/macOS runner
└── README.md                 # Project documentation
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- GETTING STARTED & HOW TO BUILD -->
## How to Build Your Own After Clone

Follow these steps to configure your environment and build Hermes from source.

### System Prerequisites

Ensure you have the following installed on your machine:

1. **Rust & Cargo** (v1.92.0 or newer):
   ```bash
   rustup update stable
   rustc --version
   ```
   > [!IMPORTANT]
   > Arti 0.47 requires **Rust 1.92.0** or newer. If you have an older version, update it with `rustup update stable`.

2. **Node.js** (v18.0.0 or newer, Node 20 LTS recommended) & **npm**:
   ```bash
   node -v
   npm -v
   ```

3. **Python 3** (v3.8 or newer):
   ```bash
   python --version   # or python3 --version
   ```
   *(Required for the automated launcher and verification script).*

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Platform-Specific Dependencies

#### Windows
* **Visual Studio 2022 C++ Build Tools**: Install the **"Desktop development with C++"** workload from the [Visual Studio Installer](https://visualstudio.microsoft.com/visual-cpp-build-tools/).
* **Default MSVC Toolchain**: Make sure Rust is set to the MSVC target:
  ```powershell
  rustup default stable-x86_64-pc-windows-msvc
  ```
* **Microsoft Edge WebView2**: Pre-installed on Windows 10 and 11. If missing, install it from [Microsoft](https://developer.microsoft.com/en-us/microsoft-edge/webview2/).

#### Linux (Debian / Ubuntu / Linux Mint)
Install the required WebKit2GTK, OpenSSL, and build tool packages:
```bash
sudo apt update
sudo apt install -y build-essential pkg-config libwebkit2gtk-4.1-dev libssl-dev libgtk-3-dev librsvg2-dev patchelf
```

#### Linux (Fedora / RHEL)
```bash
sudo dnf install -y gcc gcc-c++ openssl-devel webkit2gtk4.1-devel gtk3-devel librsvg2-devel
```

#### Linux (Arch Linux / Manjaro)
```bash
sudo pacman -S --needed base-devel webkit2gtk-4.1 openssl gtk3 librsvg
```

#### macOS (Apple Silicon & Intel)
See the full walkthrough in the [Dedicated macOS Build & Setup Guide](#dedicated-macos-build--setup-guide-apple-silicon--intel) below.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

### Dedicated macOS Build & Setup Guide (Apple Silicon & Intel)

Hermes is fully supported on macOS for both **Apple Silicon (M1 / M2 / M3 / M4, `aarch64-apple-darwin`)** and **Intel Macs (`x86_64-apple-darwin`)**. The cryptographic engine, Tor Arti integration, dock icon behavior, and pluggable transport sidecars are natively optimized for macOS.

Follow this step-by-step walkthrough to get Hermes running on your Mac:

#### Step 1: Install Xcode Command Line Tools
Open Terminal and install Apple's native compilation tools:
```bash
xcode-select --install
```

#### Step 2: Install Homebrew (if not already installed)
If you don't have Homebrew, install it:
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

#### Step 3: Install OpenSSL & pkg-config (Crucial for Sequoia OpenPGP)
> [!IMPORTANT]
> macOS does **not** ship OpenSSL development headers by default (Apple deprecated OpenSSL in favor of CommonCrypto). On Unix platforms, Sequoia OpenPGP compiles against OpenSSL. You **must** install OpenSSL 3 and `pkg-config` via Homebrew:

```bash
brew install openssl@3 pkg-config
```

#### Step 4: Configure OpenSSL Environment Variables
Add the OpenSSL paths to your `~/.zshrc` (or `~/.bash_profile`) so Cargo and the C compiler can locate the headers and libraries across both Apple Silicon (`/opt/homebrew`) and Intel (`/usr/local`):

```bash
echo 'export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"' >> ~/.zshrc
echo 'export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig:$PKG_CONFIG_PATH"' >> ~/.zshrc
source ~/.zshrc
```

*(Note: If you run `./setup_and_run.sh` or `python3 setup.py`, these OpenSSL paths are automatically discovered and configured for you).*

#### Step 5: Install Rust Toolchain & Node.js
1. Install Rust via `rustup` (Rust >= 1.92 is required by Arti 0.47):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   source "$HOME/.cargo/env"
   rustup default stable
   rustup update stable
   ```
2. Verify the correct host target is active:
   * Apple Silicon: `aarch64-apple-darwin`
   * Intel Mac: `x86_64-apple-darwin`
3. Install Node.js:
   ```bash
   brew install node
   ```

#### Step 6: Clone & Run (Automated Launcher)
```bash
git clone https://github.com/ibeastmanish/hermes.git
cd hermes
chmod +x setup_and_run.sh
./setup_and_run.sh
```

#### Step 7: Manual Developer Workflow (Alternative)
```bash
cd hermes/pgp-ui
npm install

# Downloads the pinned Lyrebird sidecar for your Mac architecture (M-series or Intel)
npm run sidecars

# Verify backend crates
cargo check --manifest-path src-tauri/Cargo.toml

# Start Hermes in development mode
npm run tauri dev
```

#### Building Standalone macOS App (`.dmg` & `.app`)
To produce a standalone macOS installer and app bundle:
```bash
cd hermes/pgp-ui
npm run tauri build
```
The output will be placed in:
```text
pgp-ui/src-tauri/target/release/bundle/dmg/Hermes_0.1.2_aarch64.dmg   # (Apple Silicon)
pgp-ui/src-tauri/target/release/bundle/dmg/Hermes_0.1.2_x64.dmg       # (Intel)
```

#### macOS Gatekeeper & Permissions Note
* **Unidentified Developer Prompt:** Since local self-builds are not signed with an Apple Developer ID certificate, macOS Gatekeeper may show a warning when opening the `.app` or `.dmg`. To run it:
  * Right-click (or Control-click) `Hermes.app` in Finder and select **Open**, then click **Open**.
  * Or clear the quarantine attribute via Terminal:
    ```bash
    xattr -cr /Applications/Hermes.app
    ```
* **Dock Click Behavior:** Clicking the Hermes icon in the macOS Dock when the window is hidden will automatically bring the application window back into focus.

---

### Option 1: One-Click Automated Setup (Recommended)

The repository includes a comprehensive, intelligent setup and diagnostic tool (`setup.py`) that checks your system requirements, compiler versions, validates vendor patch crates, installs npm packages, downloads necessary pluggable transport sidecars, and launches the app.

#### On Windows:
Double-click `setup_and_run.bat` or run:
```cmd
setup_and_run.bat
```
*(Alternatively: `python setup.py`)*

#### On Linux / macOS:
```bash
chmod +x setup_and_run.sh
./setup_and_run.sh
```
*(Alternatively: `python3 setup.py`)*

#### Advanced `setup.py` CLI Options:
You can pass custom flags to `setup.py`:
```text
python setup.py [OPTIONS]

Options:
  --check-only      Verify environment, tools, and files without installing or launching.
  --no-launch       Install dependencies and verify files without starting the dev server.
  --skip-install    Skip running `npm install` if node_modules already exists.
  --fetch-sidecars  Force fetch or update Tor pluggable transport sidecar binaries (lyrebird).
  -h, --help        Show help message and exit.
```

*Example — Verify your system without launching:*
```bash
python setup.py --check-only
```

*Example — Install dependencies and sidecars without opening the app window:*
```bash
python setup.py --no-launch
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

### Option 2: Manual Step-by-Step Developer Build

If you prefer to configure and run the stack manually:

#### 1. Clone the repository
```bash
git clone https://github.com/ibeastmanish/hermes.git
cd hermes
```

#### 2. Install frontend dependencies
Navigate to the `pgp-ui` directory and install the Node packages:
```bash
cd pgp-ui
npm install
```

#### 3. Download Pluggable Transport sidecars (`lyrebird`)
Hermes bundles `lyrebird` (from the Tor Project's Tor Expert Bundle) to power bridges:
```bash
npm run sidecars
```
> [!TIP]
> If your internet connection blocks `dist.torproject.org` or you are working offline, run:
> ```bash
> node scripts/fetch-sidecars.mjs --allow-missing
> ```
> This creates a placeholder so that development compilation succeeds without requiring active bridge binaries.

#### 4. Verify Rust backend compilation
Ensure all crates, vendor patches, and cryptography engines compile cleanly:
```bash
cargo check --manifest-path src-tauri/Cargo.toml
```

#### 5. Launch Hermes in development mode
Start the Vite development server and the Tauri native container:
```bash
npm run tauri dev
```
*(On initial launch, Rust compiles the Tor engine and cryptography stack. Subsequent launches start in seconds).*

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

### Option 3: Standalone UI Playground (Browser Testing)

For rapid frontend design, animation tweaking, and testing without spinning up Tor circuits or compiling Rust:

```bash
cd tests/ui-playground
npm install
npm run dev
```

Visit `http://localhost:5173` in your browser. The playground loads a simulated Tauri environment (`mockTauri.js`) with interactive controls to simulate Tor consensus bootstrap, message delivery, vault locking, and circuit hops.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

### Building Production Installers & Binaries

To produce standalone, distributable release binaries (installers, packages, or bundles):

```bash
cd pgp-ui
npm run tauri build
```

This compiles optimized binaries with full release optimizations and packages them into platform-native formats:

| Platform | Output Bundle Format | Location |
|---|---|---|
| **Windows** | `.exe` (NSIS Installer) / `.msi` (WiX) | `pgp-ui/src-tauri/target/release/bundle/nsis/` |
| **Linux** | `.AppImage` / `.deb` | `pgp-ui/src-tauri/target/release/bundle/appimage/` |
| **macOS** | `.dmg` / `.app` | `pgp-ui/src-tauri/target/release/bundle/dmg/` |

> [!NOTE]
> Release builds strictly require valid `lyrebird` sidecar binaries so shipped installers have working censorship circumvention bridges. Run `npm run sidecars` before running `tauri build`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- USAGE EXAMPLES -->
## Usage Guide

### 1. Master Vault Setup
* On first launch, create your master vault passphrase.
* The vault is derived using **Argon2id** and encrypted with **XChaCha20-Poly1305**.
* Use the **Auto-Lock** timer or press the panic lock button in the header at any time to immediately zeroize memory and lock the application.

### 2. Connecting to the Tor Network
* **Direct Connection:** For standard networks without censorship.
* **Built-in Bridges:** Choose `obfs4` or `Snowflake` if Tor is throttled or blocked by your ISP or firewall.
* **Custom Bridges:** Input custom bridge lines or fetch webtunnel bridges via the Tor Moat protocol.

### 3. Identity & Keyring Management
* Open the **Identity** tab to generate a new cryptographic keypair.
* Supported algorithms:
  * **Curve25519** (Ed25519 / X25519) — *Recommended: fastest speed, modern security, compact signatures.*
  * **RSA-4096** — *Legacy interoperability.*
  * **NIST P-384** — *Suite B compliance.*
* Export your public key block or share your generated 56-character v3 `.onion` address.

### 4. P2P Messaging Over Onion Circuits
* Navigate to **Secure Chat** and enter your peer's `.onion` address.
* Hermes builds an encrypted Tor rendezvous circuit directly to their hosted hidden service.
* Message contents and attachments are encrypted with OpenPGP before transmission across Tor.

### 5. Network Inspection & Telemetry
* Expand the **Node Status Drawer** at the bottom of the screen to monitor consensus bootstrap progress, active circuit hops, round-trip latency, relay flags, and GeoIP locations.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- TROUBLESHOOTING -->
## Troubleshooting

### Windows: `error: linker 'link.exe' not found`
* **Cause:** The Microsoft Visual C++ Build Tools linker is not in PATH or not installed.
* **Solution:** Install the "Desktop development with C++" workload via the [Visual Studio Installer](https://visualstudio.microsoft.com/visual-cpp-build-tools/). Ensure your default Rust toolchain is set to MSVC:
  ```powershell
  rustup default stable-x86_64-pc-windows-msvc
  ```

### Rust Version Mismatch: `Arti 0.47 requires Rust 1.92 or newer`
* **Cause:** Your installed Rust compiler version is older than 1.92.0.
* **Solution:** Update Rustup:
  ```bash
  rustup update stable
  ```

### Linux: `Package webkit2gtk-4.1 was not found in the pkg-config search path`
* **Cause:** Missing system development libraries for WebKitGTK.
* **Solution:**
  * Ubuntu / Debian: `sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev`
  * Fedora: `sudo dnf install webkit2gtk4.1-devel gtk3-devel`
  * Arch: `sudo pacman -S webkit2gtk-4.1 gtk3`

### macOS: `Could not find directory of OpenSSL installation`
* **Cause:** Sequoia OpenPGP uses OpenSSL on Unix platforms, but macOS does not ship OpenSSL C headers by default.
* **Solution:** Install OpenSSL 3 and configure your environment:
  ```bash
  brew install openssl@3 pkg-config
  export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
  export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig:$PKG_CONFIG_PATH"
  ```

### macOS: `"Hermes.app" is damaged and cannot be opened` or Unidentified Developer Warning
* **Cause:** macOS Gatekeeper blocks locally compiled or unsigned applications by default.
* **Solution:**
  * In Finder, right-click (or Control-click) `Hermes.app` and select **Open**, then click **Open** in the modal.
  * Or clear the quarantine attribute via Terminal:
    ```bash
    xattr -cr /Applications/Hermes.app
    ```

### Sidecar Download Blocked or Failed (`fetch-sidecars.mjs`)
* **Cause:** Your network or ISP is blocking downloads from `dist.torproject.org`.
* **Solution:** If building for development, run:
  ```bash
  node scripts/fetch-sidecars.mjs --allow-missing
  ```
  Or download the Tor Expert Bundle manually, extract `lyrebird`, and place it into `pgp-ui/src-tauri/binaries/lyrebird-<target-triple>[.exe]`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- SECURITY & DESIGN PRINCIPLES -->
## Security Model & Design Principles

Hermes adheres to strict security and privacy principles:

1. **No-Risk Rule:** Any feature that leaks network presence or creates metadata correlation vectors is excluded by design. Hermes implements **passive presence only** (contacts update "last seen" only upon receiving an authenticated message; no heartbeat pinging).
2. **Fail-Closed Guarantee:** If Tor bootstrapping cannot be completed or the crypto vault is locked, zero packets are dispatched. Hermes has no clearnet fallback mechanism.
3. **User-Initiated Actions Only:** No background telemetry, no automatic update checking via clearnet, and no remote asset loading.
4. **Standardized Cryptography ("Boring Crypto"):** Hermes relies solely on standardized, heavily audited primitives (Sequoia PGP, Argon2id, ChaCha20-Poly1305, Ed25519/X25519) rather than custom cryptosystems.
5. **Anti-Forensics:** All private keys and decrypted buffers in memory are wiped using zeroization routines upon release.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- ROADMAP -->
## Roadmap

- [x] Embedded Arti Tor client with live consensus validation
- [x] Pluggable Transports integration (`lyrebird` sidecars for obfs4 & Snowflake)
- [x] v3 Onion Service hosting and P2P rendezvous circuit routing
- [x] Sequoia OpenPGP integration (Curve25519 / RSA-4096 / NIST P-384)
- [x] Argon2id + XChaCha20-Poly1305 authenticated encrypted vault
- [x] Anti-forensic RAM protection (`MaskedMemory` XOR pads, `ZeroizeOnDrop`)
- [x] Glassmorphism 2.0 UI & real-time circuit telemetry visualizer
- [x] Disappearing messages burn timers
- [x] Standalone browser UI Playground test suite
- [ ] Large file streaming over encrypted chunked Tor streams
- [ ] Distributed onion group rendezvous channels
- [ ] Post-quantum hybrid handshake (ML-KEM-768 / FIPS 203)

See the [open issues](https://github.com/ibeastmanish/hermes/issues) for proposed features and known items.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- CONTRIBUTING -->
## Contributing

Contributions make the open-source community an incredible place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'feat: add AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- LICENSE -->
## License

Distributed under the terms specified in the repository. See `LICENSE` for details. *(All rights reserved until an official dual-licensing scheme is published).*

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

<!-- ACKNOWLEDGMENTS -->
## Acknowledgments

* [The Tor Project & Arti Team](https://gitlab.torproject.org/tpo/core/arti) — for pioneering private, onion-routed communication and building Arti in pure Rust.
* [Sequoia PGP](https://sequoia-pgp.org/) — for providing a modern, memory-safe OpenPGP implementation.
* [Tauri Apps](https://tauri.app/) — for enabling lightweight, secure desktop application runtimes.
* [React](https://react.dev/) & [Vite](https://vitejs.dev/) — for high-performance frontend foundations.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- MARKDOWN LINKS & IMAGES -->
[Rust-shield]: https://img.shields.io/badge/Rust-1.92+-000000?style=for-the-badge&logo=rust&logoColor=white
[Rust-url]: https://www.rust-lang.org/
[Tauri-shield]: https://img.shields.io/badge/Tauri-v2-24C8D8?style=for-the-badge&logo=tauri&logoColor=white
[Tauri-url]: https://tauri.app/
[React-shield]: https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB
[React-url]: https://react.dev/
[Vite-shield]: https://img.shields.io/badge/Vite-7-646CFF?style=for-the-badge&logo=vite&logoColor=white
[Vite-url]: https://vitejs.dev/
[Tor-shield]: https://img.shields.io/badge/Tor_Arti-0.47-7D4698?style=for-the-badge&logo=torproject&logoColor=white
[Tor-url]: https://gitlab.torproject.org/tpo/core/arti
[Sequoia-shield]: https://img.shields.io/badge/Sequoia-OpenPGP-00599C?style=for-the-badge&logoColor=white
[Sequoia-url]: https://sequoia-pgp.org/
