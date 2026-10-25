#!/bin/bash
set -e

# ===================================================
#   Hermes / Aura Privacy Engine - macOS Release Builder
#   Compiles standalone .app and .dmg bundles
# ===================================================

cd "$(dirname "$0")"

echo "==================================================="
echo "  Building Hermes Native macOS Desktop Application "
echo "==================================================="

# Export OpenSSL paths for Sequoia OpenPGP
if [[ "$OSTYPE" == "darwin"* ]]; then
    if command -v brew &> /dev/null; then
        OPENSSL_DIR="$(brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null)"
        if [ -n "$OPENSSL_DIR" ] && [ -d "$OPENSSL_DIR" ]; then
            export OPENSSL_ROOT_DIR="$OPENSSL_DIR"
            export PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
            export OPENSSL_STATIC=1
            echo "[+] Configured Static OpenSSL: $OPENSSL_ROOT_DIR"
        fi
    fi
fi

cd pgp-ui
echo "[*] Ensuring dependencies..."
npm install

echo "[*] Ensuring pluggable transport sidecars..."
node scripts/fetch-sidecars.mjs --allow-missing

echo "[*] Building frontend assets..."
npm run build

echo "[*] Compiling native macOS desktop bundle (Tauri v2)..."
npm run tauri build

echo ""
echo "==================================================="
echo "  Build Complete! "
echo "==================================================="
echo "Artifacts generated:"
echo "  - macOS App: pgp-ui/src-tauri/target/release/bundle/macos/Hermes.app"
echo "  - macOS DMG: pgp-ui/src-tauri/target/release/bundle/dmg/"
echo "==================================================="
