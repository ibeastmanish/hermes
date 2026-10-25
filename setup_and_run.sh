#!/bin/bash

# Ensure working directory is always the script directory
cd "$(dirname "$0")"

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${GREEN}===================================================${NC}"
echo -e "${GREEN}  Hermes / Aura Privacy Engine - Launcher ${NC}"
echo -e "${GREEN}===================================================${NC}"
echo ""

if ! command -v python3 &> /dev/null
then
    echo -e "${RED}[ERROR] Python 3 is not installed or not in PATH.${NC}"
    exit 1
fi

# On macOS, export Homebrew OpenSSL paths if present for Sequoia OpenPGP
if [[ "$OSTYPE" == "darwin"* ]]; then
    if command -v brew &> /dev/null; then
        OPENSSL_DIR="$(brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null)"
        if [ -n "$OPENSSL_DIR" ] && [ -d "$OPENSSL_DIR" ]; then
            export OPENSSL_ROOT_DIR="$OPENSSL_DIR"
            export PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
        fi
    fi
fi

python3 setup.py "$@"
