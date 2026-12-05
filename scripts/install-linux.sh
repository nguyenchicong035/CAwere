#!/usr/bin/env bash
set -euo pipefail

# Install CAwere CLI + Desktop GUI on Linux (supports both prebuilt release archives and source builds)
PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
APP_DIR="$HOME/.local/share/applications"

if [ -x "./cawere" ] && [ -x "./cawere-gui" ]; then
    echo "[1/2] Using prebuilt CAwere binaries in current directory..."
    CLI_BIN="./cawere"
    GUI_BIN="./cawere-gui"
else
    echo "[1/2] Building CAwere release binaries from source..."
    cargo build --release --workspace
    CLI_BIN="target/release/cawere"
    GUI_BIN="target/release/cawere-gui"
fi

echo "[2/2] Installing binaries to $BIN_DIR and desktop entry to $APP_DIR..."
mkdir -p "$BIN_DIR" "$APP_DIR"
install -m 755 "$CLI_BIN" "$BIN_DIR/cawere"
install -m 755 "$GUI_BIN" "$BIN_DIR/cawere-gui"

cat > "$APP_DIR/cawere.desktop" <<EOF
[Desktop Entry]
Name=CAwere
Comment=QEMU/KVM Security Lab & Anti-Fingerprinting Workstation
Exec=$BIN_DIR/cawere-gui
Terminal=false
Type=Application
Categories=System;Emulator;Security;
EOF

echo "Done! Launch with 'cawere-gui' or 'cawere --help'."
