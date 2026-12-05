#!/usr/bin/env bash
set -euo pipefail

# Build and install CAwere CLI + Desktop GUI on Linux
PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
APP_DIR="$HOME/.local/share/applications"

echo "[1/3] Building CAwere release binaries..."
cargo build --release --workspace

echo "[2/3] Installing binaries to $BIN_DIR..."
mkdir -p "$BIN_DIR" "$APP_DIR"
install -m 755 target/release/cawere "$BIN_DIR/cawere"
install -m 755 target/release/cawere-gui "$BIN_DIR/cawere-gui"

echo "[3/3] Creating desktop launcher..."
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
