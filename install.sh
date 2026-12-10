#!/bin/sh
# sqlhound installer: downloads the latest release binary when
# available, otherwise builds from source with Cargo.
set -eu

REPO="MikeRoss27/sqlhound"
INSTALL_DIR="${SQLHOUND_INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$INSTALL_DIR"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="x86_64" ;;
  aarch64|arm64) arch="aarch64" ;;
esac

asset="sqlhound-${os}-${arch}.tar.gz"
url="https://github.com/${REPO}/releases/latest/download/${asset}"

if curl -fsSL "$url" -o /tmp/sqlhound.tar.gz 2>/dev/null; then
  tar -xzf /tmp/sqlhound.tar.gz -C "$INSTALL_DIR" sqlhound
  chmod +x "$INSTALL_DIR/sqlhound"
  echo "sqlhound installed to $INSTALL_DIR/sqlhound"
else
  echo "No release binary for ${os}-${arch}; building from source..."
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Cargo not found. Install Rust first: https://rustup.rs" >&2
    exit 1
  fi
  cargo install --git "https://github.com/${REPO}" --root "$HOME/.local" sqlhound
  echo "sqlhound installed to $HOME/.local/bin/sqlhound"
fi

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add $INSTALL_DIR to your PATH." ;;
esac
