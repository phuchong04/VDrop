#!/usr/bin/env sh
set -eu

REPO="phuchong04/VDrop"
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    ASSET="vdrop-linux-x64"
    ;;
  Darwin)
    ASSET="vdrop-macos-arm64"
    ;;
  *)
    echo "Unsupported OS: $OS (download manually from https://github.com/$REPO/releases/latest)" >&2
    exit 1
    ;;
esac

if [ "$OS" = "Linux" ] && [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "amd64" ]; then
  echo "Prebuilt Linux binary is x64 (detected $ARCH). Build from source with Node.js >=20: npm install && npm run build:sea" >&2
  exit 1
fi

INSTALL_DIR="${VDROP_INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$INSTALL_DIR"
TARGET="$INSTALL_DIR/vdrop"
URL="https://github.com/$REPO/releases/latest/download/$ASSET"

echo "Downloading VDrop ($ASSET)..."
curl -fsSL "$URL" -o "$TARGET"
chmod +x "$TARGET"

echo "Installed VDrop to: $TARGET"
case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo "Add $INSTALL_DIR to your PATH, e.g.:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac
echo "Run: vdrop --help"
