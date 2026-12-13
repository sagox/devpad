#!/bin/sh
# Install devpad from verified GitHub Releases with SHA-256 verification.
# Usage: curl -fsSL https://raw.githubusercontent.com/sagox/devpad/main/install.sh | sh
# Optional env vars:
#   DEVPAD_VERSION  - specific release tag (default: latest)
#   INSTALL_DIR     - install directory (default: /usr/local/bin or ~/.local/bin)

set -eu

REPO="sagox/devpad"
BIN="devpad"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
  linux|darwin) ;;
  *)
    echo "error: unsupported OS '$OS' (download binaries directly from https://github.com/$REPO/releases)" >&2
    exit 1
    ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture '$ARCH'" >&2
    exit 1
    ;;
esac

VERSION="${DEVPAD_VERSION:-}"
if [ -z "$VERSION" ]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
fi
if [ -z "$VERSION" ]; then
  echo "error: could not determine latest release version" >&2
  exit 1
fi

ARCHIVE="${BIN}_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/$REPO/releases/download/$VERSION"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

echo "Downloading $ARCHIVE ($VERSION)..."
curl -fsSL "$BASE_URL/$ARCHIVE" -o "$TMPDIR/$ARCHIVE"
curl -fsSL "$BASE_URL/sha256sums.txt" -o "$TMPDIR/sha256sums.txt"

EXPECTED="$(grep "  $ARCHIVE\$" "$TMPDIR/sha256sums.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "error: checksum entry for $ARCHIVE not found in sha256sums.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMPDIR/$ARCHIVE" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMPDIR/$ARCHIVE" | awk '{print $1}')"
else
  echo "error: neither sha256sum nor shasum found to verify checksum" >&2
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "error: SHA-256 mismatch for $ARCHIVE" >&2
  echo "  expected: $EXPECTED" >&2
  echo "  actual:   $ACTUAL" >&2
  exit 1
fi
echo "Verified SHA-256 checksum."

tar -xzf "$TMPDIR/$ARCHIVE" -C "$TMPDIR"

if [ -n "${INSTALL_DIR:-}" ]; then
  DEST="$INSTALL_DIR"
elif [ -w "/usr/local/bin" ]; then
  DEST="/usr/local/bin"
else
  DEST="$HOME/.local/bin"
fi

mkdir -p "$DEST"
install -m 0755 "$TMPDIR/$BIN" "$DEST/$BIN"

echo "Installed $BIN to $DEST/$BIN"
"$DEST/$BIN" --version
case ":$PATH:" in
  *":$DEST:"*) ;;
  *) echo "Note: add $DEST to your PATH (e.g. export PATH=\"$DEST:\$PATH\")" ;;
esac
