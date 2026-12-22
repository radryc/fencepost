#!/bin/sh
# Install Fencepost from a release base URL (defaults to the project releases).
set -eu

BASE_URL="${FENCEPOST_RELEASE_BASE_URL:-https://github.com/radryc/fencepost/releases/latest/download}"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
if command -v apt-get >/dev/null 2>&1; then
  curl -fsSL "$BASE_URL/fencepost_linux_${ARCH}.deb" -o "$TMP/fencepost.deb"
  sudo apt-get install -y "$TMP/fencepost.deb"
elif command -v dpkg >/dev/null 2>&1; then
  curl -fsSL "$BASE_URL/fencepost_linux_${ARCH}.deb" -o "$TMP/fencepost.deb"
  sudo dpkg -i "$TMP/fencepost.deb"
elif command -v dnf >/dev/null 2>&1; then
  curl -fsSL "$BASE_URL/fencepost-linux-${ARCH}.rpm" -o "$TMP/fencepost.rpm"
  sudo dnf install -y "$TMP/fencepost.rpm"
elif command -v yum >/dev/null 2>&1; then
  curl -fsSL "$BASE_URL/fencepost-linux-${ARCH}.rpm" -o "$TMP/fencepost.rpm"
  sudo yum install -y "$TMP/fencepost.rpm"
else
  echo "Unsupported package manager. Use fencepost-setup.sh with a .deb/.rpm or install manually." >&2
  exit 1
fi

cat <<'MSG'
Fencepost installed and service started.
Run: fencepost join '<invite-link>'
MSG
