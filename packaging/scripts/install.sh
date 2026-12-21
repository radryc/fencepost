#!/bin/sh
# Install Fencepost from a release base URL (defaults to the project releases).
# Set FENCEPOST_RELEASE_BASE_URL to point at an internal mirror.
set -eu

BASE_URL="${FENCEPOST_RELEASE_BASE_URL:-https://github.com/radryc/fencepost/releases/latest/download}"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if command -v apt-get >/dev/null 2>&1; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "$BASE_URL/fencepost_0.1.0_linux_${ARCH}.deb" -o "$TMP/fencepost.deb"
  sudo apt-get install -y "$TMP/fencepost.deb"
elif command -v dnf >/dev/null 2>&1; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "$BASE_URL/fencepost-0.1.0-1.${ARCH}.rpm" -o "$TMP/fencepost.rpm"
  sudo dnf install -y "$TMP/fencepost.rpm"
else
  echo "Unsupported package manager. Install the release binary manually." >&2
  exit 1
fi

cat <<'EOF'
Fencepost installed.
  sudo systemctl enable --now fencepostd
  fencepost up            # or: fencepost join <invite-link>
EOF
