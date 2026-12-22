#!/bin/sh
# Interactive one-step Fencepost installer/setup for Linux (Debian/Ubuntu and Fedora/RHEL).
set -eu

INVITE=""
ASSUME_YES=0
usage() {
  cat <<'MSG'
Usage: fencepost-setup.sh [--invite "<fencepost://join?...>"] [--yes]

Installs the Fencepost package/binary, starts fencepostd, optionally enrolls
this device with an invite link, and prints status.
MSG
}

while [ $# -gt 0 ]; do
  case "$1" in
    --invite) shift; INVITE="${1:-}"; [ $# -gt 0 ] && shift || true ;;
    --invite=*) INVITE="${1#--invite=}"; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "fencepost-setup: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    echo "fencepost-setup: run as root (sudo) to install Fencepost" >&2
    exit 1
  fi
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "fencepost-setup: unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PKG_TYPE=""
if command -v apt-get >/dev/null 2>&1 || command -v dpkg >/dev/null 2>&1; then
  PKG_TYPE=deb
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 || command -v rpm >/dev/null 2>&1; then
  PKG_TYPE=rpm
fi

PKG=""
if [ "$PKG_TYPE" = "deb" ]; then
  for f in \
    "$SCRIPT_DIR/fencepost_linux_${ARCH}.deb" \
    "$SCRIPT_DIR/dist/fencepost_linux_${ARCH}.deb" \
    "$SCRIPT_DIR/../dist/fencepost_linux_${ARCH}.deb" \
    "$SCRIPT_DIR/../fencepost_linux_${ARCH}.deb"; do
    [ -f "$f" ] && PKG="$f" && break
  done
elif [ "$PKG_TYPE" = "rpm" ]; then
  for f in \
    "$SCRIPT_DIR/fencepost-linux-${ARCH}.rpm" \
    "$SCRIPT_DIR/dist/fencepost-linux-${ARCH}.rpm" \
    "$SCRIPT_DIR/../dist/fencepost-linux-${ARCH}.rpm" \
    "$SCRIPT_DIR/../fencepost-linux-${ARCH}.rpm"; do
    [ -f "$f" ] && PKG="$f" && break
  done
fi

RAW_DIR=""
if [ -x "$SCRIPT_DIR/fencepost" ] && [ -x "$SCRIPT_DIR/fencepostd" ]; then
  RAW_DIR="$SCRIPT_DIR"
elif [ -x "$SCRIPT_DIR/bin/fencepost" ] && [ -x "$SCRIPT_DIR/bin/fencepostd" ]; then
  RAW_DIR="$SCRIPT_DIR/bin"
fi

MODE=""
if [ -n "$PKG" ]; then
  MODE="pkg"
elif [ -n "$RAW_DIR" ]; then
  MODE="raw"
elif command -v fencepost >/dev/null 2>&1; then
  MODE="installed"
else
  echo "fencepost-setup: no package or binaries found next to this script." >&2
  echo "  Expected dist/fencepost_linux_${ARCH}.deb (or .rpm) or extracted binaries." >&2
  echo "  Build them first with: ./scripts/build-all.sh" >&2
  exit 1
fi

if [ "$MODE" != "installed" ]; then
  if [ "$ASSUME_YES" -ne 1 ]; then
    printf 'Install Fencepost on this machine? [Y/n]: '
    IFS= read -r ans || ans=""
    case "$ans" in n|N|no|NO) echo "Aborted."; exit 0 ;; esac
  fi
  echo "==> Installing Fencepost ($MODE)"
  if [ "$MODE" = "pkg" ]; then
    if [ "$PKG_TYPE" = "deb" ]; then
      if command -v apt-get >/dev/null 2>&1; then
        $SUDO apt-get install -y "$PKG"
      else
        $SUDO dpkg -i "$PKG" || { $SUDO apt-get -f install -y || true; }
      fi
    else
      if command -v dnf >/dev/null 2>&1; then
        $SUDO dnf install -y "$PKG"
      elif command -v yum >/dev/null 2>&1; then
        $SUDO yum install -y "$PKG"
      else
        $SUDO rpm -Uvh --replacepkgs "$PKG"
      fi
    fi
  else
    getent group fencepost >/dev/null 2>&1 || $SUDO groupadd --system fencepost
    $SUDO install -d -m 0700 -o root -g root /var/lib/fencepost
    $SUDO install -d -m 0755 -o root -g fencepost /run/fencepost 2>/dev/null || true
    $SUDO install -m 0755 "$RAW_DIR/fencepost" /usr/bin/fencepost
    $SUDO install -m 0755 "$RAW_DIR/fencepostd" /usr/sbin/fencepostd
    [ -f "$RAW_DIR/fencepost-control" ] && $SUDO install -m 0755 "$RAW_DIR/fencepost-control" /usr/bin/fencepost-control
    [ -f "$RAW_DIR/fencepost-connector" ] && $SUDO install -m 0755 "$RAW_DIR/fencepost-connector" /usr/bin/fencepost-connector
    [ -f "$RAW_DIR/fencepost-tray" ] && $SUDO install -m 0755 "$RAW_DIR/fencepost-tray" /usr/bin/fencepost-tray
    UNIT=""
    for u in "$SCRIPT_DIR/fencepostd.service" "$SCRIPT_DIR/../packaging/systemd/fencepostd.service"; do
      [ -f "$u" ] && UNIT="$u" && break
    done
    if [ -n "$UNIT" ]; then
      $SUDO install -m 0644 "$UNIT" /usr/lib/systemd/system/fencepostd.service
    fi
  fi
fi

if command -v systemctl >/dev/null 2>&1; then
  $SUDO systemctl daemon-reload 2>/dev/null || true
  $SUDO systemctl enable --now fencepostd.service 2>/dev/null || true
fi

if [ -z "$INVITE" ]; then
  printf '\nPaste your Fencepost/Strata invite link (leave blank to skip enrollment): '
  IFS= read -r INVITE || INVITE=""
fi
INVITE="$(printf '%s' "$INVITE" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"

if [ -n "$INVITE" ]; then
  echo "==> Enrolling this device"
  $SUDO fencepost join "$INVITE"
  echo
  $SUDO fencepost status || true
else
  echo
  echo "Installed. Enroll later with: sudo fencepost join '<invite-link>'"
fi
echo
echo "Done. Try: fencepost status  |  fencepost doctor  |  fencepost strata list"
