#!/bin/sh
set -e

getent group fencepost >/dev/null 2>&1 || groupadd --system fencepost
install -d -m 0700 -o root -g root /var/lib/fencepost
install -d -m 0755 -o root -g fencepost /run/fencepost 2>/dev/null || true

if [ -n "${SUDO_USER:-}" ] && id "$SUDO_USER" >/dev/null 2>&1; then
  (usermod -aG fencepost "$SUDO_USER" || gpasswd -a "$SUDO_USER" fencepost) >/dev/null 2>&1 || true
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  systemctl enable --now fencepostd.service || true
fi

cat <<'MSG'
Fencepost installed.
Run: fencepost join '<invite-link>'
MSG
