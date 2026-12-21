#!/bin/sh
set -e

getent group fencepost >/dev/null 2>&1 || groupadd --system fencepost
install -d -m 0700 -o root -g root /var/lib/fencepost
install -d -m 0755 -o root -g fencepost /run/fencepost 2>/dev/null || true

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi

cat <<'EOF'
Fencepost installed.
  1. Start the daemon:   sudo systemctl enable --now fencepostd
  2. Enroll this device: fencepost join <invite-link>
  (The daemon creates the IPC socket at /run/fencepost/fencepostd.sock.)
EOF
