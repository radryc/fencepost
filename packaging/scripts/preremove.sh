#!/bin/sh
set -e

if command -v systemctl >/dev/null 2>&1; then
  systemctl stop fencepostd.service >/dev/null 2>&1 || true
  systemctl disable fencepostd.service >/dev/null 2>&1 || true
fi
