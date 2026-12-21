#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BRIDGE="$ROOT/gobridge"
OUT="$ROOT/app/libs/fencepost-mobile.aar"
mkdir -p "$ROOT/app/libs"
cd "$BRIDGE"
go mod tidy
gomobile bind -v -target=android/arm64,android/amd64 -androidapi=26 -javapkg=dev.strata.fencepost.mobile -o "$OUT" .
ls -lh "$OUT"
