#!/bin/sh
# Build Fencepost binaries for every supported target platform.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

VERSION="${FENCEPOST_VERSION:-0.1.0-dev}"
COMMIT="${FENCEPOST_COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)}"
DATE="${FENCEPOST_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
OUT="${FENCEPOST_DIST_DIR:-$ROOT/dist}"

PLATFORMS="linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64"
COMMANDS="fencepost fencepostd fencepost-control fencepost-tray fencepost-connector"
LDFLAGS="-s -w -X github.com/radryc/fencepost/pkg/version.Version=$VERSION -X github.com/radryc/fencepost/pkg/version.Commit=$COMMIT -X github.com/radryc/fencepost/pkg/version.Date=$DATE"

rm -rf "$OUT"
mkdir -p "$OUT"

for plat in $PLATFORMS; do
  os="${plat%/*}"
  arch="${plat#*/}"
  name="fencepost_${VERSION}_${os}_${arch}"
  dir="$OUT/$name"
  mkdir -p "$dir"
  ext=""
  [ "$os" = "windows" ] && ext=".exe"
  for cmd in $COMMANDS; do
    echo "building $cmd for $os/$arch"
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$LDFLAGS" \
      -o "$dir/$cmd$ext" "./cmd/$cmd"
  done
  if [ "$os" = "windows" ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$OUT/$name" "$OUT/$name.zip" <<'PY'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
    for root, _, files in os.walk(src):
        for f in files:
            full = os.path.join(root, f)
            z.write(full, os.path.relpath(full, os.path.dirname(src)))
PY
  else
    tar -C "$OUT" -czf "$OUT/$name.tar.gz" "$name"
  fi
  rm -rf "$dir"
done

(cd "$OUT" && sha256sum *.tar.gz *.zip > SHA256SUMS 2>/dev/null || sha256sum *.tar.gz > SHA256SUMS)
echo "Artifacts written to $OUT"
ls -la "$OUT"
