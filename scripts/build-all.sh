#!/bin/sh
# Build Fencepost binaries, Windows setup exe, Linux tar archives, and .deb/.rpm packages.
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

run_nfpm() {
  if command -v nfpm >/dev/null 2>&1; then
    nfpm "$@"
  else
    go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.43.0 "$@"
  fi
}

build_packages() {
  arch="$1"
  bindir="$2"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  pkgver="$VERSION"
  rpmver="${VERSION%%-*}"
  rpmrel="1"
  case "$VERSION" in
    *-*) rpmrel="${VERSION#*-}" ;;
  esac
  # Debian versions use ~ for pre-release separators.
  debver="$(printf '%s' "$VERSION" | sed 's/-/~/g')"

  python3 - "$ROOT" "$bindir" "$arch" "$debver" "$ROOT/packaging/nfpm/deb.yaml" "$tmp/deb.yaml" <<'PY'
import sys
root, bindir, arch, ver, src, dst = sys.argv[1:]
s = open(src).read()
s = s.replace("arch: amd64", "arch: " + arch)
s = s.replace("version: 0.1.0", "version: " + ver)
s = s.replace("./bin/", bindir.rstrip("/") + "/")
s = s.replace("./packaging/", root.rstrip("/") + "/packaging/")
open(dst, "w").write(s)
PY
  run_nfpm package --config "$tmp/deb.yaml" --target "$OUT/fencepost_linux_${arch}.deb"

  python3 - "$ROOT" "$bindir" "$arch" "$rpmver" "$rpmrel" "$ROOT/packaging/nfpm/rpm.yaml" "$tmp/rpm.yaml" <<'PY'
import sys
root, bindir, arch, ver, rel, src, dst = sys.argv[1:]
s = open(src).read()
s = s.replace("arch: amd64", "arch: " + arch)
s = s.replace("version: 0.1.0", "version: " + ver)
s = s.replace("release: 1", "release: " + rel)
s = s.replace("./bin/", bindir.rstrip("/") + "/")
s = s.replace("./packaging/", root.rstrip("/") + "/packaging/")
open(dst, "w").write(s)
PY
  run_nfpm package --config "$tmp/rpm.yaml" --target "$OUT/fencepost-linux-${arch}.rpm"
}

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
    cmd_ldflags="$LDFLAGS"
    if [ "$os" = "windows" ] && [ "$cmd" = "fencepost-tray" ]; then
      cmd_ldflags="$LDFLAGS -H=windowsgui"
    fi
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$cmd_ldflags" \
      -o "$dir/$cmd$ext" "./cmd/$cmd"
  done
  if [ "$os" = "windows" ]; then
    echo "building fencepost-setup for windows/$arch"
    CGO_ENABLED=0 GOOS=windows GOARCH="$arch" go build -trimpath -ldflags "$LDFLAGS" \
      -o "$dir/fencepost-setup.exe" ./cmd/fencepost-setup
    if [ "$arch" = "amd64" ]; then
      cp "$dir/fencepost-setup.exe" "$OUT/fencepost-setup.exe"
    else
      cp "$dir/fencepost-setup.exe" "$OUT/fencepost-setup-${arch}.exe"
    fi
  fi
  if [ "$os" = "linux" ]; then
    cp packaging/scripts/fencepost-setup.sh "$dir/fencepost-setup.sh"
    chmod +x "$dir/fencepost-setup.sh"
    cp packaging/systemd/fencepostd.service "$dir/fencepostd.service"
    build_packages "$arch" "$dir"
  fi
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

cp packaging/scripts/fencepost-setup.sh "$OUT/fencepost-setup.sh"
chmod +x "$OUT/fencepost-setup.sh"
cp packaging/scripts/install.sh "$OUT/install.sh"
cp packaging/scripts/install.ps1 "$OUT/install.ps1"
(
  cd "$OUT"
  for f in *.tar.gz *.zip *.deb *.rpm fencepost-setup.exe fencepost-setup-arm64.exe fencepost-setup.sh install.sh install.ps1; do
    [ -f "$f" ] && sha256sum "$f"
  done > SHA256SUMS
)
echo "Artifacts written to $OUT"
ls -la "$OUT"
