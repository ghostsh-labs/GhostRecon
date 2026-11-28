#!/usr/bin/env sh
# Build GHOST as one self-contained executable. The dashboard (HTML/JS/CSS), the
# schema and migrations 001-007 are embedded with go:embed, so the binary is the
# only file you copy.
#
#   ./build.sh            -> dist/ghost-linux-amd64   (default: Kali / Linux x86-64)
#   ./build.sh windows    -> dist/ghost-windows-amd64.exe
#   ./build.sh native     -> dist/ghost (or ghost.exe) for the machine you are on
#
# Works from Git Bash on Windows and from a normal shell on Kali.
# CGO is off, so the Linux binary is static and needs no libc match.
set -e
cd "$(dirname "$0")"
mkdir -p dist

target="${1:-linux}"
case "$target" in
  linux)   GOOS=linux   GOARCH=amd64 out=dist/ghost-linux-amd64 ;;
  windows) GOOS=windows GOARCH=amd64 out=dist/ghost-windows-amd64.exe ;;
  native)  GOOS=$(go env GOOS) GOARCH=$(go env GOARCH)
           out=dist/ghost; [ "$GOOS" = windows ] && out=dist/ghost.exe ;;
  *) echo "usage: $0 [linux|windows|native]" >&2; exit 2 ;;
esac

echo "[build] GOOS=$GOOS GOARCH=$GOARCH CGO_ENABLED=0 -> $out"
CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH go build -trimpath -ldflags "-s -w" -o "$out" ./cmd/ghost
ls -l "$out"
