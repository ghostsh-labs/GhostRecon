#!/usr/bin/env sh
# Dump the GHOST database out of the ghost-pg container into one file you can carry
# to another machine. Run it on the OLD machine (Git Bash on Windows, or Linux).
#
#   ./scripts/db-dump.sh                 -> ghost-YYYYMMDD-HHMMSS.dump in the current dir
#   ./scripts/db-dump.sh path/out.dump
#
# Read-only for the database. Stop GHOST first if you want a snapshot with no
# task mid-run. The dump is written inside the container and copied out with
# `docker cp` (no shell pipe, so the binary file cannot be mangled), then its
# SHA-256 is checked on both sides.
set -e
# Git Bash on Windows rewrites /tmp/... arguments into Windows paths; stop that for
# the container paths and convert only the host-side file path ourselves.
export MSYS_NO_PATHCONV=1
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
container="${GHOST_PG_CONTAINER:-ghost-pg}"
out="${1:-ghost-$(date +%Y%m%d-%H%M%S).dump}"
tmp=/tmp/ghost-transfer.dump

docker exec "$container" pg_dump -U postgres -d ghost -Fc -f "$tmp"
docker cp "$container:$tmp" "$(hostpath "$out")"
inside=$(docker exec "$container" sha256sum "$tmp" | cut -d' ' -f1)
docker exec "$container" rm -f "$tmp"
outside=$(sha256sum "$out" | cut -d' ' -f1)
[ "$inside" = "$outside" ] || { echo "[dump] CHECKSUM MISMATCH: container=$inside file=$outside" >&2; exit 1; }
echo "[dump] $out"
echo "[dump] sha256 $outside (container and file match)"
