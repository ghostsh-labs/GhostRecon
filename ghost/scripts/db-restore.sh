#!/usr/bin/env sh
# Restore a dump made by db-dump.sh into the ghost-pg container on THIS machine.
#
#   ./scripts/db-restore.sh ghost-20261126-230000.dump [expected-sha256]
#
# Do this right after `docker compose up -d` and BEFORE the first `./ghost` run
# on this machine. Restoring wipes whatever is in the target database
# (--clean --if-exists), so the script refuses if the database already holds tasks
# unless you set GHOST_RESTORE_FORCE=1.
# After the restore, start GHOST normally: it verifies migrations 001-007 against
# the restored ledger and applies nothing new.
set -e
# Git Bash on Windows rewrites /tmp/... arguments into Windows paths; stop that for
# the container paths and convert only the host-side file path ourselves.
export MSYS_NO_PATHCONV=1
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
dump="$1"
want="$2"
container="${GHOST_PG_CONTAINER:-ghost-pg}"
[ -f "$dump" ] || { echo "usage: $0 file.dump [expected-sha256]" >&2; exit 2; }

have=$(sha256sum "$dump" | cut -d' ' -f1)
if [ -n "$want" ] && [ "$want" != "$have" ]; then
  echo "[restore] sha256 mismatch: expected $want, file is $have" >&2; exit 1
fi
echo "[restore] $dump sha256 $have"

tasks=0
if [ "$(docker exec "$container" psql -U postgres -d ghost -Atc "SELECT to_regclass('public.tasks') IS NOT NULL")" = "t" ]; then
  tasks=$(docker exec "$container" psql -U postgres -d ghost -Atc "SELECT count(*) FROM tasks")
fi
if [ "$tasks" != "0" ] && [ "${GHOST_RESTORE_FORCE:-0}" != "1" ]; then
  echo "[restore] target database already has $tasks task(s); refusing. Set GHOST_RESTORE_FORCE=1 to overwrite." >&2
  exit 1
fi

tmp=/tmp/ghost-transfer.dump
docker cp "$(hostpath "$dump")" "$container:$tmp"
docker exec "$container" pg_restore -U postgres -d ghost --clean --if-exists --no-owner --exit-on-error "$tmp"
docker exec "$container" rm -f "$tmp"
echo "[restore] done. Migration ledger:"
docker exec "$container" psql -U postgres -d ghost -Atc "SELECT name FROM schema_migrations ORDER BY name"
