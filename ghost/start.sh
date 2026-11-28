#!/usr/bin/env sh
# One-command GHOST launch on Linux/macOS (e.g. your Kali VM, where Docker is native).
# Brings up Postgres+pgvector, then builds and runs GHOST.
set -e
cd "$(dirname "$0")"

echo "[ghost] starting Postgres+pgvector (docker compose)..."
docker compose up -d

echo "[ghost] waiting for the database to be healthy..."
until [ "$(docker inspect -f '{{.State.Health.Status}}' ghost-pg 2>/dev/null)" = "healthy" ]; do
    sleep 2
done

echo "[ghost] building..."
go build -o ghost ./cmd/ghost

echo "[ghost] launching (Ctrl-C to stop; DB keeps running)..."
./ghost
