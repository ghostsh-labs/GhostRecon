# One-command GHOST launch on Windows: brings up Postgres+pgvector, then builds and
# runs GHOST. Requires Docker Desktop running (WSL2 backend) and Go on PATH.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "[ghost] starting Postgres+pgvector (docker compose)..."
docker compose up -d | Out-Null

Write-Host "[ghost] waiting for the database to be healthy..."
for ($i = 0; $i -lt 30; $i++) {
    $h = docker inspect -f "{{.State.Health.Status}}" ghost-pg 2>$null
    if ($h -eq "healthy") { break }
    Start-Sleep -Seconds 2
}

Write-Host "[ghost] building..."
go build -o ghost.exe ./cmd/ghost

Write-Host "[ghost] launching (Ctrl-C to stop; DB keeps running)..."
.\ghost.exe
