<#
.SYNOPSIS
Opens an SSH loopback port-forward tunnel to a headless Kali GhostRecon dashboard and launches your browser.

.EXAMPLE
.\scripts\connect-kali.ps1 -KaliHost 192.168.56.101
.\scripts\connect-kali.ps1 -KaliHost kali-box.local -User kali -RemotePort 8788 -LocalPort 8788
.\scripts\connect-kali.ps1 -KaliHost 192.168.56.101 -ReverseOllama
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$KaliHost,

    [string]$User = "kali",
    [int]$LocalPort = 8788,
    [int]$RemotePort = 8788,
    [int]$SshPort = 22,
    [string]$IdentityFile = "",
    [switch]$ReverseOllama,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

$ssh = Get-Command ssh -ErrorAction SilentlyContinue
if (-not $ssh) {
    Write-Error "OpenSSH client (ssh.exe) was not found on PATH."
    exit 1
}

$sshArgs = @(
    "-N",
    "-o", "ExitOnForwardFailure=yes",
    "-o", "ServerAliveInterval=30",
    "-o", "ServerAliveCountMax=3",
    "-p", "$SshPort",
    "-L", "127.0.0.1:${LocalPort}:127.0.0.1:${RemotePort}"
)
if ($ReverseOllama) {
    $sshArgs += @("-R", "127.0.0.1:11434:127.0.0.1:11434")
}
if ($IdentityFile) {
    $sshArgs += @("-i", $IdentityFile)
}
$sshArgs += "${User}@${KaliHost}"

$url = "http://127.0.0.1:${LocalPort}/"
Write-Host "Opening SSH tunnel to ${User}@${KaliHost} -> $url (Ctrl+C to close)..."
if ($ReverseOllama) {
    Write-Host "Reverse-forwarding local Ollama (127.0.0.1:11434) into the Kali VM."
}

$proc = Start-Process -FilePath $ssh.Source -ArgumentList $sshArgs -NoNewWindow -PassThru
try {
    if (-not $NoBrowser) {
        $ready = $false
        for ($i = 0; $i -lt 30; $i++) {
            if ($proc.HasExited) {
                throw "SSH tunnel exited with code $($proc.ExitCode). Verify SSH access and that ghostrecon-ui is running on port ${RemotePort}."
            }
            try {
                $tcp = New-Object System.Net.Sockets.TcpClient
                $tcp.Connect("127.0.0.1", $LocalPort)
                $tcp.Close()
                $ready = $true
                break
            } catch {
                Start-Sleep -Milliseconds 300
            }
        }
        if ($ready) {
            Start-Process $url
        } else {
            Write-Warning "Tunnel is open, but port $LocalPort did not respond yet. Open $url manually once ready."
        }
    }
    $proc.WaitForExit()
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
