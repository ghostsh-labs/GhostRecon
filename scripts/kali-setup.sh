#!/bin/sh
# Idempotent setup script for a headless (no-GUI) Kali Linux VM.
# Installs Python/Go, optional Kali OSINT tools, builds ghostrecon-ui, prepares
# ~/.config/ghostrecon/env (0600), and optionally installs systemd --user services.
#
# Usage:
#   ./scripts/kali-setup.sh              # install tools + build binary + verify
#   ./scripts/kali-setup.sh --systemd    # also install & enable user systemd service
#   ./scripts/kali-setup.sh --no-apt     # skip apt package installation (build/config only)

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"

install_apt=1
install_systemd=0
for arg in "$@"; do
    case "$arg" in
        --no-apt) install_apt=0 ;;
        --systemd) install_systemd=1 ;;
        -h|--help)
            sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 1 ;;
    esac
done

export PATH="$HOME/.local/bin:$HOME/.npm-global/bin:$HOME/go/bin:/usr/local/bin:$PATH"

if [ "$install_apt" -eq 1 ]; then
    echo "==> Updating apt package index and installing base dependencies..."
    sudo apt-get update -y
    sudo apt-get install -y git python3 golang-go ca-certificates curl jq tmux

    echo "==> Installing Kali OSINT & recon packages (skipping any unavailable package)..."
    for pkg in subfinder amass theharvester getallurls dnstwist cloud-enum trufflehog gitleaks dnsx httpx-toolkit nmap; do
        if ! sudo apt-get install -y "$pkg" >/dev/null 2>&1; then
            echo "    [warn] apt package '$pkg' not installed (optional; GhostRecon has built-in fallbacks where applicable)"
        else
            echo "    [ok]   $pkg"
        fi
    done
fi

echo "==> Preparing ~/.config/ghostrecon/env..."
cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}/ghostrecon"
mkdir -p "$cfg_dir"
chmod 700 "$cfg_dir"
if [ ! -f "$cfg_dir/env" ]; then
    cp "$root/deploy/ghostrecon.env.example" "$cfg_dir/env"
    chmod 600 "$cfg_dir/env"
    echo "    Created $cfg_dir/env (0600). Edit it to add optional OSINT keys, webhook URL, or GHOSTRECON_VAULT_KEY."
else
    echo "    Kept existing $cfg_dir/env"
fi

echo "==> Building ghostrecon-ui Linux binary..."
(cd "$root/ghost" && go vet ./... && go build -o "$root/.ghostrecon-ui.build" ./cmd/ghost)
mv -f "$root/.ghostrecon-ui.build" "$root/ghostrecon-ui"
chmod 755 "$root/ghostrecon-ui"

if [ "$install_systemd" -eq 1 ]; then
    echo "==> Installing systemd --user units..."
    unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    mkdir -p "$unit_dir"
    sed "s|%h/GhostRecon|$root|g" "$root/deploy/ghostrecon-ui.service" > "$unit_dir/ghostrecon-ui.service"
    sed "s|%h/GhostRecon|$root|g" "$root/deploy/ghostrecon-watch@.service" > "$unit_dir/ghostrecon-watch@.service"
    systemctl --user daemon-reload
    systemctl --user enable --now ghostrecon-ui.service
    if command -v loginctl >/dev/null 2>&1; then
        sudo loginctl enable-linger "$USER" 2>/dev/null || true
    fi
    echo "    ghostrecon-ui.service enabled and started."
fi

echo "==> Checking installed Kali tools..."
python3 "$root/ghostrecon.py" kali-check

echo "==> Checking AI CLI availability..."
ai_found=0
for cli in claude codex; do
    if command -v "$cli" >/dev/null 2>&1; then
        echo "    [ok]   $cli found at $(command -v "$cli")"
        ai_found=1
    fi
done
if [ "$ai_found" -eq 0 ]; then
    echo "    [info] Neither 'claude' nor 'codex' CLI was found on PATH."
    echo "           Install your preferred CLI on Kali and run its headless login once (it prints an OAuth URL to open on Windows):"
    echo "             Claude Code: curl -fsSL https://claude.ai/install.sh | bash && claude"
    echo "             Codex CLI:   npm install -g @openai/codex && codex login"
fi

echo ""
echo "Setup complete!"
echo "  Start manually:  ./scripts/kali-start.sh"
echo "  Connect Windows: .\\scripts\\connect-kali.ps1 -KaliHost <vm-ip>"
