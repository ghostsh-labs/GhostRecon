# Headless (No-GUI) Kali VM Deployment

Run the entire GhostRecon stack—Go dashboard, Python CLI, Kali recon tools, continuous `watch` daemons, and your logged-in `claude` or `codex` CLI—inside a lightweight headless Kali VM behind your VPN. Access the dashboard from your Windows browser over a loopback SSH tunnel.

## 1. Fresh Headless Kali VM Setup

SSH into your Kali VM and run:

```sh
git clone <your-repo-url> ~/GhostRecon
cd ~/GhostRecon
chmod +x scripts/kali-setup.sh scripts/kali-start.sh scripts/kali-stop.sh
./scripts/kali-setup.sh --systemd
```

What `kali-setup.sh --systemd` does:
- Installs `python3`, `golang-go`, and Kali recon tools (`subfinder`, `amass`, `theharvester`, `getallurls`, `dnstwist`, `cloud-enum`, `trufflehog`, `gitleaks`, `dnsx`, `httpx-toolkit`, `nmap`).
- Creates `~/.config/ghostrecon/env` (`chmod 600`) from `deploy/ghostrecon.env.example`.
- Builds the native Linux `ghostrecon-ui` binary.
- Installs and enables `ghostrecon-ui.service` under `systemd --user` (with `loginctl enable-linger`) so it auto-starts on boot as your normal user—never root.

*(If you prefer manual start/stop without `systemd`, omit `--systemd` and use `./scripts/kali-start.sh` and `./scripts/kali-stop.sh`.)*

## 2. Log Into Your AI CLI Once (No API Spend)

To run autonomous sweeps off your existing Claude or Codex subscription with zero per-token API charges:

```sh
# Option A: Claude Code CLI
curl -fsSL https://claude.ai/install.sh | bash
claude   # prints an OAuth URL; open it on Windows and paste the code back

# Option B: Codex CLI
npm install -g @openai/codex
codex login
```

Verify both the CLI and Kali tools:

```sh
which claude codex
python3 ~/GhostRecon/ghostrecon.py kali-check
```

## 3. Configure Optional Keys & Cross-OS Vault

Edit `~/.config/ghostrecon/env`:

```sh
nano ~/.config/ghostrecon/env
```

- **`GHOSTRECON_VAULT_KEY`**: optional passphrase; set the same value on Windows if you ever copy `cases/` back to Windows and want **Reveal credential value** to decrypt `vault.json` on both machines.
- **`GITHUB_TOKEN`**, **`URLSCAN_API_KEY`**, **`OTX_API_KEY`**, **`NVD_API_KEY`**, **`CERTSPOTTER_API_KEY`**: optional free-tier OSINT keys for higher limits and GitHub `/search/code`.
- **`GHOSTRECON_WEBHOOK_URL`**: optional Slack/Discord/SIEM HTTPS webhook for instant `watch` alerts.

Restart the service after editing `env`:

```sh
systemctl --user restart ghostrecon-ui.service
```

## 4. Connect From Windows

On your Windows machine:

```powershell
.\scripts\connect-kali.ps1 -KaliHost <kali-vm-ip>
```

This opens `ssh -N -L 127.0.0.1:8788:127.0.0.1:8788 kali@<kali-vm-ip>` and launches **`http://127.0.0.1:8788/`** in your Windows browser.

*(Optional: pass `-ReverseOllama` if you want to run local Ollama on your Windows GPU and use `--engine ollama` inside Kali over `127.0.0.1:11434`.)*

## 5. Optional: 24/7 Per-Case Continuous Leak Watch (`systemd`)

To keep a case watching Certificate Transparency + GitHub push/force-push events continuously across VM reboots:

```sh
cat > ~/.config/ghostrecon/watch-acme.env <<'EOF'
WATCH_DOMAIN=acme.com
WATCH_ORG=acme-corp
WATCH_MODE=passive
WATCH_INTERVAL=60
WATCH_AUTO_SWEEP=1
EOF
chmod 600 ~/.config/ghostrecon/watch-acme.env

systemctl --user enable --now ghostrecon-watch@acme
journalctl --user -u ghostrecon-watch@acme -f
```

You can also start/stop continuous watchers directly from the **Continuous leak watch** panel in the web dashboard.

## 6. Updating Later

```sh
cd ~/GhostRecon
git pull
./scripts/kali-setup.sh --no-apt --systemd
```
