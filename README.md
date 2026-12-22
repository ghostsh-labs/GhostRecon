# GhostRecon

**An AI-orchestrated OSINT, attack-surface, and early credential-leak detection framework.**

GhostRecon combines a zero-dependency Python recon harness with an embedded Go loopback web dashboard (`http://127.0.0.1:8787/`) so security teams and researchers can map external footprints, detect exposed secrets and cloud/code leaks early, and verify exposure hypotheses with strict code-enforced guardrails.

---

## Highlights

- **Autonomous Multi-Agent Persistence Loop (Strategist → Planner → Worker → Analyst → Skeptical Reviewer → Coverage Auditor):** Keeps finding and judging separate with **planner intent priority (`1–10`)**, durable round checkpoints, dead-PID crash recovery, `auto --resume`, per-role model routing, and bounded mid-sweep Strategist reflection. Every proposed confirmation must cite a verbatim excerpt from a real served response, an independent reviewer checks impact and preconditions before severity is computed in code, and a deterministic Coverage Auditor tracks completeness and blind spots.
- **Deterministic Compound Exposure Chains & Blast Radius:** Cross-artifact graph correlation (`correlate`) links CDN origin bypasses, leaked credentials/source maps, AI/MCP gateways, supply-chain/CI-CD risks, BaaS endpoints, and shared infrastructure into proof-hashed exposure chains with a single highest-leverage remediation — visible in the dashboard (**Exposure Chains** + graph highlighting) and full Markdown briefs.
- **Structured HTTP Receipts, Coverage Audits & 1-Click Reports:** Active checks log masked HTTP receipts (`http_exchanges` in `sweep.sqlite`, with sensitive bodies suppressed), every finding row includes **Export .md**, and the dashboard provides **Download Brief**, **Resume**, **Goal**, and **Coverage Audit** (with 1-click scope authorization).
- **Bring Your Own AI Engine (Configurable in the UI):**
  - **Terminal CLIs ($0 API billing):** Antigravity CLI (`agy`), Claude Code CLI (`claude`), and OpenAI Codex CLI (`codex`), with per-role model overrides and automatic fallback retry on transient/safety errors.
  - **Direct APIs & Local LLMs:** Gemini API, Anthropic API, OpenAI API, and loopback-guarded Local Ollama (`ollama`) — configurable directly in the dashboard's **Engine & API setup** drawer with a 1-click **Test selected engine** button.
- **Choose What to Run from the UI:** 1-click presets (**Full Passive**, **Leak Hunt**, **Subdomains & DNS**, **Infra & Vulns**, **Active Surface**) plus a per-tool checkbox selector with **Built-in only (no Kali required)** so it works immediately on Windows, macOS, or Linux.
- **2026 Leak, AI-Surface & Supply-Chain OSINT Coverage:** Scans GitHub public `PushEvent` force-push history & `PublicEvent` flips, GitHub code/repo mentions, GitHub Actions CI/CD workflows (`pull_request_target` PwnRequest, public `self-hosted` runners, script injection, OIDC/unpinned actions), HuggingFace Spaces/models/datasets, npm `.tgz` & PyPI `.whl`/`.tar.gz` tarballs + dependency confusion, S3/GCS/Azure/Firebase/Entra cloud surfaces, MCP/A2A/Vector-DB/OIDC/JWKS metadata, served JS bundles & `.map` source maps, OpenAPI specs, URLScan history, 50+ PaaS/edge subdomain takeovers, CAA/MTA-STS/SPF/DMARC DNS hygiene, and 70+ CISA KEV / NVD CPE products.
- **Continuous Leak Watch (`watch`):** Cursor-backed monitoring for new CT certificate issuances, GitHub pushes, and JS bundle hash changes, with structured `alerts.jsonl`, optional HTTPS webhook alerts, and auto-triggered recon sweeps.
- **Defense-in-Depth & Local Encrypted Vault:** Strict `scope.json` allow/exclude enforcement, CNAME alias-escape blocking, random-ID `<untrusted id=...>` prompt-injection delimiters, zero fuzzing/exploitation tools, and encrypted-at-rest `vault.json` (DPAPI on Windows, `0600` local key or passphrase on Linux) while transcripts, graphs, briefs, and STIX/IOC exports stay strictly masked.

---

## Architecture

```mermaid
flowchart LR
    UI["Browser Dashboard\n(Asset Map, Findings, Presets, Engine Setup)"]
    GO["Go Loopback Server\n(ghostrecon-ui on 127.0.0.1)"]
    PY["Python Recon Harness\n(ghostrecon.py + harness/)"]
    AI["Reasoning Engine\n(agy / claude / codex / API / Ollama)"]
    TOOLS["Collectors\n(16+ Built-in + Optional Kali Binaries)"]
    STORE["Local Case State\n(planner.json, sweep.sqlite, encrypted vault.json)"]

    UI <-->|"Same-origin JSON + SSE"| GO
    GO <-->|"Subprocess bridge"| PY
    PY <-->|"Masked & untrusted-delimited prompts"| AI
    PY -->|"Scope-checked & IP-pinned"| TOOLS
    PY <--> STORE
    GO -.->|"Read-only SQLite index"| STORE
```

---

## Quick Start (Windows, macOS, or Linux — No Kali Required)

**Requirements:** Python **3.9+** (standard library only for runtime) and Go **1.25+**.

```bash
git clone https://github.com/ghostsh-labs/GhostRecon.git
cd GhostRecon

# Start the loopback dashboard (builds & embeds the UI automatically)
cd ghost
go run ./cmd/ghost -port 8787
```

Open **`http://127.0.0.1:8787/`** in your browser:

1. Open **Engine & API setup** in the sweep panel:
   - Choose a **Terminal CLI** (`agy`, `claude`, `codex`) if installed and signed in locally, **or** switch **Runner** to **API / Local LLM** and enter an API key (Gemini, Anthropic, OpenAI) or local Ollama URL.
   - *(Optional)* For `agy`, set a **Fallback model** (e.g. `claude-sonnet-4-5`) so a single safety-filter false positive retries automatically instead of stopping the sweep.
   - Click **Save settings** (written `0600` to `~/.config/ghostrecon/settings.json` / `%APPDATA%\ghostrecon\settings.json`; keys are never echoed back) and click **Test selected engine**.
2. Under **What to run**, pick a preset (**Full Passive**, **Leak Hunt**, **Subdomains & DNS**, **Infra & Vulns**, or **Active Surface**) or click **Built-in only (no Kali required)** to run purely on GhostRecon's built-in Python collectors.
3. Enter a **Root asset** (e.g. `example.org`) and click **Run N rounds**.

> **Active mode note:** Active tools (`probe`, `exposures`, `verify`, `origin`, `httpx`, `nmap`) are disabled by default. To run them, switch **Mode** to **Active**, authorize your approved targets in the **Authorized scope** box (or click **Authorize root asset + subdomains**), and check the authorization confirmation box.

---

## Assessment & watch health

GhostRecon maps external attack surfaces and monitors public exposure channels (CT issuance, GitHub pushes/force-pushes, JS bundle changes). It does not read internal systems or private organizational audit logs.

The dashboard's **Assessment health** strip tracks completed, failed, skipped, and unfinished checks, AI response errors, the latest confirmed evidence timestamp, and unresolved findings for the selected case. Expanding **Continuous leak watch** shows per-check coverage, last successful run times, and alert delivery status. Counts report attempted work and surface **Partial coverage** whenever a run is degraded.

- The `auto` JSON summary includes `health.degraded`; a failed run (including an unreadable plan) prints its summary and exits with code `1`.
- The `watch` summary reports `failed_checks` across cycles and `health` for the latest cycle, protected by a per-case `watch.lock`.
- Alert batches are journaled in `watch_state.json` before `fsync`-appending to `alerts.jsonl`, so an interrupted write recovers cleanly on restart without duplicate or dropped alerts. Webhook delivery (`delivered` / `failed` / `unknown`) is tracked independently and never silently retried on uncertain failures.

## Supported AI Engines

GhostRecon works with both subscription terminal CLIs (zero per-token API fees) and direct API / local models:

| Engine ID | Runner Type | Auth / Setup | Notes |
| --- | --- | --- | --- |
| `agy` | Terminal CLI | `agy login` (`--no-browser` on headless Linux) | Supports `--model`, `--effort`, and automatic `fallback_model` retry |
| `claude` | Terminal CLI | `claude` sign-in | Runs with `--restricted --tools "" --no-session-persistence` |
| `codex` | Terminal CLI | `codex login` | Runs ephemeral, read-only sandbox, shell/web/MCP disabled |
| `gemini-api` | Direct API | `GEMINI_API_KEY` / `GOOGLE_API_KEY` or UI settings | 96 KiB context budget, default `gemini-2.5-pro` |
| `anthropic-api` | Direct API | `ANTHROPIC_API_KEY` or UI settings | 96 KiB context budget, default `claude-sonnet-4-5` |
| `openai-api` | Direct API | `OPENAI_API_KEY` or UI settings | 96 KiB context budget, default `gpt-4.1` |
| `ollama` | Local LLM | Loopback `GHOSTRECON_LLM_URL` or UI settings | Default `http://127.0.0.1:11434/api/chat`, default `qwen2.5:14b` |

---

## Collectors & "What to Run" Presets

Every collector runs without a shell (`subprocess` fixed argv lists), enforces scope before active traffic, applies per-host rate limits, and masks secrets before writing case state.

| Tier | Built-in (Zero External Binaries) | Optional Kali / External Binaries |
| --- | --- | --- |
| **Passive** | `ct` (crt.sh + Cert Spotter), `archive` (Wayback), `urlscan`, `tenant` (Entra ID), `ioc` (InternetDB + CVEs/CPEs + RIPEstat), `netblocks` (BGP/RIPEstat), `dnsx` / `dnsx_all` (DoH), `dns_records` (MX/TXT/SPF/DMARC/CAA/MTA-STS/TLS-RPT), `takeover`, `vulns` (NVD + CISA KEV), `scan-github`, `github_pivot`, `github_events`, `github_search`, `github_actions`, `huggingface`, `packages` (npm `.tgz` + PyPI `.whl`/`.tar.gz` + dependency confusion), `cloud_recon` (S3/GCS/Azure/Firebase/Entra + JS cloud leads), `pdns` (`OTX_API_KEY`) | `subfinder`, `amass` (auto-bypasses Kali's `sudo` wrapper), `harvester` (`theHarvester`), `gau` (`gau` v2 & Debian `getallurls` v1), `dnstwist`, `cloud_enum`, `trufflehog`, `gitleaks` |
| **Active** *(scope-approved only)* | `probe` / `probe_all` (TLS posture + HTML `<a href>`/`<form>`/`<meta>` discovery + JS bundles/cloud-BaaS refs + `.map` source maps + `security.txt`), `exposures` (deterministic config/AI/MCP/A2A/Vector-DB/OIDC/JWKS paths + soft-404 suppression), `cors` (credentialed reflection check), `graphql` (read-only `__schema` introspection check), `verify` (single GET/HEAD, no redirects, skips destructive route names), `origin` (CDN origin SNI check) | `httpx` / `httpx_all` (ProjectDiscovery), `nmap` (`-Pn -sT -sV`, top 1000 ports, skips CDN IPs) |

**Built-in UI Presets:**
- **Full Passive** — All available passive collectors
- **Leak Hunt** — `github_search`, `github_pivot`, `github_events`, `github_actions`, `trufflehog`, `huggingface`, `packages`, `cloud_recon`, `cloud_enum`, `urlscan`, `archive`
- **Subdomains & DNS** — `ct`, `subfinder`, `amass`, `dnsx`, `dnsx_all`, `dns_records`, `takeover`, `dnstwist`
- **Infra & Vulns** — `ioc`, `netblocks`, `vulns`, `tenant`, `archive`, `gau`, `harvester`
- **Active Surface** — Passive discovery + scoped `httpx`, `probe`, `exposures`, `verify`, `origin`, `nmap`, `vulns`

---

## Headless Kali VM + VPN Deployment

For running GhostRecon continuously on a headless (no-GUI) Kali VM behind a VPN while viewing the dashboard in your desktop browser over an SSH tunnel, see the full deployment runbook in **[deploy/HEADLESS_KALI.md](deploy/HEADLESS_KALI.md)**.

```bash
# On Kali: install tools, build ghostrecon-ui, and enable systemd --user service
./scripts/kali-setup.sh --systemd
```

```powershell
# On Windows: open loopback SSH tunnel and launch the dashboard in your browser
.\scripts\connect-kali.ps1 -KaliHost <kali-vm-ip> -User <kali-user>
# Add -ReverseOllama to forward a local Windows Ollama instance into the Kali VM
```

> **VPN tip (e.g., Mullvad on headless Linux):** Enable local network sharing (`mullvad lan set allow`) before connecting so SSH and the Windows dashboard tunnel remain reachable. GhostRecon's sweep DNS resolver uses DNS-over-HTTPS so lookups continue working cleanly under VPN kill-switches.

---

## CLI Reference

Everything in the dashboard is backed by deterministic CLI commands:

```bash
# Check installed engines, tools, presets, and masked settings
python3 ghostrecon.py capabilities
python3 ghostrecon.py kali-check
python3 ghostrecon.py test-engine --engine agy --model gemini-2.5-flash

# Manage isolated investigation cases and active scope
python3 ghostrecon.py case create acme --type client-surface --title "Acme External"
python3 ghostrecon.py scope add acme.com '*.acme.com' --case acme
python3 ghostrecon.py scope show --case acme

# Autonomous sweeps (full, targeted subset, or crash-safe resume)
python3 ghostrecon.py auto --case acme --seed acme.com --engine agy --model gemini-2.5-pro
python3 ghostrecon.py auto --case acme --seed acme.com --tools ct,dnsx_all,takeover,cloud_recon,github_search,github_actions
python3 ghostrecon.py auto --case acme --seed acme.com --mode active --max-rounds 20 --max-tool-calls 200
python3 ghostrecon.py auto --case acme --resume
python3 ghostrecon.py auto --case acme --stop

# Compound exposure chains, coverage audit, transcript Ask & re-review
python3 ghostrecon.py correlate --case acme
python3 ghostrecon.py audit --case acme
python3 ghostrecon.py audit --case acme --llm --engine agy
python3 ghostrecon.py github-actions --case acme --org acme-corp
python3 ghostrecon.py ask --case acme --question "Why did the planner prioritize staging hosts?"
python3 ghostrecon.py review --case acme

# Continuous leak watch (Cert Spotter, GitHub events, JS bundle diffs)
python3 ghostrecon.py watch --case acme --domain acme.com --org acme-corp --auto-sweep --interval 60 --max-cycles 0
python3 ghostrecon.py watch --case acme --stop

# Reports, per-finding Markdown write-ups, HTTP receipts, SIEM IOCs, STIX 2.1, and local vault reveal
python3 ghostrecon.py report --case acme > brief.md
python3 ghostrecon.py finding-report <FINDING_ID> --case acme
python3 ghostrecon.py exchanges --case acme --limit 50
python3 ghostrecon.py export-iocs --case acme --format csv > iocs.csv
python3 ghostrecon.py export-iocs --case acme --format stix > bundle.json
python3 ghostrecon.py reveal --case acme --hash <SECRET_VALUE_HASH>
# Optional local Docker demo lab mode (strictly off by default; loopback target must also be in scope.json)
python3 ghostrecon.py --allow-loopback probe --mode active --target 127.0.0.1
```

---

## Security & Design Guardrails

- **No Exploitation or Fuzzing:** Deliberately omits `nuclei`, `ffuf`, `katana`, brute-forcers, auth replay, and active credential validation.
- **Code-Enforced Scope & CNAME Protection:** Active targets must match `scope.json`; exclusions take precedence; subdomains whose CNAME chain points outside scope (e.g. third-party SaaS aliases) are blocked automatically.
- **Prompt-Injection Isolation:** Every external string (HTTP bodies, headers, DNS records, error diagnostics, transcripts) is wrapped in `<untrusted id=...>` delimiters with a per-turn random nonce, and CLI engines run inside empty temporary directories isolated from case files.
- **Masked Evidence & Encrypted Vault:** Secrets detected during recon are masked before entering `planner.json`, `sweep.sqlite`, Markdown briefs, or STIX/IOC exports. Retained plaintext values are stored separately in encrypted `vault.json` and only returned via explicit `reveal` or the same-origin loopback UI action.
- **Targets Stay Out of Git:** `state/` and `cases/` are git-ignored. `state/scope.json` is created on first use and allows nothing until you add a target.
- **Loopback-Only Dashboard:** Binds `127.0.0.1` only, enforces `Host` + `Origin` same-origin checks on every mutating JSON endpoint, and sets strict `CSP`, `Cache-Control: no-store`, and `X-Content-Type-Options: nosniff` headers.

---

## Testing

```bash
# Python unit, integration, and Playwright browser tests
python3 -m pytest

# Go vet and unit tests
cd ghost && go vet ./... && go test ./...
```

---

## Responsible Use

GhostRecon is built for authorized defensive reconnaissance, asset inventory, and early leak detection. Only run active collection against domains, IPs, and repositories you own or have explicit written authorization to assess.
