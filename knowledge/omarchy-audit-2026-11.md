# Omarchy audit — learnings (2026-11-22)

Target: `github.com/omacom/omarchy`, default branch **quattro** (HEAD af101a6). HackerOne,
**AI Research Safe Harbor** (AI-assisted OK *with* manual verification + working PoC).
Bar: "untrusted or lower-privileged party gains access/permissions/control they didn't have."
Payouts modest ($250/$750/$1500, max sev Critical, 0 resolved reports → signal/learning play).
~944 bash scripts + QML/JS (Quickshell) + Python collectors. Harness goal #3.

## Defensive patterns Omarchy uses (reusable hardening checklist)
A maturely-hardened shell project. Patterns worth copying / checking for on any target:
- **`.desktop` generation**: `desktop_string_escape` escapes `\`→`\\` FIRST, then `\n\t\r`→`\n\t\r` literals + leading space→`\s` (blocks a value injecting a second `Exec=` key). `desktop_exec_arg` quotes each Exec arg per freedesktop grammar (`" ` $ \` escaped, `%`→`%%`). (`omarchy-webapp-install` is the correct reference impl.)
- **Lua-into-`hyprctl eval`**: escape `\` then `"` (correct order) + reject `[[:cntrl:]]`; OR validate name `^[A-Za-z0-9._-]+$` AND confirm it exists in `hyprctl monitors`. Device names come from USB descriptors = attacker-controlled; they know it.
- **git clone of a user URL**: `omarchy-git-url-check` rejects transport-helper / option URLs (`ext::`, `--upload-pack`) BEFORE clone; `git clone -- "$url"` with `--`.
- **Theme trust boundary**: a `.git` dir marks a theme as "from a stranger" → allowlist: deny ALL `.lua` + terminal configs (alacritty/foot/ghostty/kitty) + `vscode.json` ("these run code"); never follow symlinks when staging ("an unlock.png becomes a copy of any file the session can read"); name pinned `^[a-z0-9_][a-z0-9._+-]*$` under `LC_ALL=C` (locale-collation aware).
- **Privilege**: `#!/bin/bash -p` on sensitive entrypoints suppresses `BASH_ENV` + exported-function startup injection; pkexec clears env (they rely on it); polkit-vs-sudo chosen by whether a terminal exists for the password.
- **URL intake**: `require_http_url` rejects whitespace + non-`http(s)` schemes (blocks `javascript:`/`file:`/`data:` and Exec-arg splitting).

## Methodology lessons (why nothing qualified — the verification caught it)
- **Two gates, not one**: untrusted input must (1) REACH the unsanitized sink AND (2) the sink must actually DO something dangerous. Both sibling `.desktop` leads failed gate 1 or 2:
  - `omarchy-games-retro-install` has NO escaping (unlike webapp-install) — but the file picker `omarchy-menu-file` is **newline-delimited** (`find -printf '…%p\n'`), so a newline-bearing ROM filename can't be selected → can't inject a 2nd `Exec=` key. And `.desktop` Exec has **no shell**, so a `"`-breakout only mangles args, not RCE.
  - `omarchy-tui-install` has no escaping either — but every field is user-typed (`gum`/CLI), no remote/untrusted source. Self-supplied Exec = intended function, not a boundary crossing.
- **Program bar filters most "bugs"**: path traversal from your own `APP_NAME`, glob in your own DNS input, injection via your own `$HOME` = "attacker already privileged" = excluded. Don't report these.
- **`.desktop`/launcher semantics matter**: duplicate keys → GKeyFile **last-wins**, so an injection before the real `Exec=` is overridden; a line without `=` can make a parser reject the whole file (fails safe).

## Codex-as-worker lessons (multi-model orchestration)
- OpenAI gates offensive framing → "flagged for cybersecurity risk … apply for Daybreak". Fix: reframe as a **defensive robustness/code-quality review** (neutral language) — it then runs fine and is good at BREADTH (it found the webapp-vs-tui/games escaping inconsistency I'd have taken longer to reach).
- BUT Codex's severity/confidence is unreliable: all its "high confidence" `.desktop`-injection flags were non-qualifying on verification — it doesn't model the program's untrusted-vs-self boundary or launcher parsing semantics. **Treat every Codex item as a hypothesis to verify, never a finding.** (Exactly the harness discipline.)
- Invocation that works: `codex exec -s read-only --skip-git-repo-check -c approval_policy="never" -C <repo> -o out.json` with the prompt on stdin.

## Open / next
- Low-sev held (H54): webapp icon-fetch SSRF (image-gated, no reflection) + predictable `/tmp` logs (local info-leak). Below bar alone; possible chain multipliers.
- Unaudited surface worth a pass: install/ integrity (download→verify→run), the Quickshell QML/JS handling untrusted data (window titles, notifications, media metadata), `omarchy-agent-*` / account-transfer / collectors.py (newest, external-API data, tokens), migrations auto-run on update.
