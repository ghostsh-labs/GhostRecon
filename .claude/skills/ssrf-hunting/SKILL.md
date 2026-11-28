---
name: ssrf-hunting
description: Methodology for finding SSRF (server-side request forgery), including blind SSRF via out-of-band callbacks. Use when a target feature makes the server fetch a URL, or when hunting SSRF on an API.
---

# SSRF hunting

Get the server to make a request you control. High impact when it reaches internal
services or cloud metadata; even a blind DNS hit is a valid finding on many programs.

## Where it hides — any feature where the server fetches something
- URL/URI params: `?url=`, `?image=`, `?callback=`, `?webhook=`, `?redirect_to=`,
  `?next=`, `?dest=`, `?feed=`, `?proxy=`, `?target=`.
- **Uploads by URL** ("import from URL", avatar-from-URL, remote PDF/CSV).
- **Webhooks / integrations** the user configures (the server calls your URL).
- **Document/preview/thumbnail/screenshot** generators, link unfurlers, oEmbed.
- **PDF/HTML renderers** (headless browser → SSRF/local-file via `file://`, `<img>`).
- **Import/sync** from a third party, "test connection" buttons.
- Parsers that follow references: **XXE** (XML), SVG, `xlsx`/`docx` (XML inside).

## Techniques
- **Direct**: point the param at your collaborator; a hit proves it.
- **Blind** (no reflection): use OOB — `harness.oob.OOBSession(<interactsh/burp domain>)`
  → `payload("ssrf", context=...)`; run `interactsh-client` to catch the hit; the token
  ties the hit back to the exact injection point.
- **Bypasses** (only to demonstrate reach, never to pivot out of scope): `localhost`
  / `127.0.0.1` / `[::1]` / `0.0.0.0`, decimal/hex/octal IPs, `@`-tricks
  (`http://allowed@attacker`), DNS-rebinding, redirect-to-internal, alternate schemes
  (`gopher`, `dict`, `file`).
- **Escalation** (only if in scope): cloud metadata (`169.254.169.254`), internal
  admin ports, link-local. Stop and report if you reach an internal system — don't explore.

## Confirm
- A DNS or HTTP hit at your collaborator from the target's infra = confirmed.
- Distinguish server-side fetch from your own browser making the request (the hit's
  source IP / timing / user-agent should be the server's).

## PoC (`poc ssrf`)
Show the request that triggers it + the collaborator hit (with timestamp) proving the
server reached out. Note the max demonstrated reach.

## Scope
Many programs treat blind SSRF without a PoC as informational — always land the
callback. No actual exploitation of internal systems beyond proving access.
