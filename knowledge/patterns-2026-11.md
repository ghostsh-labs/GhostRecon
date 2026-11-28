# Patterns mined from Hacktivity — Nov 2026

Generalized techniques (our words) from current disclosed reports. Each is a
reusable "look for this shape" note. Source: HackerOne Hacktivity disclosed feed.

## Edge-cache session leak  (class: info-disclosure / cache)
- Target shape: a "public" page/endpoint that is ALSO reachable while authenticated.
- Tell: response has `Cache-Control: public` with **no `Vary: Cookie`**, and the
  body contains per-user data (CSRF token, user id, CSP nonce, email, timezone).
- Technique: hit the page signed in; then hit the same URL unauthenticated (or as
  another user) within the TTL; if you get the first user's data back, it cached.
- PoC shape: two requests, show user A's session data served to an anon request.
- Generalizes to: any CDN/edge-cached product (Wolt is CDN-heavy). Distinct from
  cache *poisoning DoS* (often out of scope) — this is a confidentiality leak.

## Cross-tenant IDOR in multi-tenant admin tools  (class: idor)
- Target shape: create/list/report actions in an org/agency/tenant admin panel.
- Tell: the action takes (or implies) a tenant/agency/org id and scopes by it.
- Technique: as tenant A, create or list; swap/omit the tenant id to reach tenant B's
  objects (delivery rules, website listings, reports). Our authz differ + id-swap.
- Generalizes to: Wolt corporate/merchant portals; any B2B multi-tenant surface.

## HTML-to-PDF / preview renderer → SSRF + local file read  (class: ssrf)
- Target shape: endpoint that renders attacker HTML/URL to PDF/image/preview.
- Tell: you can inject an `<iframe>`/`<img>`/URL; renderer is an engine like ABCpdf,
  wkhtmltopdf, headless Chrome.
- Technique: supply `file:///etc/passwd` or `http://<oob>/` inside the rendered
  content; check the output/OOB for local files or a server-side fetch.
- PoC shape: retrieved local file content embedded in the output, or an OOB hit.
- Generalizes to: invoice/receipt PDFs, menu/export generators, link unfurlers.

## Privilege escalation via import/restore of unfiltered roles  (class: auth/privesc)
- Target shape: backup import, project/tenant migration, "restore from file".
- Tell: the import carries permission/role data that isn't re-validated against the
  importer's privilege level.
- Technique: craft an import that attaches global/site-wide roles to a scope you
  control; import as a low-priv user; check for elevated permissions.
- Generalizes to: any import/clone/duplicate feature that copies ACLs.

## Stored XSS surviving sanitization via data-* attribute normalization  (class: xss)
- Target shape: rich-text/editor fields; content shown later to an admin who EDITS it.
- Tell: entity-encoded HTML tucked in a `data-*` attribute passes the initial filter;
  gets decoded/normalized when the editor re-renders (often in an admin's session).
- Technique: store encoded payload in a data attribute; trigger the admin-edit path;
  script runs in admin context → steal CSRF token → self-grant privileges.
- Generalizes to: collaboration apps, CMS block editors, anywhere an admin re-renders
  user content. (Check program scope — some exclude XSS.)

## Rate-limit bypass via proxy header  (class: logic — often OOS as a finding)
- Tell: anonymous throttle keyed on `X-Forwarded-For`/`X-Real-IP` (untrusted).
- Technique: rotate the proxy header per request for fresh buckets.
- Note: many programs (incl. Wolt) exclude rate-limit bypass itself — but it ENABLES
  other attacks (OTP brute, enumeration) that may be in scope. Use as a multiplier.

## Web3: unauthenticated resource exhaustion on RPC/compute endpoints  (class: dos/web3)
- Target shape: a public endpoint running attacker input in an engine (JS tracer,
  parser) with no timeout/memory/result caps or isolation.
- Tell: you can submit code/expressions; no wall-clock or size limits.
- Technique: craft input causing stack overflow, GC panic, regex backtracking, or
  huge result amplification from one request.
- Note: Arc paid $10k High for exactly this on its RPC nodes — relevant to the web3
  track's non-contract (infra) surface.
