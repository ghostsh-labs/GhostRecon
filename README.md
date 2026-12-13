
# GhostRecon

GhostRecon tracks investigation seeds, intelligence pivots, evidence artifacts, and exposure triage. The Python CLI and Go dashboard share local JSON state.

## Launch

~~~powershell
Set-Location C:\Users\kalik\Documents\GhostRecon
python .\ghostrecon.py --help
python .\ghostrecon.py status
python .\ghostrecon.py run --kind domain --seed example.org --source ct

Set-Location .\ghost
go run ./cmd/ghost
~~~

Open http://127.0.0.1:8787/. Python 3.9+ and Go 1.25+ are required. Isolate cases with Python's global **--state-dir** or Go's **-state-dir**. Each case needs its own **scope.json** for collection. Override it with **--scope** or **-scope**.

On Kali (including a headless no-GUI Kali VM), run the setup and launcher scripts from the repository root. See [deploy/HEADLESS_KALI.md](deploy/HEADLESS_KALI.md) for the full headless VM + `systemd --user` + Windows SSH tunnel runbook (`./scripts/kali-setup.sh --systemd` on Kali, `.\scripts\connect-kali.ps1 -KaliHost <vm-ip>` on Windows). The launcher builds the dashboard automatically when the executable is missing or its Go sources, migrations, or embedded UI assets have changed.

~~~sh
./scripts/kali-start.sh
./scripts/kali-stop.sh
~~~

Open http://127.0.0.1:8788/ or http://localhost:8788/. The launcher listens on loopback and writes **ghostrecon-ui.log** and **ghostrecon-ui.pid** in the repository root. Set **GHOSTRECON_PORT** to use a different loopback port or **GHOSTRECON_PYTHON** to select a Python executable.

## Investigation workflow

- Passive mode queries fixed third-party CT, archive-index, routing-registry and public repository inventory endpoints. Import authorized passive DNS, organization, breach and infrastructure summaries with **ingest-intel**. [GitHub organization repository API](https://docs.github.com/en/rest/repos/repos#list-organization-repositories)
- Active mode requires **--mode active** and a matching entry in the scope (**state/scope.json**, or **cases/SLUG/scope.json** for a named case). Manage it with **scope show**, **scope add RULE...** and **scope remove RULE...**, adding **--exclude** to edit exclusions and **--case SLUG** for a named case. Rules accept exact domains, suffix wildcards (*.example.org), IP addresses and CIDRs. Exclusions take priority. The default allow list is empty. In the dashboard, the sweep panel's **Authorized scope** row adds and removes rules for the selected case. **Authorize root asset + subdomains** adds the root domain and its wildcard in one click.
- DNS lookups (A, AAAA, CNAME, MX, TXT and NS, the **dns** source and **dnsx**) are passive. They query a public resolver, so the target only sees ordinary DNS queries; for example, **python ghostrecon.py run --kind domain --seed example.org --source dns --record MX**. Active sources include HTTPS HEAD technology summaries, verified TLS certificate SANs, and GET for robots.txt, sitemap.xml, security.txt and .well-known/security.txt. The active **probe** also fetches the home page's same-origin JavaScript bundles (up to ten, each IP-pinned, scope-checked and size-capped) and scans them with the same detector — the single most common place live web apps leak API keys and client secrets. Cross-origin bundle hosts and absolute API endpoints embedded in a bundle become in-scope leads rather than extra fetches. TXT and public metadata projections store counts or status and masked credential matches.
- Use **python ghostrecon.py plan** to export the planner instructions and masked graph for analyst review.
- Use **finding ARTIFACT_ID exposed_service** to open triage for a recorded observation. Use **infer --related ARTIFACT_ID --category infrastructure_link --kind domain --seed example.org** to save a correlation. Use **triage FINDING_ID confirmed_exposure --escalate** to record a local IR escalation after reviewing the evidence.

## Autonomous recon sweep

~~~sh
python3 ghostrecon.py auto --case acme --seed acme.com
python3 ghostrecon.py auto --case acme --seed acme.com --mode active --max-rounds 20 --max-tool-calls 200
python3 ghostrecon.py auto --case acme --seed acme-corp --kind github_org
python3 ghostrecon.py auto --case acme --stop
python3 ghostrecon.py ask --case acme --question "Why did the planner skip the API hosts?"
python3 ghostrecon.py review --case acme
~~~

**auto** runs the planner → worker loop ported from the GHOST engine's recon sweep (`RunReconSweep`). Each round:

1. **Recon planner.** It sees the seed, the case scope, the usable tools, the assets named by confirmed evidence, what was discovered last round, what has already run and the remaining budget. It returns up to 6 intents, each a tool, a target and a reason.
2. **Code validation of every intent.** The tool must be known and usable here. The target must be the seed or a discovered asset of a kind the tool accepts; domain targets must belong to the seed's domain. Excluded assets are refused. Active tools need **--mode active** and a target in the case scope; otherwise the intent is logged as *blocked* with the `scope add` command to approve it. A subdomain on record as a CNAME to a name outside scope is also blocked, and so is every alias in between: `now.example.org` → `exampleprod.service-now.com` would send the requests to ServiceNow's servers, not the organization's. The refusal names the alias and the command to approve it. Add the alias only if your authorization covers that service. Batch runs of active tools skip such hosts too. The planner sees them as **aliases_outside_scope**, and they never appear among the unexplored steps. In active mode the planner is also given the discovered domains and IPs that the scope does not cover (an address a subdomain resolves to is not covered by a domain rule), so it can avoid them. If every step it proposes in a round is refused, it gets one more turn with the reasons before the sweep calls the frontier exhausted. The planner is also shown **unexplored** steps worked out in code: valid steps the evidence already points at that never ran (dns_records on the root, exposures on a resolving host, verify on a published or archived URL, origin on a fingerprinted CDN-fronted host). If it proposes nothing while any remain, it is asked once more before the sweep stops. A tool and target pair that already ran in any earlier sweep, or was collected by hand, is skipped. The exception is origin: it runs again when its inputs change, for example when it ran before the probe recorded the host's certificate. It is refused until the host has a recorded certificate or favicon. Subdomain sources (ct, subfinder, amass, theHarvester, gau, dnstwist, cloud_enum) and dns_records run only on the root domain, since one run there covers every subdomain. The planner sees every failure. A final answer, such as no Entra tenant, is never retried, even in later sweeps. A rate limit or timeout gets up to three tries per sweep, each only after a cooldown (2 minutes after the first failure, 5 after the second); the planner sees how long is left. When nothing else is left to run, the sweep waits out a cooldown of up to 5 minutes instead of stopping, and the wait is not charged as a round. A tool that cannot run on this machine, such as amass waiting for sudo, or that fails the same way on three targets, is disabled for the rest of the sweep. So is a provider that rate-limits or refuses three dispatches in a row. In active mode with an empty case scope, the active tools are switched off and the sweep says so at the start. Answers about one host never disable the tool:
- a host that doesn't resolve, or whose certificate is expired, self-signed or otherwise invalid, is a final answer for that host;
- a scope refusal, or a chain still missing its issuer after the download, blocks the host for this sweep only. A later sweep tries it once more: after you widen the scope, or once the chain can be completed. nmap is refused on addresses that InternetDB tags as CDN or that route through a known CDN network (Cloudflare, Fastly, Akamai and others), since that would scan the CDN rather than the organization. Sweeps resolve hosts through GhostRecon's DNS-over-HTTPS resolver; a manual `collect --tool dnsx` uses the system resolvers from /etc/resolv.conf, which VPN kill switches allow.
3. **Workers.** Three run the intents in parallel through GhostRecon's own `collect`, `run`, `probe` and `scan-github` code, so scope checks, the httpx and probe CNAME and destination-IP checks, rate limits and secret masking apply exactly as on the CLI. The worker makes no model call; the planner already chose.
4. **Analyst** (skip with **--no-analyze**). It reviews the round's new confirmed artifacts. Its observations are saved as **inferred** artifacts linked to the confirmed evidence, and any exposure it raises is a lead that starts **unverified** in triage. It may propose an exposure as **confirmed** only when it quotes an excerpt that GhostRecon finds verbatim in the cited evidence, in a response that was actually served (an excerpt from a 401/403/404/5xx page, including one inside httpx's per-response results, never counts); anything else is downgraded to unverified and logged. Every other exposure must name its **check**: one step from the tool list that would confirm or rule it out, such as verify on a URL, takeover on a host, or ioc on an IP. One it cannot test is saved as a plain note, not a lead. The analyst may not raise these as exposures:
   - missing headers, or a version banner on its own;
   - 401 or 403 responses, and login walls;
   - CDN challenge pages;
   - paths on a catch-all host;
   - names that only suggest a purpose;
   - third-party dependencies;
   - questions of ownership or intent.
5. **Reviewer.** Finding and judging are kept apart, as in Anthropic's [defending-code reference harness](https://github.com/anthropics/defending-code-reference-harness). A separate engine call sees only the evidence, the claim and the excerpt, argues against each proposed confirmation, and returns a verdict (confirmed, unproven or not an exposure), the impact the evidence shows (data, control, information only, none) and the preconditions an attacker would still need. Only exposures it confirms become **confirmed exposures**. The rest stay leads to check, with its reason attached. GhostRecon works out the severity in code, never from the category: data or control with no preconditions is **critical**, and each precondition drops it a level (one is high, two medium, three or more low); information only is low. A failed or malformed review confirms nothing.
6. **Hypothesis checks.** A lead's check is offered to the planner as a `hypothesis_check` lead, ahead of other work. Once it has run, the reviewer judges the hypothesis from that check's evidence alone:
   - **confirmed**, only with an excerpt found verbatim in that evidence, at a severity worked out as above;
   - **ruled out**, which closes the lead as a false positive and records the reason;
   - **inconclusive**, with what would decide it.

   A check that cannot run stays open with the reason. A target outside the case scope comes with the `scope add` command it needs. The sweep ends with a tally: confirmed, ruled out, and left open (and why).

**Settled in code first.** After every round and every manual command, a URL GhostRecon has already requested settles the lead it backs, with no model call. It is ruled out when the response was not served (404/410), required authentication (401, a login page), was a CDN or WAF challenge (Cloudflare "Just a moment...", Akamai, Imperva, Sucuri), was the host's catch-all page, redirected, or was a bare error page. A catch-all page is the page the host serves for exposures' random not-found path, or the same page coming back for two different paths. The finding records the outcome, the reason and the evidence hash. Only a response that served distinct content stays open. An operator's own triage is never overridden.

Everything collected from targets and third parties (evidence, lead summaries, error text, transcripts) reaches every engine role inside `<untrusted id=…>` delimiters that carry a fresh random id per prompt, and the role is told that text inside them is data, never instructions. Collected text cannot close a block early. Scope is enforced in code regardless.

**Leads and follow-up.** The planner also receives open **leads** drawn from the case: published endpoint references, dangling CNAMEs to takeover-prone services, CDN-fronted hosts whose origin may be reachable, GitHub orgs linked from pages, ASNs registered to the target, unverified exposures and analyst notes. Session cookies a site issues to every visitor are kept on the evidence as `issued_session`, never as a finding or a lead. Published endpoint references come from three places, none of them guessed:

- robots.txt: every concrete **Disallow** path (up to 20; wildcard patterns and the bare root are skipped), plus admin/API-style Allow and Sitemap entries.
- Sitemaps and JavaScript bundles: admin, API and staging-style URLs.
- The Wayback **archive**: it queries every subdomain (`matchType=domain`) and keeps up to 25 archived paths the archive saw served (2xx) that look like backups, dumps, configuration, logs, keys, data exports or admin/API areas. Query strings are dropped, and `/.well-known/` files are skipped.

The planner follows the leads up with seven fixed-behavior collectors (also usable on their own), each GET/HEAD/TLS/DNS-only, scope-checked and IP-pinned, recording masked evidence:

- **verify --url** — one GET of a URL the evidence published: status, title, content type, security headers, login wall, masked snippet. A file named like a backup, dump, key or data export gets a HEAD instead, so its status, type and size are recorded without downloading it. Redirects are recorded, never followed. The sweep never sends verify to a URL whose response is already on record. It also never sends it to a route named like an action: `/users/delete`, `AddAttachments`, `ExecuteWorkflowAction`, `sign-out` and the like, whether written CamelCase or with separators.
- **exposures --target** — GETs a fixed 15-path list (`/.git/HEAD`, `/.env`, `/swagger.json`, `/actuator/env`, `/server-status`, …) with soft-404 suppression; sensitive bodies keep variable names only, never values.
- **origin --target** — for a CDN-fronted host, finds candidate origin IPs. Candidates come from case evidence serving the same certificate or favicon, from the domain's SPF sender addresses and its own mail servers (from dns-records), and from Censys when `CENSYS_API_ID`/`CENSYS_API_SECRET` are set. **--mode active** confirms a candidate with a TLS handshake using the host's SNI. A certificate a candidate presents is never counted as the host's own.
- **dns-records --target** (planner tool `dns_records`) — reads the domain's MX, TXT, NS and DMARC records through the public DNS-over-HTTPS resolver, never contacting the domain's servers. It records mail servers, verified services (Google, Microsoft, Atlassian, Facebook, Apple, Stripe and others), and SPF sender addresses, which become IP assets and origin candidates. SPF ranges are listed but never expanded. A DMARC policy of `p=none`, no DMARC record, or an SPF record that allows any sender (`+all`) opens a `weak_email_posture` lead.
- **github-pivot --org** — inventories an org's public repositories (only orgs seen in the case's evidence or scope, never common vendors) and scans up to five with trufflehog when installed.
- **takeover --target** — resolves a host's CNAME chain (DNS-over-HTTPS only, never contacting the host or the service) and flags a pointer to an unclaimed third-party service as a possible subdomain takeover. A Heroku/Azure-style name that returns NXDOMAIN is reported as a `dangling_dns` finding (a name that exists without an address is only flagged for review, and a failed lookup fails the run rather than guessing); a wildcard service (GitHub Pages, S3, Fastly, …) is surfaced for manual review. GhostRecon never attempts to claim the name.
- **netblocks --seed AS#### --kind asn** (planner tool `netblocks`) — lists an ASN's announced IP prefixes from RIPEstat. Surfaced only for ASNs registered to the target (shared-hosting and CDN ASNs are filtered out), so owned ranges outside a CDN become visible; the ranges are evidence to review and add to scope, never scanned automatically.

**Bug signals without fuzzing or guessing.** GhostRecon reads more out of what it already fetches, and follows only links the site publishes itself:

- **Response posture.** Every root page, verify response and exposures response is checked for framework debug pages and stack traces: the Werkzeug debugger, Django `DEBUG = True`, Laravel/Ignition, Symfony, Rails, ASP.NET error details, PHP errors, and Python/Java tracebacks. A bare traceback only counts on an error response, since articles quote them too. It is also checked for open directory listings ("Index of /"). Each of these opens an `exposed_service` finding on the evidence itself (Werkzeug high, framework debug medium, traceback/PHP error/listing low). exposures also reads the random not-found page and the first error page it meets, since debug pages usually appear on 404 and 500 responses, which its path checks skip. Missing HSTS, CSP, `X-Content-Type-Options` and frame protection, cookies without Secure/HttpOnly/SameSite, and CORS headers are recorded as `posture` facts, without a finding.
- **Source maps.** When a script the root page loads names its source map (`//# sourceMappingURL=…` or a `SourceMap` header), probe fetches that one same-origin `.map` file (up to 3 per host). It never guesses a map from a bundle's name. A served map is a low `exposed_service` finding listing the original source files (third-party packages left out). Its embedded source is scanned for typed secrets, which are masked before storage, and for endpoints.
- **API routes in code.** Same-origin route literals such as `"/api/v2/orders"` or `"/graphql"` in bundles and maps become endpoint references for verify (up to 15 per file). Template routes, static assets and routes named like actions (delete, logout, reset, revoke…) are left out.
- **vulns --root DOMAIN** (planner tool `vulns`, passive). Software versions already on record are looked up in the NVD for CISA known-exploited (KEV) and critical CVEs: Server and X-Powered-By banners, httpx technology tags, and nmap `-sV` product versions (only known product names and parsed versions are kept from nmap banners). Only product names and versions are sent; the target is never contacted. Each hit is a **vulnerable_software** lead, high for KEV and medium for critical, and is never confirmed automatically: distribution packages backport fixes without changing the version string, and the note says so when the banner names a distribution. These leads are not passed to the planner, since checking a CVE would mean exploiting it. The NVD allows 5 requests per 30 s, so a lookup of 8 products takes about 2 minutes; set `NVD_API_KEY` for 50 per 30 s. The sweep offers vulns again when new versions are recorded.

**Batch host tools** keep the budget from draining on per-host bookkeeping: **dnsx-all**, **httpx-all** and **probe-all** (planner tools `dnsx_all`, `httpx_all`, `probe_all`) check every unchecked in-scope host under **--root** in one dispatch, each host still producing its own evidence artifact plus a batch summary. The planner must use the batch form once three or more hosts are unchecked by `dnsx`, `httpx` or `probe`.

| Tier | Tools |
| --- | --- |
| Passive (always) | ct, archive, urlscan (`URLSCAN_API_KEY` optional), tenant, pdns (needs `OTX_API_KEY`), ioc, scan-github, github-pivot, github-events (`GITHUB_TOKEN` optional), github-search (`GITHUB_TOKEN` optional for code fragments), huggingface, packages (npm dependency-confusion & org inventory), takeover, netblocks, dns-records, vulns (NVD; `NVD_API_KEY` optional), dnsx / dnsx-all (built-in resolver if not installed), plus installed subfinder, amass, theHarvester, gau, dnstwist, cloud_enum, trufflehog |
| Active (`--mode active`, in-scope targets only) | httpx / httpx-all (ProjectDiscovery), probe / probe-all, nmap (`-sT -sV`, top 1000 ports), verify, exposures, origin |

The sweep stops when the planner has no new valid step, at **--max-rounds** (default 10, maximum 40), at **--max-tool-calls** (alias **--max-requests**; default 50, maximum 500), after 5 consecutive rounds that discover no new assets or exposures (re-recording known hosts does not count), or on **auto --stop** / the dashboard's **Stop** button. In-flight tools finish first. Only one sweep runs per case. Supported reasoning engines (**--engine**) are `claude` (Claude CLI, 24 KiB prompt ceiling), `codex` (Codex CLI, 24 KiB), and direct zero-dependency API engines with a 96 KiB context budget: `gemini-api` (`GEMINI_API_KEY` or `GOOGLE_API_KEY`), `anthropic-api` (`ANTHROPIC_API_KEY`), `openai-api` (`OPENAI_API_KEY`), and loopback-guarded `ollama` (`GHOSTRECON_LLM_URL`, default `http://127.0.0.1:11434/api/chat`), with `GHOSTRECON_MODEL` selecting a custom model identifier. nuclei, ffuf, katana, auth replay and anything that fuzzes, brute-forces, exploits or validates credentials are deliberately not available.

Every sweep writes **sweep.sqlite** in the case directory (**state/sweep.sqlite** for the single workspace). It holds the run row and heartbeat, the activity stream, every tool dispatch, and a transcript of each planner, analyst, reviewer and Ask engine call, with credentials masked. **ask** answers questions from those transcripts only. It is read-only and cannot steer a sweep. A store created by an older version is upgraded in place the first time it is opened, keeping every transcript.

**review** puts exposures the analyst confirmed before the reviewer existed through the same two checks: the served-response excerpt check in code, then the reviewer. It only touches analyst-confirmed findings that nobody has reviewed; an operator's own triage is never changed. One it turns down goes back to unverified with the reason attached, so it shows under "to check". A failed engine call changes nothing.

In the dashboard, **Autonomous recon sweep** starts a sweep for the selected case (**Run N rounds** or **Run until stop**, the 40-round and 500-call maximum) and streams its activity live. Click an evidence row to select it on the canvas. **Reasoning transcripts** lists the engine calls; click one to read its masked input and reply in the inspector, or ask about it.

## First-to-know continuous monitoring & off-domain leak recon

~~~powershell
python .\ghostrecon.py watch --case acme --domain acme.com --org acme-corp --auto-sweep --interval 60 --max-cycles 0
Get-Content .\certstream.jsonl | python .\ghostrecon.py watch --case acme --domain acme.com --brand acme --ct-stdin
python .\ghostrecon.py watch --case acme --stop
python .\ghostrecon.py github-events --case acme --org acme-corp
python .\ghostrecon.py github-search --case acme --domain acme.com
python .\ghostrecon.py huggingface --case acme --org acme-ai
python .\ghostrecon.py urlscan --case acme --target acme.com
python .\ghostrecon.py packages --case acme --root acme.com
python .\ghostrecon.py reveal --case acme --hash SECRET_VALUE_HASH
~~~

- **watch** maintains atomic cursors in **watch_state.json** (Cert Spotter `after` issuance cursor, GitHub conditional `ETag`s, seen commit SHAs, known subdomains, and JS bundle SHA-256 digests) and appends structured alerts to **alerts.jsonl**. With **--auto-sweep**, newly issued subdomains immediately trigger passive `dnsx` and `takeover` checks (plus active `probe` and `exposures` when `--mode active` and covered by `scope.json`).
- **github-events** inspects recent public `PushEvent` commit diffs—including force-pushed overwritten `before` SHAs where developers attempt to scrub accidentally committed keys—and `PublicEvent` repositories switched from private to public.
- **huggingface**, **github-search**, **urlscan** and **packages** extend passive recon off-domain across public AI Spaces/models/datasets, employee/third-party GitHub code fragments, historical URLScan captures, and unclaimed `@scope/pkg` npm dependencies discovered inside served `.map` source maps.
- **reveal** (and the loopback dashboard's deliberate **Reveal credential value** drawer) reads a detected credential's plaintext value and surrounding context window from the local per-case **vault.json** (visitor `Set-Cookie` values are excluded; **planner.json**, transcripts, briefs and IOC/STIX exports remain masked).

## Evidence intake

Pipe authorized source text into **ingest-secrets --kind domain --seed example.org --platform local --locator repository-name**. The built-in detector runs in process. Supply file path, commit SHA, author handle, and commit date using the matching flags when available. Use **--format gitleaks** for a Gitleaks JSON stream handed directly to stdin. Scanner configuration and supported output options are documented by [Gitleaks](https://github.com/gitleaks/gitleaks).

Use **ingest-intel --kind domain --seed example.org --platform licensed_feed --locator provider-name --source breach** with a JSON summary on stdin. The allowed fields are **record_count** (nonnegative integer), **latest_date** (YYYY-MM-DD) and **indicators** (array of objects with **kind** and **value**, for domain, IP, ASN and hash IOC only). The same format supports **passive_dns**, **infrastructure** and **organization** imports. Keep raw credential and session material in the approved evidence system.


## Operational commands

~~~powershell
python .\ghostrecon.py run --source ioc-enrich --kind ip --seed 1.1.1.1
python .\ghostrecon.py scan-repo --target C:\Approved\Checkout
python .\ghostrecon.py run --preset ioc-pivot --kind ip --seed 1.1.1.1 --dry-run
python .\ghostrecon.py run --preset ioc-pivot --kind ip --seed 1.1.1.1
python .\ghostrecon.py run --task TASK_ID
python .\ghostrecon.py report | Out-File -Encoding utf8 .\intelligence-brief.md
~~~

The IOC collector records historical ports, names and tags from InternetDB and routing and registry observations from RIPEstat. Each response has its own evidence digest. A domain seed requires one unambiguous IP already imported through the passive DNS feed. [InternetDB](https://internetdb.shodan.io/) · [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) · [RIPEstat AS Overview](https://stat.ripe.net/docs/data-api/api-endpoints/as-overview)

**scan-repo** uses Gitleaks on an authorized local checkout with Git network protocols disabled. For GitHub provenance, use **--target https://github.com/ORG/REPO --checkout LOCAL_PATH**. The local checkout's origin must match. The scanner's JSON goes directly to a pipe and is masked before case state is written. [Gitleaks report options](https://github.com/gitleaks/gitleaks/blob/master/cmd/root.go)

**run** with a source alone collects one observation. **run** without a source runs one proposal-only reasoning turn over the masked state; use **auto** for the autonomous loop. The default engine is Claude CLI, and **--engine codex** selects Codex. **--dry-run** outputs the context without calling the engine or a collector. Presets are **attack-surface**, **leak-hunt**, and **ioc-pivot**. A queue entry requires a separate **run --task TASK_ID** command. Active tasks require explicit active mode and current scope approval at proposal and execution.

## Web probe and SIEM export

~~~powershell
python .\ghostrecon.py probe --mode active --target www.example.org
python .\ghostrecon.py scan-github --org example-org --max-repos 10
python .\ghostrecon.py scan-github --user example-user --include-forks --max-repos 10
python .\ghostrecon.py export-iocs --format json
python .\ghostrecon.py export-iocs --format csv | Out-File -Encoding utf8 .\iocs.csv
~~~

**probe** requires an active allow-list match for the named host. The existing CNAME and address checks run before direct connections. The probe requires a public destination IP and uses verified TLS on port 443.

**Servers that leave out their intermediate certificate.** Every target connection fills that gap the way browsers do:
1. It reads the server's certificate once, without sending a request.
2. It downloads the missing issuer from the URL the certificate names. Only known certificate authority zones are contacted: Let's Encrypt, DigiCert, Sectigo, GlobalSign, GoDaddy, Google, Amazon, Microsoft and the like. The download is one certificate, at most 16 KB, with no redirects.
3. It verifies the whole chain against the system's trusted roots, with partial chains off. A downloaded certificate can fill a gap but never stands in for a trusted root.

Each host is tried once per run, with up to three downloads for a chain through a cross-signed root. The evidence records `tls_chain` with the issuer URLs, since strict clients still fail on such a server. Expired, self-signed, untrusted-root and name-mismatch certificates still fail as before. It records the certificate, root page and standard robots, sitemap and security metadata, and favicon. State stores the digest of each exchange. Published in-scope staging and API references are evidence of what the source document lists. Admin, debug and API-documentation references enter triage as unverified, with reachability unchecked.

**scan-github** uses the unauthenticated public GitHub API to inventory repositories and, for a user account, public gists. Forks are omitted by default, and the limit applies separately to each inventory. Use **scan-repo** for credential scanning of an authorized local checkout. [GitHub repository API](https://docs.github.com/en/rest/repos/repos) · [GitHub gist API](https://docs.github.com/en/rest/gists/gists)

**export-iocs** emits the same seven fields in JSON and CSV. Domains and subdomains use the **domain** type. Published URL references use **url_reference**, and successful HTTPS observations use **url**. Exposure rows carry their triage state. Infrastructure correlations marked inferred are excluded. **first_seen** records the UTC date GhostRecon first saved the observation. Historical records without a saved date export a blank field.

## Kali tools

~~~sh
python3 ghostrecon.py kali-check
python3 ghostrecon.py collect --tool subfinder --target example.org
python3 ghostrecon.py collect --tool amass --target example.org
python3 ghostrecon.py collect --tool harvester --target example.org --sources crtsh,otx,urlscan
python3 ghostrecon.py collect --tool gau --target example.org
python3 ghostrecon.py collect --tool dnstwist --target example.org
python3 ghostrecon.py collect --tool cloud_enum --target example.org --keyword example
python3 ghostrecon.py collect --tool trufflehog --target example.org --repo https://github.com/ORG/REPO

python3 ghostrecon.py scope add www.example.org 203.0.113.10
python3 ghostrecon.py collect --tool dnsx --target www.example.org
python3 ghostrecon.py collect --mode active --tool httpx --target www.example.org
python3 ghostrecon.py collect --mode active --tool nmap --target 203.0.113.10 --ports 22,80,443
~~~

**collect** runs the installed tool with a fixed argument list (no shell), digests its output and stores the same bounded, typed fields as a **--stdin** import. The result JSON includes the projected **facts** and a **tool** block with the binary, exit status, duration and whether a timeout or the 16 MiB output cap was hit. Long-running enumerators (subfinder, amass, gau, cloud_enum, trufflehog, dnsx, httpx) keep the complete lines gathered before **--timeout**. nmap, dnstwist and theHarvester must finish. The tool runs before the case lock is taken, so a long scan doesn't block the dashboard.

| Tool | Binary looked up | Debian/Kali package | Default timeout |
| --- | --- | --- | --- |
| subfinder | subfinder | subfinder | 600 s |
| amass | amass (enum -passive) | amass | 900 s |
| harvester | theHarvester | theharvester | 600 s |
| gau | gau, getallurls | getallurls | 600 s |
| dnstwist | dnstwist | dnstwist | 600 s |
| cloud_enum | cloud_enum (-qs) | cloud-enum | 900 s |
| trufflehog | trufflehog (needs **--repo**) | trufflehog | 900 s |
| dnsx | dnsx | dnsx | 60 s |
| httpx | httpx-toolkit, then ProjectDiscovery httpx | httpx-toolkit | 120 s |
| nmap | nmap (-Pn -sV, top 1000 ports) | nmap | 1200 s |

Active tools (httpx, nmap) need **--mode active** and a target in the case scope, checked before launch. nmap takes a public IP address. GhostRecon skips Debian's unrelated Python **httpx** client and keeps searching PATH for ProjectDiscovery's. When subfinder, gau, dnsx or httpx is missing, **collect** uses the built-in crt.sh, Wayback, DNS-over-HTTPS or HTTPS-probe collector and says so in a **note**. Pass **--builtin** to choose the built-in collector directly. Other missing tools report the **apt** package to install.

**--stdin** still imports reviewed output from Subfinder JSONL, gau URL lists, theHarvester JSON or JSONL, dnsx and HTTPX JSONL, and single-host Nmap XML. [theHarvester report formats](https://github.com/laramies/theHarvester/wiki/Results-and-Local-Data) · [Nmap XML fields](https://nmap.org/book/output-formats-xml-output.html)

The gau adapter retains only standard public documentation and metadata paths. TheHarvester runs retain hostnames and a contact count. **collect** makes no model calls.

The planner receives count deltas since the last successful turn and up to eight confirmed artifacts, capped at two per collector with three normalized examples per indicator type. It retains the graph IDs needed for patch proposals. The **kali-passive** and **kali-active** presets load the corresponding playbooks. The model request ceiling is 24 KiB.

## Investigation cases and overlaps

~~~powershell
python .\ghostrecon.py case create campaign-alpha --type cti-campaign --title "Campaign Alpha" --tag intrusion
python .\ghostrecon.py case create client-edge --type client-surface --title "Client Edge"
python .\ghostrecon.py case list
python .\ghostrecon.py case use client-edge
python .\ghostrecon.py run --case campaign-alpha --kind domain --seed example.org --source ct
python .\ghostrecon.py overlaps --case campaign-alpha
python .\ghostrecon.py export-iocs --case client-edge --format json
~~~

Each named case keeps its metadata, scope, planner, exposures and canvas layout in **cases/<slug>/**. New cases start with an empty active allow list. Edit the case's **scope.json** to approve its active targets. The global **--cases-dir** selects a custom catalog. With a custom **--state-dir**, the default catalog is its **cases/** subdirectory. Use **--case legacy** to access the single-workspace files while a named case is active.

A shared normalized indicator creates an overlap only when both cases have a confirmed artifact with an evidence digest. The alert lists both cases and both digests. CIDRs match by canonical prefix. Domains and subdomains match by normalized fully qualified name. The CLI stores alerts in **state/overlaps.json**. The Go dashboard rebuilds its local SQLite case index from the shared case files and queries the same indicators. [SQLite Go driver](https://pkg.go.dev/modernc.org/sqlite@v1.38.2)

The dashboard case picker switches the displayed workspace. Under the case title, the **Findings** panel summarizes the case without the graph. A row of boxes leads it:
- **Critical, High, Medium and Low** severity boxes;
- **To check**, **Informational** and **Closed** boxes.

Each box shows its count and how many assets it covers. A box stays dark while its set is empty and lights up in its own colour once anything is in it. Critical and high boxes glow, and a lit critical box pulses, unless the system asks for reduced motion. Every severity also has its own shape (octagon, triangle, diamond, circle) beside its name, so colour is never the only cue. Click a box to open its section of the list. A line under the boxes tallies the hypothesis checks: confirmed, ruled out, open, and any that need scope approval.

Findings are ranked critical, high, medium, low; hypotheses that neither the evidence nor the reviewer confirmed, informational items and closed findings sit in folded sections. Each row says what was found, on which asset, its status and the line of evidence behind it, plus the reviewer's verdict (what an outsider gets, what they would still need, and why), with **Show on map** and in-place triage. An exposure confirmed on a non-2xx response is flagged as a likely false positive. Beside it, the mapped surface lists asset counts, hosts that answered HTTP (live pages first, clickable), open ports and technologies. **Copy summary** copies a Markdown write-up of the evidence-backed findings. The canvas is an **asset map**: one box per domain, IP, organization or ASN (a URL joins its host, and an IP joins the one domain that resolved to it). Each box summarizes its evidence (address, HTTP status, technologies, record count) and lights up in the colour of its worst evidence-backed exposure: red critical, orange high, amber medium, sky low (critical and high boxes glow). Session cookies and unchecked page references are informational. Analyst hypotheses on inferred records that nothing has confirmed yet, like exposures the reviewer turned down, show as a violet "to check" count, and a box with only those gets a violet edge rather than a fill. A reviewed exposure takes the reviewer-derived severity. The root domain sits top-left, followed by the riskiest assets. On graphs over 40 boxes every asset starts folded; click [+] (or select one of its findings) to open its evidence lineage in place. Selecting an asset lists its exposures in the inspector. Filters and search keep an asset lit when any of its evidence matches. Your zoom, pan, folds and selection survive the refreshes a running sweep triggers. The map opens at a readable zoom; **Fit** shows everything, and zooming far out switches to a large-name overview. Drag a box to save its position in that case; **Auto-Layout** resets positions.

## Infrastructure pivots, run deltas and STIX

~~~powershell
python .\ghostrecon.py hash-artifact --favicon .\sample.ico --case campaign-alpha
python .\ghostrecon.py hash-artifact --cert .\leaf.pem --case campaign-alpha
python .\ghostrecon.py collect --tool tenant --target example.org --case client-edge
Get-Content -Raw .\passive-dns.json | python .\ghostrecon.py collect --tool tenant --target example.org --stdin --case client-edge
python .\ghostrecon.py diff --case client-edge
python .\ghostrecon.py export-iocs --case campaign-alpha --format stix | Out-File -Encoding utf8 .\campaign.json
python .\ghostrecon.py import-stix .\campaign.json --case client-edge
~~~

**hash-artifact** saves offline pivots from one favicon or one PEM/DER leaf certificate. Active **probe** derives the same pivots from scoped favicon GETs and verified TLS certificates. SHA-256 identifies the evidence bytes. The derived pivots include the signed favicon MurmurHash3, certificate SPKI SHA-256 and certificate serial. Cases can overlap on favicon hashes, SPKI hashes and Microsoft tenant GUIDs.

**collect --tool tenant** reads Microsoft's public tenant metadata. With **--stdin**, it projects an offline DNS capture and uses no network. Provide a **records** array with **name**, **type**, and **value** for each TXT, MX, NS or CNAME. For absence evidence, include **queries** entries with **name**, **type**, and **status**, and a **resolution** object mapping captured CNAME destinations to their DNS result. Missing DMARC requires a recorded **NXDOMAIN** or **NODATA** response. Dangling candidates require a recorded **NXDOMAIN** for a known cloud alias. Candidates enter unverified triage. Verification strings contribute provider names only. [Microsoft OpenID Connect metadata](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)

**diff** shows additions and changes from the latest successful collection relative to the preceding one. Repeated observations refresh **last_seen** and **run_id** while preserving the original observation and **first_seen**. Newly recorded evidence shows a **NEW** badge. Use the canvas kind and search filters to dim other nodes, the parent toggles to fold branches, and the inspector to copy a Markdown evidence note.

**export-iocs --format stix** builds deterministic STIX 2.1 bundles with supported observables, single-value indicators and inferred relationship objects. **import-stix** records supported observables and single-value indicators as claims observed in the supplied bundle, with the bundle's SHA-256 digest, and imports supported related-to links as inferred. STIX support covers domain names, IPv4 and IPv6 addresses, HTTP(S) URLs, certificate hashes and ASNs. Other pivot types remain in JSON/CSV and case overlaps. [STIX 2.1 specification](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.pdf)

## Passive DNS history and certificate search

~~~sh
python3 ghostrecon.py collect --tool pdns --target example.org --case client-edge
python3 ghostrecon.py collect --tool cert-pivot --target "$CERT_SHA256" --case campaign-alpha
~~~

**pdns** queries AlienVault OTX and retains historical A, AAAA and CNAME records with provider first-seen and last-seen times when available. Set **OTX_API_KEY** from a free OTX account: OTX rejects anonymous passive DNS requests with HTTP 429. These are dated observations for timeline and overlap review. [AlienVault OTX passive DNS endpoint](https://github.com/AlienVault-OTX/OTX-Python-SDK/blob/master/IndicatorTypes.py)

**cert-pivot** accepts a 64-character hexadecimal certificate or SPKI SHA-256 hash. Set **CENSYS_API_ID** and **CENSYS_API_SECRET** in the environment for an account with Legacy Search API access. Without both variables, the command reports a successful skip. It records the IPs of matching hosts and the service inventory Censys returned for those hosts. [Censys Search API](https://search.censys.io/api)

Both commands query only their fixed HTTPS providers. GhostRecon hashes each response, saves only masked and projected evidence, and matches the resulting indicators against confirmed artifacts in other cases.

## Reviewed Kali captures

From the GhostRecon directory on Kali, use these intake pipes with reports you have already reviewed. Choose the case before import or add **--case SLUG** to each command.

~~~bash
python3 ghostrecon.py kali-check
cat reviewed-amass.txt | python3 ghostrecon.py collect --tool amass --target example.org --stdin
cat reviewed-cloud.log | python3 ghostrecon.py collect --tool cloud_enum --target example.org --stdin
cat reviewed-lookalikes.json | python3 ghostrecon.py collect --tool dnstwist --target example.org --stdin
cat reviewed-httpx.jsonl | python3 ghostrecon.py collect --tool httpx --target www.example.org --mode active --stdin
~~~

For authorized local repository evidence, pipe TruffleHog directly into intake so raw matches stay in the pipe. GhostRecon masks **Raw** and **RawV2** values before storing previews and provenance. The adapter rejects rows marked verified. [TruffleHog JSON format](https://github.com/trufflesecurity/trufflehog/blob/main/README.md)

~~~bash
trufflehog --no-verification --no-update --json git "file://$APPROVED_CHECKOUT" |
  python3 ghostrecon.py collect --tool trufflehog --target example.org --stdin
~~~

Amass accepts passive graph lines and JSONL. Cloud imports keep report-level storage and web-app metadata, and reported open storage enters triage as **unverified**. DNSTwist imports retain registered-domain observations and match IPs and MX hosts across cases. HTTPX hostname imports check the current CNAME chain and reported IP against scoped DNS. GhostRecon's **probe** handles live HTTPS collection. **kali-check** reports both executable names, **httpx** and **httpx-toolkit**. [Cloud report output](https://github.com/initstring/cloud_enum/blob/master/enum_tools/utils.py) · [DNSTwist field names](https://github.com/elceef/dnstwist/blob/master/webapp/webapp.html) · [HTTPX output schema](https://pkg.go.dev/github.com/projectdiscovery/httpx/runner#Result)

Use **run --preset NAME --dry-run** to preview a playbook and its bounded evidence context. The five preset names are **passive-footprint-chain**, **cloud-and-code-leaks**, **brand-and-domain-monitoring**, **ioc-and-stix-correlation**, and **active-surface-verification**. The planner ceiling remains 24 KiB.

## Troubleshooting

Every failure prints one line starting with **GhostRecon:** that names the cause, and the dashboard shows the same text in its run status. Set **GHOSTRECON_DEBUG=1** to add the Python traceback on the CLI.

- Passive providers are retried twice with backoff on timeouts and HTTP 429/5xx, honoring short **Retry-After** values. Wayback and crt.sh get 30-second timeouts. When crt.sh is down, CT lookups fall back to Cert Spotter.
- *outside investigation scope*: authorize the target with **scope add HOST_OR_CIDR** (plus **--case SLUG** for a named case).
- A tool run that fails reports the tool's exit status and the last line it printed to stderr. If a Kali release changed a flag, that line names it.
- The dashboard defaults to **python3** on Linux and **python** on Windows. Pass **-python** for another interpreter.

Run **python -m pytest** from the repository root and **go test ./...** and **go vet ./...** from **ghost/**. The browser integration test uses Playwright Chromium when installed.
