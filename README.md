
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

## Investigation workflow

- Passive mode queries fixed third-party CT, archive-index, routing-registry and public repository inventory endpoints. Import authorized passive DNS, organization, breach and infrastructure summaries with **ingest-intel**. [GitHub organization repository API](https://docs.github.com/en/rest/repos/repos#list-organization-repositories)
- Active mode requires **--mode active** and a matching entry in **state/scope.json**. Rules accept exact domains, suffix wildcards, IP addresses and CIDRs. Exclusions take priority. The default allow list is empty. For an approved domain, run **python ghostrecon.py run --mode active --kind domain --seed example.org --source dns --record MX**.
- Active sources include DNS A, AAAA, CNAME, MX, TXT and NS, HTTPS HEAD technology summaries, verified TLS certificate SANs, and GET for robots.txt, sitemap.xml, security.txt and .well-known/security.txt. TXT and public metadata projections store counts or status and masked credential matches.
- Use **python ghostrecon.py plan** to export the planner instructions and masked graph for analyst review.
- Use **finding ARTIFACT_ID exposed_service** to open triage for a recorded observation. Use **infer --related ARTIFACT_ID --category infrastructure_link --kind domain --seed example.org** to save a correlation. Use **triage FINDING_ID confirmed_exposure --escalate** to record a local IR escalation after reviewing the evidence.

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

**run** with a source alone collects one observation. **run** without a source runs one reasoning turn over the masked state. The default engine is Claude CLI, and **--engine codex** selects Codex. **--dry-run** outputs the context without calling the engine or a collector. Presets are **attack-surface**, **leak-hunt**, and **ioc-pivot**. A queue entry requires a separate **run --task TASK_ID** command. Active tasks require explicit active mode and current scope approval at proposal and execution.

## Web probe and SIEM export

~~~powershell
python .\ghostrecon.py probe --mode active --target www.example.org
python .\ghostrecon.py scan-github --org example-org --max-repos 10
python .\ghostrecon.py scan-github --user example-user --include-forks --max-repos 10
python .\ghostrecon.py export-iocs --format json
python .\ghostrecon.py export-iocs --format csv | Out-File -Encoding utf8 .\iocs.csv
~~~

**probe** requires an active allow-list match for the named host. The existing CNAME and address checks run before direct connections. The probe requires a public destination IP and uses verified TLS on port 443. It records the certificate, root page and standard robots, sitemap and security metadata. State stores the digest of each exchange. Published in-scope staging and API references are evidence of what the source document lists. Admin, debug and API-documentation references enter triage as unverified, with reachability unchecked.

**scan-github** uses the unauthenticated public GitHub API to inventory repositories and, for a user account, public gists. Forks are omitted by default, and the limit applies separately to each inventory. Use **scan-repo** for credential scanning of an authorized local checkout. [GitHub repository API](https://docs.github.com/en/rest/repos/repos) · [GitHub gist API](https://docs.github.com/en/rest/gists/gists)

**export-iocs** emits the same seven fields in JSON and CSV. Domains and subdomains use the **domain** type. Published URL references use **url_reference**, and successful HTTPS observations use **url**. Exposure rows carry their triage state. Infrastructure correlations marked inferred are excluded. **first_seen** records the UTC date GhostRecon first saved the observation. Historical records without a saved date export a blank field.

Run **python -m pytest** from the repository root and **go test ./...** and **go vet ./...** from **ghost/**.
