
# GhostRecon architecture

The CLI handles validation, network access and persistence. The loopback Go dashboard accepts same-origin JSON and passes fixed commands to Python. Go intake and agent both validate mode and source. Python validates scope and pins direct TLS and HTTPS connections to addresses checked by policy.

| Record | Purpose |
| --- | --- |
| Seed | Domain, organization, ASN, IP, email or hash IOC |
| Pivot intent | One source, question and mode linked to a seed |
| Confirmed artifact | Observed exchange, TLS certificate or offline input backed by SHA-256 |
| Inferred artifact | Analyst correlation linked to an existing artifact |
| Exposure finding | Triage status and audit history linked to an artifact |

Passive collectors resolve only fixed providers. Rediscovered URLs never enter the transport. Active direct connections require scope validation of the host, CNAME chain and final address. Traffic uses port 443 and validates the scoped TLS name. DNS queries use a fixed third-party endpoint. [Google Public DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json)

The transport constructs only GET and HEAD requests using fixed request shapes and observes redirects without following them. A case lock serializes runs and enforces at least one second between request starts per case.

Evidence stays in memory while the collector extracts typed facts and masks detected credentials. The digest covers the bounded HTTP exchange (status, headers and body), DER certificate, or imported bytes. State files are replaced atomically. Evidence is published before linked findings. Triage changes record an audit entry. IR escalation requires a confirmed exposure. A confirmed artifact attests to the observation, while attribution and credential validity require separate analyst judgment.

**state/scope.json** holds authorization rules. **state/planner.json** and **state/findings.json** are created on the first write. The planner receives bounded counts, deltas, IDs and normalized samples from masked evidence. A single reasoning turn (**run** without a source) may tag existing pivot intents, propose inferred links and queue typed tasks for operators to run by ID. The autonomous recon sweep (**auto**, `harness/sweep_engine.py`) is the planner → worker loop. Each round the recon planner picks tools and targets, code validates every intent against the tool registry, discovered assets and case scope, and three workers execute them through the same collection commands (which recheck scope). An analyst pass then records inferred observations and unverified exposure leads. Sweep runs, activity, tool dispatches and masked engine transcripts live in the case's **sweep.sqlite**, which the Go dashboard reads for its live activity stream, transcript inspector and read-only Ask route; it launches and stops sweeps as background `ghostrecon.py auto` processes. The dashboard continues to delegate fixed collection commands. Named cases replace the default scope and evidence paths with files under **cases/<slug>/**. The Python case registry owns those files and updates its overlap alerts after a case write. The Go server projects the case catalog and confirmed indicators into a migrated SQLite index and matches them on type and normalized value. Canvas positions stay in the case layout file.
