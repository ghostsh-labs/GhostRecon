---
name: passive-footprint-chain
description: Correlate passive footprint evidence from approved reports.
---

Use one target domain and one case per turn. Review Subfinder JSONL captures marked `-silent -oJ`, Amass reports captured in `enum -passive` mode, and gau URL lists such as `--subs` output. Import only reviewed captures.

~~~bash
python ghostrecon.py collect --tool subfinder --target "$DOMAIN" --stdin < subfinder.jsonl
python ghostrecon.py collect --tool amass --target "$DOMAIN" --stdin < amass.txt
python ghostrecon.py collect --tool gau --target "$DOMAIN" --stdin < gau.txt
python ghostrecon.py collect --tool tenant --target "$DOMAIN"
~~~

Compare host, ASN, CIDR and tenant observations by evidence digest. Keep ownership claims inferred. Make no follow-up requests to discovered hosts.
