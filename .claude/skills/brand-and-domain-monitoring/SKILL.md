---
name: brand-and-domain-monitoring
description: Review registered lookalike evidence and passive DNS posture.
---

Use a reviewed DNSTwist registered-domain capture in `--registered --format json` format. Import captured TXT, MX and CNAME records through the tenant adapter. Match IP and MX observations to other cases and keep attribution inferred.

~~~bash
python ghostrecon.py collect --tool dnstwist --target "$BRAND_DOMAIN" --stdin < reviewed-lookalikes.json
python ghostrecon.py collect --tool tenant --target "$BRAND_DOMAIN" --stdin < passive-dns.json
python ghostrecon.py overlaps
~~~

Treat lookalike observations as leads. Maintain unverified triage for reported dangling names and route any follow-up to the operator.
