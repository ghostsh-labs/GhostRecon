---
name: ioc-and-stix-correlation
description: Enrich incident observables and review evidence-backed overlaps.
---

Choose one recorded IP or certificate. Compare provider observations and STIX bundle claims using case evidence digests.

~~~bash
python ghostrecon.py run --source ioc-enrich --kind ip --seed "$OBSERVED_IP"
python ghostrecon.py hash-artifact --cert "$REVIEWED_CERTIFICATE"
python ghostrecon.py import-stix "$REVIEWED_BUNDLE" --case "$CASE_SLUG"
python ghostrecon.py overlaps --case "$CASE_SLUG"
~~~

Use the matching artifact and evidence digest from each case. Keep infrastructure ownership and attribution hypotheses inferred.
