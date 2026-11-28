---
name: active-surface-verification
description: Verify one explicitly allow-listed HTTPS asset.
---

Require active mode and an allow-list match for one host. For previously reviewed HTTPX JSONL captures, `-json`, `-title`, `-tech-detect`, `-status-code` and `-tls-grab` are the expected report fields. GhostRecon verifies the reported IP against the scoped CNAME chain. Use the pinned GhostRecon probe for live evidence.

~~~bash
python ghostrecon.py collect --tool httpx --target "$APPROVED_HOST" --mode active --stdin < reviewed-httpx.jsonl
python ghostrecon.py probe --target "$APPROVED_HOST" --mode active
~~~

Review the HTTPS status, technology labels, certificate hashes, favicon MurmurHash3 and TLS SPKI from masked artifacts. Keep references to additional hosts or endpoints for operator review.
