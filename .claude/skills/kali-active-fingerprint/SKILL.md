---
name: kali-active-fingerprint
description: Review one approved host through GhostRecon's guarded collectors.
---

Require explicit active mode and confirm the host in the case allow list. Use `collect --tool dnsx` for guarded DNS observation and `collect --tool httpx` for pinned HTTPS and certificate evidence. Keep discoveries as references until an analyst reviews them. Import reviewed Nmap XML for an approved IP only when ownership is established. Skip service inventory on shared CDN addresses. Queue any follow-up for operator review.
