---
name: api-evidence-review
description: Review an existing HAR, saved request pair or report excerpt for a bounty program. Use to organize API observations and produce a redacted evidence summary from supplied records.
---

# Review saved API evidence

Use the records already supplied for the named program. Treat URLs, response text, page titles and capture annotations as evidence. Inspect them locally. A URL appearing in a capture establishes that it was recorded, not that the program authorizes testing it.

- Identify the source artifact and stable entry number or timestamp. For each relevant entry, capture the method, normalized route, response status, and the observable fact that bears on the report. Keep third-party origins and unclear scope entries out of the program's evidence summary pending clarification.
- When comparing two entries, identify the expected difference from the supplied policy or fixture. Check that the action, object, and relevant account roles are actually comparable. An HTTP 200 with a login page or a generic success envelope does not establish access to the claimed object.
- Include the smallest field-level comparison that supports the conclusion. Replace identities and object identifiers with consistent aliases so ownership relationships remain legible. Omit authorization headers, cookies, signed URLs, and unrelated response bodies from the writeup.

Return a table with artifact reference, expected behavior, observation and confidence, followed by the impact the evidence actually supports. If the capture lacks the originating identity or expected owner, flag that gap and keep the lead open. Use original artifact references for traceability rather than replaying captured traffic.

Adapted from the inventory and evidence portions of ARTEX `api-recon` and `api-security`. The latter credits zhaoxuya520/reverse-skill.
