# Finding deduplication

**Status — proposed for operator review.** The purpose is to catch a second report of the same issue within a verified bounty program before someone attests to it or exports it. Similarity proposes pairs for a person to compare. Only an explicit operator decision establishes a duplicate.

## What enters the embedding

Build one embedding per finding from three labeled fields, in a fixed order. Keep the three redacted values alongside the vector so the operator can see exactly what was compared.

| Field | Proposed source and redaction |
|---|---|
| Title | The writer saves the title in `payload.summary`. Retain the issue description in generic terms. |
| Issue summary | The current writer has no separate issue-summary field. Use a short description of the affected behavior and impact. Locally extract it from `payload.rationale` only when it can be expressed in approved terms, or ask the operator for a sanitized summary. |
| Affected component | Use an operator-approved component label such as “account export.” A local mapping may translate a known route to that label. An unmapped endpoint needs a label. |

**Redaction rule.** Construct the three values locally from approved issue, behavior, impact, and component terms. Never pass through arbitrary source strings. Discard URLs, query strings, free-form path segments, account or tenant identifiers, names, email addresses, secret values, and quoted evidence. Omit receipts, cookies, headers, excerpts, and response bodies from extraction and embedding altogether. This rule also covers sensitive content copied into a title or rationale. If a field cannot be safely described, show “Sanitized description needed” and pause the check. The proposed first release uses a local embedding model. Record the model, redaction version, and input digest with the fingerprint.

## Program identity and candidate set

Introduce a stable local program ID. At intake, the operator links the intake to an existing verified program or creates one and records its identifying reference. For a platform program, verify the platform and canonical program listing together. An operator can confirm a documented rename as an alias. For a private program, use an operator-declared stable ID with a local reference to its authorization. Record who verified the association and when. A matching display name, target host, or platform handle can suggest a link but cannot authorize one.

This matters because intake inserts a fresh company row and currently passes the display name as the handle. Several intakes can point to the same verified program while retaining their separate company rows, scope, policy, and task targets. Unverified or ambiguous identities show “Program identity needed.” Search waits for resolution and reveals no candidates from other programs. [Current intake](../intake/intake.go)

Compare against other fingerprinted findings in that verified program, across tasks and review states, including previously dismissed findings with their status visible. Exclude the finding itself. Use pgvector in a **dedicated finding fingerprint table** keyed by finding ID and fingerprint version. The existing 1,536-dimensional `knowledge_chunks` vectors and HNSW cosine index belong to document retrieval and can include global documents. Reuse the extension and cosine distance operation. Start with an exact cosine scan within the program and compatible model version, so a global nearest-neighbor cutoff cannot hide an in-program match. [Current vector schema](../db/schema.sql)

## Writer hook and review timing

In `agent.workLive`, the hook is the successful evidence-backed `AddNode(..., "finding", "pending_review", ...)` branch that returns `findID`, immediately before the `proves` edge is written. Persist a durable check request with the new finding in the same transaction. Run embedding after commit against the saved finding ID. Facts and demoted claims bypass this path. [Current writer](../agent/roles.go)

The finding and its evidence remain readable during a check or retry. Both acceptance and export must wait for a completed, current check. The browser currently builds its text download from a snapshot. An authoritative export check would therefore need a fresh server-side eligibility decision at download time, including for filtered selections. Once checked, the existing general summary may include review-required findings with their actual labels. Only eligible accepted findings can appear as submission-ready. [Current acceptance route](../server/findings.go) · [Current summary download](../server/ui/workspace.js)

Serialize final candidate recording and acceptance for a verified program. Before sign-off, recheck for program findings added or re-fingerprinted since the candidate snapshot, including unfinished checks. Two concurrent findings must be compared before both can pass. Save unordered candidate pairs once per fingerprint version. A retry resumes the saved work without creating a second decision or running an agent step.

## Reading a match

These are **provisional thresholds for calibration**. Cosine similarity measures proximity of the redacted descriptions. A score of 0.94 is not a 94% probability of duplication.

| Cosine similarity | Operator experience | Effect on sign-off |
|---|---|---|
| Below 0.80 | No similarity notice for that pair | No hold |
| 0.80 to below 0.92 | “Similar prior finding” with Compare | Advisory |
| 0.92 and above | “Possible duplicate · compare before accepting” | Resolve the pair before acceptance or submission-ready export |

Show the prior finding ID, task, recorded date, and review status. **Compare** opens both records, with the three sanitized fields side by side and links to their stored evidence. Highlight literal matching terms and component labels separately from the overall vector score. A shared component can produce a high score for two distinct defects. Before enabling the blocking band, use operator-labeled pairs to measure missed duplicates and distinct findings incorrectly held for review. Lowering a cutoff increases review volume. Raising it lets more similar pairs through. Record the threshold version used for each comparison.

## Operator decisions and acceptance

**Mark duplicate** links the newer finding to the selected prior finding. **Keep distinct** clears the warning for that pair and those fingerprint versions. Record the decision as an append-only fact with both finding IDs, the comparison versions, the self-reported operator, time, and optional reason. Preserve both records and their evidence. Any correction appends a superseding decision. Keep links within the verified program and prevent cycles.

A marked duplicate **stays pending review with a duplicate link**. A legacy row keeps its legacy state. The UI can display “Duplicate of #123” alongside the review state. The acceptance transaction checks the current disposition and returns 409 for an active duplicate link or an unresolved strong match. It writes neither an acceptance nor an acceptance event on refusal. Submission readiness must also exclude active duplicates on the server. If a backfill flags an already accepted finding, retain the historical attestation and hold submission-ready export until the strong match is resolved. This prevents a repeat submission without discarding a valid observation or its review history. [Current readiness projection](../db/migrations/001_finding_review.up.sql)

## First findings and backfill

The Phase 3 production migration found zero findings. The first real finding after dedup launches takes the writer path above. With verified identity, safe fields, and no prior candidate, it completes with zero matches and still requires ordinary human acceptance. Intake establishes program identity only.

At rollout, also enumerate findings created **between Phase 3 and dedup deployment**. Process them per verified program, in stable order, through the same redaction and comparison path. Resume by finding ID and version after interruption. Keep the affected program's checks incomplete until its backlog has been compared. A changed model, redaction rule, or program association requires a new comparison before sign-off or export. Retain earlier decisions as history and expose any pair needing fresh review.
