---
name: source-evidence-review
description: Triage an existing bounty lead against supplied source code. Use when a report needs source citations, a production-reachability check, or a duplicate assessment.
---

# Review source evidence

Start from the lead's specific claim. Record the program, the source revision, the claimed behavior, and the condition under which the application should prevent it. Keep the result tied to that revision.

- Read the cited implementation and its first-party caller. Identify the production entry point and any shared middleware, configuration or framework behavior that determines the outcome. Cite the lines that support each conclusion. Mark deployment settings that the checkout cannot establish as unknown.
- Check the strongest alternative explanation. For example, if a handler appears to omit an ownership check, inspect the route registration and the object-loading helper before drawing a conclusion. Record contrary evidence as carefully as supporting evidence.
- Compare the affected component, missing guarantee and consequence with existing leads for the same program. Two routes sharing one defective helper may belong in one report. Similar titles alone are weak evidence of a duplicate.

Return a short assessment with the lead ID, revision, decisive file and line references, disposition, and any missing fact. Use “supported by source,” “contradicted by source,” or “inconclusive.” Describe runtime impact only to the extent supported by existing evidence. Leave the stored finding status alone when the user asked only for an assessment.

Adapted from ARTEX `codeaudit` for local evidence review. The upstream skill credits Capital One’s VulnHunter and bug-bounty-hunting-prompts.
