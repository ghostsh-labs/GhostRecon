---
name: remediation-review
description: Review a supplied fix for a known finding against its intended security guarantee and existing regression coverage. Use for bounty remediation or maintainer retest notes.
---

# Review a proposed remediation

Identify the original finding, the affected version and the proposed fixed revision. Write down the behavior the fix promises in one sentence. If the report says a revoked session stayed valid, for example, the guarantee is that revocation takes effect at the next protected operation.

1. Compare the supplied revisions for the affected component. Cite where the new check runs, what input it uses, and how failure is handled. Distinguish a change to the underlying behavior from a change to logging or error presentation.
2. Review the existing regression tests for that guarantee. Record the fixture, asserted result, and whether you read the test or observed it pass. Run relevant tests only in a trusted project checkout. Use supplied test output when reviewing an unfamiliar third-party package.
3. Track release evidence separately. A source fix, a passing test and a deployed fixed version answer three different questions. Where the deployed build is unknown, say so.

Return a retest note identifying the fix revision, relevant lines, test evidence, and residual uncertainty. A patch with no release evidence can support “addressed in source” while deployment remains unconfirmed.

Adapted from the revision-comparison portion of ARTEX `patch-diff`. The upstream skill credits zhaoxuya520/reverse-skill.
