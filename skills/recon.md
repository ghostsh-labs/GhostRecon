# Skill: recon

Purpose: turn a vague objective into specific, falsifiable hypotheses. This is a mapping and
reasoning step, not a scanning step.

In scope only. Prefer passive and low-touch observation. Every output of this skill should be a
hypothesis or a next task, never "run a scanner against everything".

## Method

1. **Map the authorized surface.** From the scope and objective, enumerate the application's
   trust boundaries: authentication, session, the multi-tenant/ownership model, roles and
   privilege levels, server-side fetches, file/parsing seams, and any state machine
   (invite → accept, draft → publish, order → refund).
2. **Name the trust assumptions.** For each boundary, write what the system must be assuming to
   be safe (e.g. "the server re-checks that the object id belongs to the caller's org", "the
   JWT signature is verified with a fixed algorithm", "the image-fetch URL can't point at
   internal metadata").
3. **Convert each assumption into a falsifiable hypothesis.** A good hypothesis names the
   mechanism and the expected-vs-feared behavior, so a single later task can confirm or kill it.
   Bad: "there might be IDOR somewhere". Good: "the `/api/v2/reports/{id}` read does not verify
   org ownership, so a user in org A can read org B's report by id".
4. **Prioritize by leverage.** Rank hypotheses by impact × plausibility × how cheaply one
   in-scope observation could test them. Queue the top few as child tasks with the fitting
   skill (`idor`, `ssrf`, `auth-jwt`, …).

## Output for this turn

Mark the recon task `completed`, add the hypotheses you derived (`new_hypotheses`), and spawn
the highest-leverage hypothesis as a `new_task` at the next depth with the right skill. If the
objective is too vague to map, add a single narrower recon task and say what information would
unblock it.
