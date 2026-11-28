---
name: idor-hunting
description: Methodology for finding IDOR / BOLA / tenant-isolation bugs (accessing another user's or org's object). Use when hunting authorization bugs on a web/API target, reviewing an endpoint that takes an object id, or planning an authz test with two accounts.
---

# IDOR / BOLA hunting

The highest-yield class for a solo hunter: one object reference that isn't scoped
to the caller. Needs two of your own accounts (A, B) + the target's own test ids.

## Where it hides
- Any endpoint with an **object id** in the path, query, body, or a header:
  `/orders/{id}`, `?user_id=`, `{"accountId": "..."}`, `X-Account-Id:`.
- **Sub-resources** that re-use a parent's auth: `/orders/{id}/items`,
  `?include=invoice`, `expand=`, `?with=workspace` — the parent is checked, the
  child isn't.
- **Second-order / indirect**: an id you control in one call surfaces in another
  (export, webhook, notification, search, bulk endpoint).
- **Non-obvious ids**: UUIDs/hashes don't make it safe — unguessable ≠ authorized.
  You prove it with YOUR two accounts, not by guessing.
- **Mass/batch & GraphQL**: list endpoints, `node(id)`, batched queries that skip
  the per-object check.
- **State-changing IDOR**: PUT/PATCH/DELETE on another user's object (higher impact
  than read).

## How to hunt (with the harness)
1. Capture A's authenticated traffic (`pw capture` / HAR) → the endpoints + A's ids.
2. `sessions`/`pw identities` → identities.<prog>.yaml (A, B, anon).
3. `authz` differ: it replays A's requests as **B and anon** and flags where B/anon
   get A's data — with **semantic leak detection** (B's response contains A's ids
   even if the body differs). Add `owner_markers` = A's user id / email / object ids.
4. Variants: id-swap (A's id into B's request), param-expand (`include*`=true to pull
   sub-resources), surface-swap (`/v1`↔`/v2`, `/api`↔`/rest`) for an endpoint variant
   that forgot the check.

## Confirm it's real (not a false positive)
- The leaked object must genuinely belong to A, not shared/public data.
- Semantic leak > byte-equality: look for A's **identifiers/PII** in B's 2xx body.
- Safe behavior is 403/404; a 200 with A's private data is the bug.

## PoC (`poc idor`)
Two sessions, show B reading/altering A's object and the leaked sensitive fields.
State impact: whose data, how many, what an attacker gains.

## Scope discipline
Use only your own accounts and the program's provided test entities — never a real
user's data. On a program that gives test ids (e.g. Wolt's test user/venue), target
those as "the victim you own."
