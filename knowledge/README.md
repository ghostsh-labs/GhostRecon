# Knowledge base — how real bugs get found

A growing library of **methodology** distilled from disclosed reports (HackerOne
Hacktivity, writeups, our own runs). We capture *patterns and techniques* — how a
class of bug is located, confirmed, and PoC'd — never copied report text.

## Layout
- `knowledge/<target>-*.md` — what we learned auditing each target (Base Everest, Omarchy, Wolt).
- `knowledge/patterns-*.md` — per-class pattern notes (the raw notes).
- `knowledge/web3-workflow.md` — step-by-step contract-audit workflow.
- `knowledge/history-2026-11.md` — the dated project diary (decisions, what was built when).
- `.claude/skills/<class>-hunting/SKILL.md` — the distilled, loadable **skill** for
  that class (what you/the agent actually use while hunting).

## The mining loop (ongoing)
When we study a disclosed report or finish a run, capture it in this format and,
if it adds a reusable technique, fold it into the matching skill:

```
## <short title>  (class: idor | ssrf | auth | logic | ...)
- Target shape: <what kind of endpoint/feature it was>
- Tell: <the signal that revealed it>
- Technique: <the exact steps to find/confirm it>
- PoC shape: <how impact was proven>
- Generalizes to: <where else this pattern applies>
```

## Current skills
- `idor-hunting` — IDOR / BOLA / tenant isolation (our #1 class; Wolt-relevant).
- `ssrf-hunting` — SSRF incl. blind (pairs with `harness.oob`).
- `auth-jwt-hunting` — auth/session/OTP/JWT and privilege boundaries.
- (add: business-logic, xss, info-disclosure, graphql, web3-defi as we mine more.)

## Rule
Patterns, not transcripts. One short quote max if ever needed, attributed.
The gate is unchanged: every lead needs a working PoC before it's a finding.
