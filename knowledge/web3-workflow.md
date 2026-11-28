# Web3 audit track

Local smart-contract auditing for contests (Code4rena, Sherlock, Cantina,
**CodeHawks First Flights** to start). No live target, no geo-block, no WAF — you
get the code and audit it locally, which is why it sidesteps the web2 access
walls. Reuses the harness state layer (hypotheses / findings / dashboard).

> The gate is unchanged: **a finding needs a runnable `forge` PoC that proves
> impact.** No PoC, no submission. Budget $0 early — contests are competitive.

## One-time setup
1. Install **Foundry**: https://getfoundry.sh then `foundryup` (gives you `forge`).
2. Pick a contest and read its rules — especially any **AI-assisted-submission**
   policy (some restrict or require disclosure), the scope, and the severity bar.

## Per-contest workflow
```
# 1. Quarantine the contest code (untrusted repo in its own dir)
python -m harness web3 init <contest> --git <repo-url>

# 2. Map the attack surface -> seeds hypotheses for risky functions + invariants
python -m harness web3 map <contest> web3/contests/<contest>/src

# 3. See the shortlist / plan
python -m harness --db data/harness.db dashboard      # <contest> shows as a program
python -m harness web3 checklist                      # the vuln classes to reason through

# 4. Hunt: read each risky function against the checklist (Claude does this with you),
#    form a concrete hypothesis of a broken invariant.

# 5. Prove it: write a Foundry PoC test and run it
python -m harness web3 test web3/contests/<contest> --match testPoC

# 6. Only with a PASSING PoC that shows impact, write it up
python -m harness web3 report <finding_id>            # smart-contract report template
```

## What the tooling does vs. what you + Claude do
- **Tooling:** maps contracts/functions, flags risk signals (reentrancy, missing
  access control, delegatecall, unchecked math), extracts invariants, runs the
  PoC, tracks state, drafts the report.
- **Claude:** reads the Solidity, reasons about invariants and the checklist,
  proposes concrete bugs, and writes the Foundry PoC — iterating until it proves.
- **You:** install Foundry, pick the contest, run it, judge, and submit.

## Honest caveats
- The mapper is heuristic (regex) — risk flags are **leads to verify**, and it
  can over-flag. Read the code; don't trust a flag.
- Subtle DeFi logic bugs are hard; Claude can be confidently wrong. The PoC is
  the arbiter, always.
- Contests are saturated and dupe-heavy. This is skill-building with upside, not
  a paycheck. One verified finding beats fifty theories.
