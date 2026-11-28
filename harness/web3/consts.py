"""Smart-contract vuln-class checklist (the hunt reference) + SC report template.

The checklist is what the hunter reasons each risky function against. These are
the classes that actually win audit contests - logic/accounting over exotic
low-level bugs.
"""

VULN_CHECKLIST = [
    ("access-control", "Missing/incorrect authorization on a state-changing or privileged function; "
                       "initializer callable twice; role/owner set wrong."),
    ("accounting", "Share/balance accounting breaks: deposit/withdraw/mint/burn math, "
                   "first-depositor/share-inflation, fee rounding, dust, off-by-one."),
    ("rounding-precision", "Rounding in the attacker's favor; division before multiplication; "
                           "precision loss that compounds or is drainable."),
    ("reentrancy", "External call before state update (CEI violation); cross-function / read-only "
                   "reentrancy; missing nonReentrant where value moves."),
    ("oracle-price", "Spot-price / manipulable oracle; flash-loan-skewable TWAP window; "
                     "stale or unchecked price feeds."),
    ("flash-loan", "Invariant that holds only without a flash loan; single-tx manipulation of "
                   "balances, votes, or collateral ratios."),
    ("input-validation", "Unvalidated amounts/addresses; zero-address; unchecked return of transfer; "
                         "fee-on-transfer / rebasing token assumptions."),
    ("slippage-deadline", "Missing slippage/deadline on swaps -> sandwich/MEV or stuck funds."),
    ("dos", "Unbounded loop over user-controlled array; griefing that bricks a function; "
            "funds permanently frozen."),
    ("signature", "Replayable signatures (no nonce/chainid/domain); ecrecover(0); permit misuse."),
    ("upgrade-proxy", "Uninitialized implementation; storage-collision on upgrade; "
                      "unprotected upgrade/delegatecall."),
]

SC_REPORT_TEMPLATE = """# {title}

**Contest/Program:** {program}
**Severity:** {severity}
**Status:** {status}
**Affected:** {affected}

## Summary
<one-paragraph description of the flaw and the invariant it breaks>

## Vulnerability Details
<the exact code path: contract, function, lines; why the logic is wrong>

## Impact
<who loses what, and under what (realistic) preconditions>

## Proof of Concept
A runnable Foundry test demonstrating the exploit:

```solidity
// test/PoC.t.sol - run: forge test --match-test testPoC -vvv
{poc}
```

Result (must show the assertion proving impact):
```
{evidence}
```

## Recommended Mitigation
<the fix: CEI reorder, access modifier, rounding direction, check, etc.>
"""
