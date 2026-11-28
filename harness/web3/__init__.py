"""Web3 audit track: map Solidity attack surface, drive a map -> hypothesize ->
Foundry-PoC -> verify workflow, reusing the harness state/dashboard layer.

This track does LOCAL code analysis (no live HTTP), so none of the HTTP-side
safety (scope guard, rate limit) applies - the discipline here is: every finding
needs a runnable `forge` PoC that proves impact, never a claim.
"""
