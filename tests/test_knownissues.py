from harness.web3 import knownissues as ki

SAMPLE = """
# header comment
KI-21 | Millisecond timestamp overflow differs across paths | RPC extraction wraps, consensus saturates, Solidity truncates to uint64.
KI-24 | Verifier assumes schedule slot 13 is Denim | AggregateVerifier reads fast-block activation from numeric index 13 without binding it to Denim identity.
P-01 | RPC and metrics hang | blocking-thread exhaustion made state RPCs and metrics hang.
"""


def test_parse_table_format():
    issues = ki.parse_known_issues(SAMPLE)
    ids = {i["id"] for i in issues}
    assert ids == {"KI-21", "KI-24", "P-01"}
    by = {i["id"]: i for i in issues}
    assert "timestamp overflow" in by["KI-21"]["title"].lower()
    assert "denim" in by["KI-24"]["desc"].lower()


def test_match_flags_overlap():
    issues = ki.parse_known_issues(SAMPLE)
    # a hypothesis about the slot-13 Denim activation binding should surface KI-24
    hits = ki.match(
        "AggregateVerifier reads the fast block activation from schedule index 13 "
        "without binding it to the Denim upgrade identity", issues)
    assert hits[0]["id"] == "KI-24"
    assert hits[0]["score"] >= 0.3
    assert "denim" in [s for s in hits[0]["shared"]] or "activation" in hits[0]["shared"]


def test_match_novel_is_low():
    issues = ki.parse_known_issues(SAMPLE)
    hits = ki.match("reentrancy in the staking rewards withdrawal via ERC777 hook", issues)
    # either no overlap, or a low score
    assert (not hits) or hits[0]["score"] < 0.3


def test_verdict_bands():
    assert "LIKELY" in ki.verdict(0.6)
    assert "POSSIBLE" in ki.verdict(0.35)
    assert "novel" in ki.verdict(0.1)
