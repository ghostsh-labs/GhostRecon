from harness.web3 import patterns

SRC = """
pragma solidity 0.8.15;
contract C {
    function a(address to) external {
        require(tx.origin == owner);                 // tx-origin
        (bool ok,) = to.call{value: 1}("");          // low-level-call
        payable(to).send(1);                         // unchecked-send
        address s = ecrecover(h, v, r, ss);          // ecrecover-raw
        if (address(this).balance == 0) revert();    // strict-balance-eq
        uint64 t = uint64(block.timestamp);          // narrowing-int-cast
        bytes32 j = keccak256(abi.encodePacked(a, b, intermediate, cfg));  // encodePacked-multiarg
        // this comment has tx.origin and should NOT match
    }
}
"""


def test_rules_fire():
    hits = patterns.lint_text(SRC)
    rules = {h["rule"] for h in hits}
    assert "tx-origin" in rules
    assert "unchecked-send" in rules
    assert "ecrecover-raw" in rules
    assert "strict-balance-eq" in rules
    assert "narrowing-int-cast" in rules
    assert "encodePacked-multiarg" in rules


def test_comments_stripped():
    # the tx.origin inside the trailing comment must not add a second hit on that line
    hits = [h for h in patterns.lint_text(SRC) if h["rule"] == "tx-origin"]
    assert len(hits) == 1


def test_encodepacked_argcount():
    hits = [h for h in patterns.lint_text(SRC) if h["rule"] == "encodePacked-multiarg"]
    assert hits and "4 args" in hits[0]["note"]


def test_sev_filter():
    hi = patterns.lint_repo  # smoke: callable
    assert callable(hi)
    only_high = [h for h in patterns.lint_text(SRC)]
    # narrowing cast is low; ensure sev labels exist
    assert any(h["sev"] == "high" for h in only_high)
    assert any(h["sev"] == "low" for h in only_high)
