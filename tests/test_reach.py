from harness.web3 import reach

SRC = """
pragma solidity 0.8.15;

abstract contract Owned {
    address owner;
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    // a custom-named access modifier (not in the keyword list) that gates on caller
    modifier gatedByBody() { if (msg.sender != owner) revert(); _; }
}

contract Vault is Owned {
    mapping(address => uint) bal;

    // permissionless + risky sink (value transfer) -> should be flagged
    function withdrawAll() external {
        (bool ok,) = msg.sender.call{value: bal[msg.sender]}("");
        require(ok);
    }

    // gated by inherited modifier -> NOT permissionless
    function sweep(address to) external onlyOwner {
        payable(to).transfer(address(this).balance);
    }

    // gated by inherited custom-named modifier whose body checks msg.sender
    function pause() external gatedByBody { }

    // gated by inline check -> NOT permissionless
    function setOwner(address o) public {
        require(msg.sender == owner, "no");
        owner = o;
    }

    // permissionless entry that reaches a sink via an internal callee (1 hop)
    function trigger() external { _danger(); }
    function _danger() internal { selfdestruct(payable(msg.sender)); }

    // view, ignored
    function balanceOf(address a) external view returns (uint) { return bal[a]; }
}
"""


def test_classify_access_control():
    contracts = {}
    for c in reach.parse_contracts(SRC, "Vault.sol"):
        contracts[c.name] = c
    rows = {(r["contract"], r["function"]): r for r in reach.classify(contracts)}
    # inherited modifier resolves
    assert rows[("Vault", "sweep")]["gated"] is True
    # custom-named modifier gated by its body (msg.sender check) resolves
    assert rows[("Vault", "pause")]["gated"] is True
    # inline msg.sender check
    assert rows[("Vault", "setOwner")]["gated"] is True
    # truly permissionless
    assert rows[("Vault", "withdrawAll")]["gated"] is False
    assert rows[("Vault", "trigger")]["gated"] is False


def test_reachable_sinks_direct_and_hop():
    contracts = {}
    for c in reach.parse_contracts(SRC, "Vault.sol"):
        contracts[c.name] = c
    hits = {(h["contract"], h["function"]): h for h in reach.reachable_sinks(contracts)}
    # direct value transfer from a permissionless fn
    assert ("Vault", "withdrawAll") in hits
    assert any("external-call" in s for s in hits[("Vault", "withdrawAll")]["sinks"])
    # selfdestruct reached via internal callee _danger (1 hop)
    assert ("Vault", "trigger") in hits
    assert "selfdestruct" in hits[("Vault", "trigger")]["sinks"]
    assert hits[("Vault", "trigger")]["via"].get("selfdestruct") == "_danger"
    # gated functions must NOT appear as permissionless sinks
    assert ("Vault", "sweep") not in hits
