import textwrap

from harness.web3 import foundry, solmap, workspace

SAMPLE = textwrap.dedent("""
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    /// @invariant totalShares == sum(userShares)
    contract Vault {
        address owner;
        mapping(address => uint256) public shares;

        modifier onlyOwner() { require(msg.sender == owner); _; }

        function deposit() external payable {
            shares[msg.sender] += msg.value;
        }

        function withdraw(uint256 amt) external {
            (bool ok, ) = msg.sender.call{value: amt}("");
            require(ok);
            shares[msg.sender] -= amt;
        }

        function setOwner(address o) external onlyOwner {
            owner = o;
        }

        function totalValue() external view returns (uint256) {
            return address(this).balance;
        }
    }
""")


def test_parse_sol_contracts_and_functions():
    contracts = solmap.parse_sol(SAMPLE)
    assert len(contracts) == 1
    c = contracts[0]
    assert c.name == "Vault" and c.kind == "contract"
    names = {f.name for f in c.functions}
    assert {"deposit", "withdraw", "setOwner", "totalValue"} <= names
    fns = {f.name: f for f in c.functions}
    assert fns["deposit"].mutability == "payable"
    assert "onlyOwner" in fns["setOwner"].modifiers
    assert fns["totalValue"].mutability == "view"


def test_risk_flags():
    contracts = solmap.parse_sol(SAMPLE)
    fns = {f.name: f for f in contracts[0].functions}
    # withdraw: external call before state update -> reentrancy flag, no access control
    assert any("reentrancy" in r for r in fns["withdraw"].risks)
    assert any("no obvious access control" in r for r in fns["withdraw"].risks)
    # setOwner has onlyOwner -> should NOT be flagged for missing access control
    assert not any("access control" in r for r in fns["setOwner"].risks)
    # view function -> no risks
    assert fns["totalValue"].risks == []


def test_extract_invariants():
    invs = solmap.extract_invariants(SAMPLE)
    assert any("totalShares" in i for i in invs)


def test_map_repo_and_risky(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(SAMPLE, encoding="utf-8")
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "Vault.t.sol").write_text("contract T { function testX() public {} }",
                                                   encoding="utf-8")
    m = solmap.map_repo(tmp_path)
    assert m["files"] == 1                      # test/ skipped
    assert any(c["name"] == "Vault" for c in m["contracts"])
    risky = solmap.risky_functions(m)
    assert any(f["name"] == "withdraw" for f in risky)


def test_find_src(tmp_path):
    (tmp_path / "src").mkdir()
    assert workspace.find_src(tmp_path).name == "src"


def test_foundry_have_forge_is_bool():
    assert isinstance(foundry.have_forge(), bool)


def test_forge_result_parsing(monkeypatch):
    monkeypatch.setattr(foundry, "_run",
                        lambda *a, **k: (0, "Ran 1 test suite: 2 passed, 0 failed, 0 skipped"))
    r = foundry.test("x", match_test="testPoC")
    assert r.ok and r.passed == 2 and r.failed == 0
    monkeypatch.setattr(foundry, "_run",
                        lambda *a, **k: (1, "1 passed, 1 failed"))
    r2 = foundry.test("x")
    assert not r2.ok and r2.failed == 1
