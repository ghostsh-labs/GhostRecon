from pathlib import Path

from harness.web3 import deltadiff


def _write(d: Path, rel: str, text: str):
    p = d / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_diff_buckets(tmp_path):
    ours = tmp_path / "ours"
    up = tmp_path / "up"

    # UNCHANGED (only comments/whitespace differ)
    _write(up, "src/A.sol", "contract A {\n  function f() external { x = 1; }\n}\n")
    _write(ours, "src/A.sol", "// a note\ncontract A {\n    function f() external {   x = 1; }\n}\n")

    # CHANGED (body of g differs, h added)
    _write(up, "src/B.sol", "contract B {\n function g() external { a = 1; }\n}\n")
    _write(ours, "nested/B.sol",
           "contract B {\n function g() external { a = 2; }\n function h() external {} \n}\n")

    # NEW (only in ours)
    _write(ours, "src/C.sol", "contract C { function z() external {} }\n")

    r = deltadiff.diff_trees(ours, up)
    assert r["counts"]["unchanged"] == 1
    assert "src/A.sol" in r["unchanged"]
    assert "src/C.sol" in r["new"]
    changed = {c["file"]: c for c in r["changed"]}
    assert "nested/B.sol" in changed
    assert "B.g" in changed["nested/B.sol"]["modified"]
    assert "B.h" in changed["nested/B.sol"]["added"]


def test_empty_tree_guard(tmp_path):
    # a failed/empty clone must NOT report everything as NEW
    ours = tmp_path / "ours"
    _write(ours, "src/A.sol", "contract A {}\n")
    empty = tmp_path / "empty"
    empty.mkdir()
    r = deltadiff.diff_trees(ours, empty)
    assert r.get("error")
    assert r["counts"]["new"] == 0
