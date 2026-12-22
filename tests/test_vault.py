"""The local credential vault: the real value is retained for the operator, but only in vault.json, never in the
graph, the findings file, or the brief."""

import json

from harness import brief, vault
from harness.secrets import project_credentials, value_hash
from harness.state import Investigation


SECRET = "synthetic-opaque-live-token-ABC123XYZ"


def test_window_trims_around_the_value_and_is_empty_when_absent():
    context = "prefix " * 50 + SECRET + " suffix" * 50
    win = vault.window(context, SECRET)
    assert SECRET in win and len(win) <= len(SECRET) + 2 * vault.CONTEXT_BYTES
    assert vault.window(context, "not-present") == ""
    assert vault.window("", SECRET) == ""


def test_project_credentials_attaches_reveal_but_masks_the_row():
    page = f'Authorization: Bearer {SECRET}'
    (row,) = project_credentials([("authorization", SECRET, {})], "host.test", "host.test", context=page)
    assert row["_reveal"]["value"] == SECRET and SECRET in row["_reveal"]["context"]
    masked = {key: value for key, value in row.items() if key != "_reveal"}
    assert SECRET not in json.dumps(masked)
    assert row["secret_value_hash"] == value_hash(SECRET)


def test_record_writes_vault_not_planner(tmp_path):
    db = Investigation(tmp_path)
    seed = db.record("seeds", {"kind": "domain", "value": "host.test"})
    edge = db.record("pivots", {"seed": seed, "source": "probe", "mode": "active", "intent": "x"})
    (row,) = project_credentials([("authorization", SECRET, {})], "host.test", "host.test",
                                 context=f"Authorization: Bearer {SECRET}")
    uid = db.record("artifacts", {"pivot": edge, "confidence": "confirmed", "sha256_of_evidence": "s" * 64, **row})
    db.save()

    stored = db.planner["artifacts"][uid]
    assert "_reveal" not in stored and SECRET not in json.dumps(stored)
    # The raw value is nowhere in the graph or findings files on disk...
    assert SECRET not in (tmp_path / "planner.json").read_text()
    assert not (tmp_path / "exposures.json").exists() or SECRET not in (tmp_path / "exposures.json").read_text()
    # ...but it is retrievable from the local vault, keyed by the hash the artifact exposes.
    revealed = vault.get(tmp_path, stored["secret_value_hash"])
    assert revealed["value"] == SECRET and SECRET in revealed["context"]
    assert revealed["secret_type"] == "authorization"


def test_artifact_id_is_unchanged_by_retention(tmp_path):
    # Stripping _reveal before the digest keeps the content-addressed id identical to the masked row's id.
    (row,) = project_credentials([("authorization", SECRET, {})], "host.test", "host.test",
                                 context=f"Authorization: Bearer {SECRET}")
    with_reveal = Investigation(tmp_path).record("artifacts", {"pivot": "p", "confidence": "confirmed", **row})
    masked = {key: value for key, value in row.items() if key != "_reveal"}
    without = Investigation(tmp_path / "other").record("artifacts", {"pivot": "p", "confidence": "confirmed", **masked})
    assert with_reveal == without


def test_brief_never_reveals_the_vault(tmp_path):
    from types import SimpleNamespace
    db = Investigation(tmp_path)
    seed = db.record("seeds", {"kind": "domain", "value": "host.test"})
    edge = db.record("pivots", {"seed": seed, "source": "probe", "mode": "active", "intent": "x"})
    (row,) = project_credentials([("authorization", SECRET, {})], "host.test", "host.test",
                                 context=f"Authorization: Bearer {SECRET}")
    db.record("artifacts", {"pivot": edge, "confidence": "confirmed", "sha256_of_evidence": "s" * 64, **row})
    db.save()
    scope = SimpleNamespace(investigation="t", allow=[], exclude=[])
    assert SECRET not in brief.render(db.snapshot(), scope)


def test_reveal_cli_returns_value_and_rejects_bad_input(tmp_path, capsys):
    import json as _json
    import ghostrecon
    (tmp_path / "scope.json").write_text(_json.dumps({"investigation": "x", "allow": [], "exclude": []}))
    db = Investigation(tmp_path)
    (row,) = project_credentials([("authorization", SECRET, {})], "host.test", "host.test",
                                 context=f"Authorization: Bearer {SECRET}")
    db.record("artifacts", {"pivot": "p", "confidence": "confirmed", "sha256_of_evidence": "s" * 64, **row})
    db.save()
    digest = value_hash(SECRET)

    assert ghostrecon.main(["--state-dir", str(tmp_path), "reveal", "--hash", digest]) == 0
    out = _json.loads(capsys.readouterr().out)
    assert out["value"] == SECRET and out["secret_type"] == "authorization"

    # An unknown hash and a malformed hash both fail cleanly (nonzero exit, no traceback value).
    assert ghostrecon.main(["--state-dir", str(tmp_path), "reveal", "--hash", "a" * 64]) == 1
    assert ghostrecon.main(["--state-dir", str(tmp_path), "reveal", "--hash", "not-a-hash"]) == 1


def test_session_cookies_never_enter_vault_and_repeat_sightings_backfill(tmp_path):
    import ghostrecon
    db = Investigation(tmp_path)
    edge = ghostrecon.pivot(db, "domain", "host.test", "probe", "active")
    cookie_rows = list(project_credentials([("session_cookie", "visitor-sid-123456", {})], "host.test", "host.test"))
    assert "_reveal" not in cookie_rows[0]
    ghostrecon.observe(db, edge, "host.test", {"http_status": 200}, "1" * 64, cookie_rows)
    db.save()
    assert not (tmp_path / "vault.json").exists()

    # Simulate an existing credential artifact created before vault.py existed, then re-seen on another page.
    (masked_only,) = project_credentials([("authorization", SECRET, {})], "host.test", "host.test",
                                         context=f"Authorization: Bearer {SECRET}")
    masked_only.pop("_reveal", None)
    ghostrecon.observe(db, edge, "host.test", {"http_status": 200}, "2" * 64, [masked_only])
    db.save()
    assert vault.get(tmp_path, value_hash(SECRET)) is None

    repeat = list(project_credentials([("authorization", SECRET, {})], "host.test", "host.test/app.js",
                                      context=f"const h = 'Bearer {SECRET}';"))
    result = ghostrecon.observe(db, edge, "host.test", {"http_status": 200}, "3" * 64, repeat)
    db.save()
    assert result["findings"] == []  # deduped finding, no duplicate opened
    revealed = vault.get(tmp_path, value_hash(SECRET))
    assert revealed is not None and revealed["value"] == SECRET
    assert SECRET in revealed["context"]
