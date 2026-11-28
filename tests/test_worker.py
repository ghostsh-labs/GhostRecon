"""Queue worker: dashboard controls -> Codex -> hypotheses (never findings).

Codex is faked throughout, so these never spend quota or touch the network.
"""
import json

from harness import db, worker


def _setup(tmp_path, monkeypatch, program="acme"):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "targets" / program).mkdir(parents=True)
    conn = db.connect(str(tmp_path / "h.db"))
    return conn


def test_parse_findings_pulls_array_out_of_noise():
    out = 'thinking...\n[{"file":"bin/x","line":3,"issue":"unquoted"}]\ndone'
    assert worker.parse_findings(out)[0]["issue"] == "unquoted"
    assert worker.parse_findings("just prose, no json") is None
    assert worker.parse_findings('{"not": "a list"}') is None


def test_target_dir(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    assert worker.target_dir("acme").replace("\\", "/") == "targets/acme"
    assert worker.target_dir("missing") is None


def test_codex_leads_become_open_hypotheses_not_findings(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    leads = [{"file": "bin/a", "line": 1, "issue": "lead one"},
             {"file": "bin/b", "line": 2, "issue": "lead two"}]
    monkeypatch.setattr(worker, "_run_codex", lambda *a, **k: (json.dumps(leads), None))
    cid = db.add_control(conn, "acme", "codex", "sweep bin/", detail="bin/")
    worker.run(db_path=str(tmp_path / "h.db"), once=True, out_dir=str(tmp_path / "out"))

    conn = db.connect(str(tmp_path / "h.db"))
    ctrl = conn.execute("SELECT status, result FROM controls WHERE id=?", (cid,)).fetchone()
    assert ctrl["status"] == "done" and "2 lead" in ctrl["result"]
    hyps = conn.execute("SELECT status, source FROM hypotheses WHERE program='acme'").fetchall()
    assert len(hyps) == 2 and all(h["status"] == "open" and h["source"] == "codex" for h in hyps)
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_codex_refusal_marks_control_error(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(worker, "_run_codex", lambda *a, **k: (None, "codex refused (content filter)"))
    cid = db.add_control(conn, "acme", "request", "look at x")
    worker.run(db_path=str(tmp_path / "h.db"), once=True, out_dir=str(tmp_path / "out"))
    conn = db.connect(str(tmp_path / "h.db"))
    ctrl = conn.execute("SELECT status, result FROM controls WHERE id=?", (cid,)).fetchone()
    assert ctrl["status"] == "error" and "refused" in ctrl["result"]


def test_missing_target_is_an_error_not_a_crash(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(worker, "_run_codex", lambda *a, **k: ("[]", None))
    cid = db.add_control(conn, "ghost", "codex", "sweep")
    worker.run(db_path=str(tmp_path / "h.db"), once=True, out_dir=str(tmp_path / "out"))
    conn = db.connect(str(tmp_path / "h.db"))
    assert conn.execute("SELECT status FROM controls WHERE id=?", (cid,)).fetchone()[0] == "error"


def test_clone_rejects_bad_names_and_urls_before_running_git(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    calls = []
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))
    for name, url in [("../etc", "https://github.com/a/b"),
                      ("ok-name", "ext::sh -c id"),
                      ("ok-name", "--upload-pack=x https://h/r")]:
        cid = db.add_control(conn, name, "clone", "clone", detail=url)
        worker._clone(conn, conn.execute("SELECT * FROM controls WHERE id=?", (cid,)).fetchone())
        assert conn.execute("SELECT status FROM controls WHERE id=?", (cid,)).fetchone()[0] == "error"
    assert calls == []   # git was never invoked for any unsafe input


def test_clone_skips_existing_target(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch, program="acme")
    cid = db.add_control(conn, "acme", "clone", "clone", detail="https://github.com/a/b")
    worker._clone(conn, conn.execute("SELECT * FROM controls WHERE id=?", (cid,)).fetchone())
    row = conn.execute("SELECT status, result FROM controls WHERE id=?", (cid,)).fetchone()
    assert row["status"] == "done" and "already present" in row["result"]


def test_dry_run_changes_nothing(tmp_path, monkeypatch):
    conn = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(worker, "_run_codex", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    cid = db.add_control(conn, "acme", "codex", "sweep")
    worker.run(db_path=str(tmp_path / "h.db"), dry_run=True, out_dir=str(tmp_path / "out"))
    conn = db.connect(str(tmp_path / "h.db"))
    assert conn.execute("SELECT status FROM controls WHERE id=?", (cid,)).fetchone()[0] == "pending"
