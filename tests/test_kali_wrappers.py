
import io
import json
import subprocess
import sys

import pytest

import ghostrecon
from harness.collectors import kali_wrappers
from harness.recon import Network
from harness.reasoning import END, START, TURN_BYTES
from harness.secrets import digest
from harness.state import Investigation


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture", "allow": ["www.example.test", "1.1.1.1"],
        "exclude": ["excluded.example.test", "9.9.9.9"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def feed(monkeypatch, data):
    monkeypatch.setattr(sys, "stdin", type("Input", (), {"buffer": io.BytesIO(data)})())


def forbidden(*args, **kwargs):
    pytest.fail("Unexpected subprocess, network or stdin access")


def artifact(case, capsys):
    uid = json.loads(capsys.readouterr().out)["artifact"]
    return Investigation(case).planner["artifacts"][uid]


def test_kali_check_uses_path_only(case, monkeypatch, capsys):
    monkeypatch.setattr(kali_wrappers.shutil, "which",
                        lambda name: "/usr/bin/" + name if name in {"nmap", "theHarvester", "httpx-toolkit", "cloud_enum"} else None)
    monkeypatch.setattr(subprocess, "run", forbidden)
    assert run(case, "kali-check") == 0
    found = json.loads(capsys.readouterr().out)
    assert set(found) == set(kali_wrappers.BINARIES)
    assert {name for name, status in found.items() if status["installed"]} == {"nmap", "theHarvester", "httpx-toolkit", "cloud_enum"}
    assert not (case / ".lock").exists()


@pytest.mark.parametrize(("tool", "approved", "outside"), [
    ("httpx", "www.example.test", "outside.test"),
    ("nmap", "1.1.1.1", "9.9.9.9"),
])
def test_active_tools_fail_closed_before_io(case, monkeypatch, tool, approved, outside):
    monkeypatch.setattr(Network, "request", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(ghostrecon, "read_stdin", forbidden)
    assert run(case, "collect", "--tool", tool, "--target", approved, "--stdin") == 1
    assert run(case, "collect", "--tool", tool, "--target", outside, "--mode", "active") == 1
    assert not (case / "planner.json").exists()


def test_dnsx_uses_checked_cnames_and_addresses(case, monkeypatch, capsys):
    def request(self, host, address, method, path):
        assert (host, method) == ("dns.google", "GET")
        return 200, [], json.dumps({"Status": 0, "Answer": [
            {"type": 5, "name": "www.example.test.", "data": "excluded.example.test."},
            {"type": 1, "name": "excluded.example.test.", "data": "1.1.1.1"}]}).encode()

    monkeypatch.setattr(Network, "request", request)
    monkeypatch.setattr(subprocess, "run", forbidden)
    assert run(case, "collect", "--tool", "dnsx", "--target", "www.example.test", "--mode", "active", "--builtin") == 1


def test_subfinder_dedupes_and_hashes_reviewed_stream(case, monkeypatch, capsys):
    raw = (b'{"host":"www.example.test"}\n'
           b'{"host":"WWW.example.test","source":"ignored"}\n'
           b'{"host":"excluded.example.test"}\n'
           b'{"host":"external.test"}\n')
    feed(monkeypatch, raw)
    monkeypatch.setattr(subprocess, "run", forbidden)
    assert run(case, "collect", "--tool", "subfinder", "--target", "example.test", "--stdin") == 0
    record = artifact(case, capsys)
    assert record["facts"] == {"hostnames": ["www.example.test"]}
    assert record["sha256_of_evidence"] == digest(raw)
    assert record["confidence"] == "confirmed"


def test_gau_retains_standard_public_paths_only(case, monkeypatch, capsys):
    private = "fixture-token-value"
    raw = (f"https://www.example.test/docs\nhttps://www.example.test/docs\n"
           f"https://www.example.test/style.css\nhttps://www.example.test/.env\n"
           f"https://www.example.test/docs?token={private}\n"
           f"https://excluded.example.test/robots.txt\nhttps://outside.test/robots.txt\n").encode()
    feed(monkeypatch, raw)
    monkeypatch.setattr(Network, "request", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    assert run(case, "collect", "--tool", "gau", "--target", "example.test", "--stdin") == 0
    assert artifact(case, capsys)["facts"] == {"url_references": ["https://www.example.test/docs"]}
    assert private not in (case / "planner.json").read_text()


def test_harvester_projects_contact_count_only(case, monkeypatch, capsys):
    raw = b'{"type":"summary"}\n{"type":"email","value":"person@example.test"}\n{"type":"hostname","value":"www.example.test"}'
    feed(monkeypatch, raw)
    assert run(case, "collect", "--tool", "harvester", "--target", "example.test", "--stdin") == 0
    assert artifact(case, capsys)["facts"] == {"hostnames": ["www.example.test"], "contact_count": 1}
    assert "person@example.test" not in (case / "planner.json").read_text()


def test_httpx_import_validates_address_and_projects_status(case, monkeypatch, capsys):
    def dns(self, host, address, method, path):
        assert host == "dns.google"
        return 200, [], b'{"Status":0,"Answer":[{"type":1,"name":"www.example.test.","data":"1.1.1.1"}]}'

    monkeypatch.setattr(Network, "request", dns)
    monkeypatch.setattr(subprocess, "run", forbidden)
    args = ("collect", "--tool", "httpx", "--mode", "active", "--target", "www.example.test", "--stdin")
    feed(monkeypatch, b'{"url":"https://www.example.test","host":"9.9.9.9","status_code":200}')
    assert run(case, *args) == 1
    feed(monkeypatch, b'{"url":"https://www.example.test","host_ip":"1.1.1.1","status_code":200,"title":"Approved Site"}')
    assert run(case, *args) == 0
    assert artifact(case, capsys)["facts"] == {"host": "www.example.test",
                                              "observations": [{"address": "1.1.1.1", "http_status": 200, "title": "Approved Site"}]}


def test_nmap_import_projects_only_open_services_for_requested_ip(case, monkeypatch, capsys):
    monkeypatch.setattr(Network, "request", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    raw = (b'<!DOCTYPE nmaprun><nmaprun><host><address addrtype="ipv4" addr="1.1.1.1"/>'
           b'<ports><port protocol="tcp" portid="443"><state state="open"/>'
           b'<service name="https" product="fixture-secret" version="ignored"/></port>'
           b'<port protocol="tcp" portid="22"><state state="closed"/></port>'
           b'</ports></host></nmaprun>')
    args = ("collect", "--tool", "nmap", "--mode", "active", "--target", "1.1.1.1", "--stdin")
    feed(monkeypatch, raw.replace(b'1.1.1.1', b'9.9.9.9'))
    assert run(case, *args) == 1
    feed(monkeypatch, b'<!DOCTYPE nmaprun SYSTEM "https://external.test/nmap.dtd"><nmaprun/>')
    assert run(case, *args) == 1
    feed(monkeypatch, raw)
    assert run(case, *args) == 0
    record = artifact(case, capsys)
    assert record["facts"]["services"] == [{"protocol": "tcp", "port": 443, "service": "https"}]
    assert record["sha256_of_evidence"] == digest(raw)
    assert "fixture-secret" not in (case / "planner.json").read_text()


def test_planner_samples_confirmed_records_and_tracks_delta(case, monkeypatch, capsys):
    db = Investigation(case)
    for index in range(45):
        edge = ghostrecon.pivot(db, "domain", f"seed-{index}.test", "import-subfinder", "passive")
        db.record("artifacts", {"pivot": edge, "confidence": "confirmed",
                               "sha256_of_evidence": str(index).zfill(64),
                               "facts": {"hostnames": [f"a{n}.seed-{index}.test" for n in range(500)],
                                         "raw": "unprojected-raw-content"}})
    db.save()
    assert run(case, "run", "--dry-run", "--preset", "kali-passive", "--kind", "domain",
               "--seed", "focus.example.test") == 0
    context = json.loads(capsys.readouterr().out)["context"]
    payload = json.dumps(context, ensure_ascii=True).encode()
    state = context["state"]
    assert len(payload) < TURN_BYTES
    assert len(state["planner"]["artifacts"]) == 2 and state["totals"]["confirmed"] == 45
    assert state["delta"]["confirmed"] == 45
    assert "focus.example.test" in payload.decode() and "unprojected-raw-content" not in payload.decode()
    for entry in state["planner"]["artifacts"].values():
        assert entry["summary"]["domain"]["count"] == 500
        assert len(entry["summary"]["domain"]["sample"]) == 3

    empty = '{"pivot_intents":[],"correlations":[],"next":[]}'
    monkeypatch.setattr(ghostrecon.reasoning, "invoke", lambda engine, snapshot: START + empty + END)
    assert run(case, "run") == 0
    capsys.readouterr()
    assert run(case, "run", "--dry-run") == 0
    assert json.loads(capsys.readouterr().out)["context"]["state"]["delta"]["confirmed"] == 0


def test_passive_dns_lookup_needs_no_scope_and_drops_excluded_names(case, monkeypatch, capsys):
    def request(self, host, address, method, path):
        assert (host, method) == ("dns.google", "GET")
        return 200, [], json.dumps({"Status": 0, "Answer": [
            {"type": 5, "name": "shop.example.test.", "data": "excluded.example.test."},
            {"type": 5, "name": "shop.example.test.", "data": "edge.cdn.test."},
            {"type": 1, "name": "edge.cdn.test.", "data": "1.1.1.1"},
            {"type": 1, "name": "edge.cdn.test.", "data": "9.9.9.9"}]}).encode()

    monkeypatch.setattr(Network, "request", request)
    monkeypatch.setattr(subprocess, "run", forbidden)
    assert run(case, "collect", "--tool", "dnsx", "--target", "shop.example.test", "--builtin") == 0
    facts = artifact(case, capsys)["facts"]
    assert facts == {"record_type": "A", "answers": ["1.1.1.1"], "hostnames": ["edge.cdn.test"]}
    assert run(case, "run", "--source", "dns", "--kind", "domain", "--seed", "shop.example.test",
               "--record", "A") == 0
    assert run(case, "collect", "--tool", "dnsx", "--target", "excluded.example.test", "--builtin") == 1
