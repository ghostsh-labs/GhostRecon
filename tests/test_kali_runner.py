import json
import subprocess
import sys
from pathlib import Path

import pytest

import ghostrecon
from harness.collectors import kali_runner
from harness.recon import Network
from harness.state import Investigation

NMAP_XML = (b'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><address addrtype="ipv4" addr="1.1.1.1"/>'
            b'<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>'
            b'<port protocol="tcp" portid="22"><state state="filtered"/></port></ports></host></nmaprun>')


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "fixture", "allow": ["www.example.test", "1.1.1.1"], "exclude": ["excluded.example.test"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def installed(monkeypatch, *names):
    monkeypatch.setattr(kali_runner, "locate", lambda name: f"/usr/bin/{name}" if name in names else None)


def fake_tool(monkeypatch, output=b"", *, status=0, stderr=b"", report=None, timeout=False):
    """Replace process execution; record argv and stdin, write the tool's stdout to the capture file."""
    calls = []

    def execute(argv, **kwargs):
        calls.append({"argv": argv, "input": kwargs.get("input"), "cwd": kwargs["cwd"], "env": kwargs["env"]})
        kwargs["stdout"].write(output)
        kwargs["stderr"].write(stderr)
        if report is not None:
            (Path(kwargs["cwd"]) / "harvest.json").write_bytes(report)
        if timeout:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return subprocess.CompletedProcess(argv, status)

    monkeypatch.setattr(kali_runner.subprocess, "run", execute)
    return calls


def result(capsys):
    return json.loads(capsys.readouterr().out)


def test_subfinder_runs_installed_binary_and_records_run_evidence(case, monkeypatch, capsys):
    installed(monkeypatch, "subfinder")
    calls = fake_tool(monkeypatch, b'{"host":"api.example.test"}\n{"host":"evil.test"}\n{"host":"excluded.example.test"}\n')
    assert run(case, "collect", "--tool", "subfinder", "--target", "example.test") == 0
    output = result(capsys)
    assert calls[0]["argv"] == ["/usr/bin/subfinder", "-d", "example.test", "-silent", "-oJ", "-max-time", "8",
                                "-disable-update-check"]
    assert calls[0]["env"]["NO_COLOR"] == "1"
    assert output["facts"] == {"hostnames": ["api.example.test"]}
    assert output["tool"]["binary"] == "subfinder" and output["tool"]["timed_out"] is False
    planner = Investigation(case).planner
    assert planner["pivots"][planner["artifacts"][output["artifact"]]["pivot"]]["source"] == "run-subfinder"
    assert run(case, "export-iocs") == 0
    assert any(row["indicator_value"] == "api.example.test" for row in result(capsys))


def test_missing_tool_with_builtin_falls_back_and_says_so(case, monkeypatch, capsys):
    installed(monkeypatch)
    monkeypatch.setattr(Network, "provider_address", lambda *args: "1.1.1.1")
    monkeypatch.setattr(Network, "request", lambda *args, **kwargs: (200, [], b'[{"name_value": "www.example.test"}]'))
    assert run(case, "collect", "--tool", "subfinder", "--target", "example.test") == 0
    assert "built-in crt.sh" in result(capsys)["note"]
    assert run(case, "collect", "--tool", "subfinder", "--target", "example.test", "--builtin") == 0
    assert "note" not in result(capsys)


def test_missing_tool_without_builtin_explains_install(case, monkeypatch, capsys):
    installed(monkeypatch)
    assert run(case, "collect", "--tool", "amass", "--target", "example.test") == 1
    assert "sudo apt install amass" in capsys.readouterr().err


def test_active_run_is_scope_checked_before_launch(case, monkeypatch, capsys):
    installed(monkeypatch, "nmap", "httpx", "dnsx")
    monkeypatch.setattr(kali_runner.subprocess, "run", lambda *a, **kw: pytest.fail("tool launched"))
    assert run(case, "collect", "--mode", "active", "--tool", "nmap", "--target", "8.8.8.8") == 1
    assert "scope add" in capsys.readouterr().err
    assert run(case, "collect", "--mode", "active", "--tool", "httpx", "--target", "outside.test") == 1
    assert run(case, "collect", "--tool", "httpx", "--target", "www.example.test") == 1
    assert "requires --mode active" in capsys.readouterr().err
    assert run(case, "collect", "--mode", "active", "--tool", "nmap", "--target", "www.example.test") == 1
    assert "needs an IP address" in capsys.readouterr().err


def test_nmap_run_builds_fixed_argv_and_parses_xml(case, monkeypatch, capsys):
    installed(monkeypatch, "nmap")
    calls = fake_tool(monkeypatch, NMAP_XML)
    assert run(case, "collect", "--mode", "active", "--tool", "nmap", "--target", "1.1.1.1", "--ports", "22,443") == 0
    assert calls[0]["argv"] == ["/usr/bin/nmap", "-Pn", "-sT", "-sV", "-T3", "--host-timeout", "18m", "-p", "22,443",
                                "-oX", "-", "1.1.1.1"]
    assert result(capsys)["facts"]["services"] == [{"protocol": "tcp", "port": 443, "service": "https"}]
    assert run(case, "collect", "--mode", "active", "--tool", "nmap", "--target", "1.1.1.1", "--ports", "22;rm") == 1


def test_dnsx_run_feeds_target_on_stdin(case, monkeypatch, capsys):
    installed(monkeypatch, "dnsx")
    calls = fake_tool(monkeypatch, json.dumps({"host": "www.example.test", "a": ["1.1.1.1"], "aaaa": ["2606:4700::1"],
                                               "cname": ["edge.cdn.test"]}).encode() + b"\n")
    assert run(case, "collect", "--tool", "dnsx", "--target", "www.example.test") == 0
    assert calls[0]["input"] == b"www.example.test\n"
    facts = result(capsys)["facts"]
    assert facts["a"] == ["1.1.1.1"] and facts["aaaa"] == ["2606:4700::1"] and facts["hostnames"] == ["edge.cdn.test"]


def test_dnsx_run_with_no_answers_reports_it(case, monkeypatch, capsys):
    installed(monkeypatch, "dnsx")
    fake_tool(monkeypatch, b"")
    assert run(case, "collect", "--tool", "dnsx", "--target", "www.example.test") == 1
    assert "dnsx returned no result for www.example.test" in capsys.readouterr().err


def test_harvester_reads_json_report_file(case, monkeypatch, capsys):
    installed(monkeypatch, "harvester")
    calls = fake_tool(monkeypatch, b"banner text", report=json.dumps(
        {"hosts": ["mail.example.test:1.2.3.4", "other.test"], "emails": ["a@example.test"]}).encode())
    assert run(case, "collect", "--tool", "harvester", "--target", "example.test", "--sources", "crtsh,otx") == 0
    argv = calls[0]["argv"]
    assert argv[argv.index("-b") + 1] == "crtsh,otx" and argv[argv.index("-f") + 1].endswith("harvest")
    assert result(capsys)["facts"] == {"hostnames": ["mail.example.test"], "contact_count": 1}


def test_cloud_enum_derives_keyword_and_opens_storage_triage(case, monkeypatch, capsys):
    installed(monkeypatch, "cloud_enum")
    calls = fake_tool(monkeypatch, b"\x1b[32m    OPEN S3 BUCKET: http://example-backup.s3.amazonaws.com/\x1b[0m\n")
    assert run(case, "collect", "--tool", "cloud_enum", "--target", "shop.example.co.uk") == 0
    assert calls[0]["argv"][1:] == ["-k", "example", "-qs"]
    output = result(capsys)
    assert output["facts"]["cloud_assets"][0]["access"] == "open" and len(output["findings"]) == 1


def test_trufflehog_requires_repo_and_masks_findings(case, monkeypatch, capsys, tmp_path):
    installed(monkeypatch, "trufflehog")
    secret = "ghp_" + "d" * 36
    calls = fake_tool(monkeypatch, json.dumps({"DetectorName": "Github", "Verified": False, "Raw": secret}).encode())
    assert run(case, "collect", "--tool", "trufflehog", "--target", "example.test") == 1
    assert "--repo" in capsys.readouterr().err
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    assert run(case, "collect", "--tool", "trufflehog", "--target", "example.test", "--repo", str(checkout)) == 0
    assert calls[0]["argv"][1:3] == ["git", checkout.resolve().as_uri()]
    assert "--no-verification" in calls[0]["argv"]
    assert len(result(capsys)["findings"]) == 1
    assert secret not in (case / "planner.json").read_text()
    assert run(case, "collect", "--tool", "trufflehog", "--target", "example.test",
               "--repo", "https://user:pw@github.com/org/repo") == 1


def test_streaming_tool_keeps_complete_lines_after_timeout(case, monkeypatch, capsys):
    installed(monkeypatch, "subfinder")
    fake_tool(monkeypatch, b'{"host":"a.example.test"}\n{"host":"b.exa', timeout=True)
    assert run(case, "collect", "--tool", "subfinder", "--target", "example.test", "--timeout", "5") == 0
    output = result(capsys)
    assert output["tool"]["timed_out"] is True and output["facts"] == {"hostnames": ["a.example.test"]}


def test_document_tool_timeout_and_failures_are_explained(case, monkeypatch, capsys):
    installed(monkeypatch, "nmap", "dnstwist")
    fake_tool(monkeypatch, NMAP_XML[:40], timeout=True)
    assert run(case, "collect", "--mode", "active", "--tool", "nmap", "--target", "1.1.1.1") == 1
    assert "did not finish within 1200s" in capsys.readouterr().err
    fake_tool(monkeypatch, status=2, stderr=b"banner\n\x1b[31m[FTL] invalid flag -x\x1b[0m\n")
    assert run(case, "collect", "--tool", "dnstwist", "--target", "example.test") == 1
    assert "dnstwist exited with status 2: [FTL] invalid flag -x" in capsys.readouterr().err
    assert run(case, "collect", "--tool", "dnstwist", "--target", "example.test", "--timeout", "0") == 1
    assert "--timeout must be between" in capsys.readouterr().err


def test_real_subprocess_timeout_preserves_partial_output(monkeypatch):
    script = "import sys, time; print('first', flush=True); time.sleep(30)"
    monkeypatch.setattr(kali_runner, "command", lambda *args, **kwargs: (["-c", script], None))
    raw, meta = kali_runner.run("subfinder", "example.test", executable=sys.executable, timeout=2)
    assert raw.strip() == b"first" and meta["timed_out"] is True


@pytest.mark.parametrize(("banner", "accepted"), [
    (b"\n   projectdiscovery.io\n[INF] Current Version: v1.6.0", True),
    (b"Usage: httpx [OPTIONS] URL\nError: No such option", False),
])
def test_httpx_detection_skips_python_client(monkeypatch, banner, accepted):
    monkeypatch.setattr(kali_runner, "on_path", lambda binary: iter([f"/usr/bin/{binary}"]) if binary == "httpx" else iter([]))
    monkeypatch.setattr(kali_runner.subprocess, "run",
                        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=banner))
    assert (kali_runner.locate("httpx") == "/usr/bin/httpx") is accepted


def test_scope_commands_edit_case_scope(tmp_path, capsys):
    def cli(*args):
        return ghostrecon.main(["--state-dir", str(tmp_path), *args])

    assert cli("case", "create", "client", "--type", "client-surface") == 0
    capsys.readouterr()
    assert cli("scope", "add", "Example.TEST", "*.example.test", "10.0.0.7/24", "--case", "client") == 0
    assert result(capsys)["added"] == ["example.test", "*.example.test", "10.0.0.0/24"]
    assert cli("scope", "add", "staging.example.test", "--exclude", "--case", "client") == 0
    capsys.readouterr()
    assert cli("scope", "add", "https://example.test", "--case", "client") == 1
    assert "Invalid scope rule" in capsys.readouterr().err
    assert cli("scope", "remove", "10.0.0.0/24", "--case", "client") == 0
    capsys.readouterr()
    assert cli("scope", "show", "--case", "client") == 0
    shown = result(capsys)
    assert shown["allow"] == ["example.test", "*.example.test"] and shown["exclude"] == ["staging.example.test"]
    scope = json.loads((tmp_path / "cases" / "client" / "scope.json").read_text())
    assert scope["allow"] == shown["allow"]
    assert cli("scope", "remove", "nothere.test", "--case", "client") == 1


def test_gau_uses_v1_flags_for_debian_getallurls(tmp_path):
    v1_args, _ = kali_runner.command("gau", "example.test", tmp_path, binary_name="getallurls")
    v2_args, _ = kali_runner.command("gau", "example.test", tmp_path, binary_name="gau")
    assert v1_args == ["-subs", "-retries", "3", "example.test"]
    assert "--blacklist" in v2_args and "--threads" in v2_args
