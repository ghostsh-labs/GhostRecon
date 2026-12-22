"""Wave 2B tests: PyPI supply-chain recon (.whl/.tar.gz in-memory scanning, zip-bomb guard,
dependency confusion) and passive GitHub Actions CI/CD workflow security auditor."""

import base64
import hashlib
import io
import json
import tarfile
import time
import zipfile
from urllib.parse import parse_qs, urlsplit

import pytest

import ghostrecon
from harness import sweep_tools, vault
from harness.collectors import github_actions, kali_runner, package_recon
from harness.recon import Network
from harness.scope import Scope, ip
from harness.secrets import value_hash
from harness.state import Investigation, lock


@pytest.fixture
def case(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text(json.dumps({
        "investigation": "wave2b-fixture",
        "allow": ["example.test", "*.example.test"],
        "exclude": ["excluded.example.test"],
    }))
    monkeypatch.setattr(ghostrecon, "rate_limit", lambda *args, **kwargs: lambda: None)
    monkeypatch.setattr(kali_runner, "locate", lambda name: None)
    return tmp_path


def run(case, *args):
    return ghostrecon.main(["--state-dir", str(case), *args])


def _make_wheel(files_dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files_dict.items():
            raw = data.encode("utf-8") if isinstance(data, str) else data
            zf.writestr(name, raw)
    return buf.getvalue()


def _make_targz(files_dict):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files_dict.items():
            raw = data.encode("utf-8") if isinstance(data, str) else data
            info = tarfile.TarInfo(name=name)
            info.size = len(raw)
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# PyPI supply-chain recon tests
# ---------------------------------------------------------------------------

def test_case_python_packages_extracts_from_confirmed_artifacts(case):
    with lock(case):
        db = Investigation(case)
        edge = ghostrecon.pivot(db, "domain", "www.example.test", "probe", "active")
        ghostrecon.observe(db, edge, "www.example.test", {
            "python_packages": ["acme-internal-auth", "ACME_Core"],
        }, hashlib.sha256(b"py1").hexdigest())
        ghostrecon.observe(db, edge, "www.example.test", {
            "path": "/requirements.txt",
            "body_preview": "# internal deps\n-r base.txt\nacme-billing==2.1.0\nacme-sdk[aws]>=1.0 # comment\n",
        }, hashlib.sha256(b"py2").hexdigest())
        ghostrecon.observe(db, edge, "www.example.test", {
            "path": "/pyproject.toml",
            "body_preview": '[project]\ndependencies = ["acme-telemetry~=0.4", "acme-ml>=1.2"]\n',
        }, hashlib.sha256(b"py3").hexdigest())
        # Unconfirmed artifact must be ignored.
        db.record("artifacts", {
            "pivot": edge,
            "confidence": "inferred",
            "facts": {"python_packages": ["unconfirmed-pkg"]},
        })
        db.save()

    db = Investigation(case)
    pkgs = package_recon.case_python_packages(db)
    assert pkgs == ["acme-billing", "acme-internal-auth", "acme-ml", "acme-sdk", "acme-telemetry", "acme_core"]


def test_scan_wheel_bytes_detects_env_pypirc_and_secrets_in_memory():
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    whl = _make_wheel({
        "acme_pkg/__init__.py": "VERSION = '1.0.0'\n",
        "acme_pkg/.env": f"GITHUB_TOKEN={secret}\n",
        "acme_pkg/.pypirc": "[pypi]\nusername = __token__\n",
        "acme_pkg/binary.so": b"\x7fELF\x00\x01\x02",
    })
    files, rows, found_secrets = package_recon.scan_wheel_bytes(whl, "acme-pkg")
    assert sorted(item["file"] for item in files) == ["acme_pkg/.env", "acme_pkg/.pypirc"]
    assert all(item["ecosystem"] == "pypi" for item in files)
    assert len(rows) == 1
    assert rows[0]["source_platform"] == "pypi"
    assert rows[0]["repo_or_url"] == "https://pypi.org/project/acme-pkg/"
    assert rows[0]["file_path"] == "acme_pkg/.env"
    assert secret not in rows[0]["masked_preview"]
    assert rows[0]["_reveal"]["value"] == secret
    assert found_secrets == [secret]


def test_scan_wheel_bytes_zip_bomb_size_guard():
    oversized_secret = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3h2"
    small_secret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    # 256 KiB of zeros compresses tiny in zip but exceeds MAX_MEMBER_BYTES (131_072).
    bomb_payload = ("0" * (package_recon.MAX_MEMBER_BYTES + 10_000)) + f"\nTOKEN={oversized_secret}\n"
    whl = _make_wheel({
        "acme_pkg/huge.py": bomb_payload,
        "acme_pkg/small.py": f"OPENAI_API_KEY = '{small_secret}'\n",
    })
    files, rows, found_secrets = package_recon.scan_wheel_bytes(whl, "acme-pkg")
    assert files == []
    assert found_secrets == [small_secret]
    assert oversized_secret not in found_secrets
    assert len(rows) == 1 and rows[0]["file_path"] == "acme_pkg/small.py"

    # Corrupt zip bytes must fail closed without raising.
    assert package_recon.scan_wheel_bytes(b"not a zip file", "bad-pkg") == ([], [], [])


def test_pypi_unclaimed_and_wheel_scan_cli_integration(case, monkeypatch, capsys):
    leaked_token = "sk-proj-" + "M1n2O3p4Q5r6S7t8U9v0W1x2Y3z4A5b6"
    whl_bytes = _make_wheel({
        "acme_client/__init__.py": "API = 'https://api.example.test'\n",
        "acme_client/.env": f"OPENAI_API_KEY={leaked_token}\n",
    })

    def fake_request(self, host, address, method, path, **kwargs):
        assert method == "GET"
        if host == "registry.npmjs.org":
            return 200, [], json.dumps({"objects": []}).encode()
        if host == "pypi.org":
            if path == "/pypi/acme-internal-sdk/json":
                return 404, [], b'{"message":"Not Found"}'
            if path == "/pypi/acme-client/json":
                return 200, [], json.dumps({
                    "info": {
                        "name": "acme-client",
                        "version": "0.9.1",
                        "author_email": "Platform Team <eng@example.test>",
                        "home_page": "https://pydocs.example.test/acme-client",
                        "project_urls": {
                            "Excluded": "https://excluded.example.test/secret",
                            "Source": "https://git.example.test/acme-client",
                        },
                    },
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "size": len(whl_bytes),
                            "url": "https://files.pythonhosted.org/packages/ab/cd/acme_client-0.9.1-py3-none-any.whl",
                        }
                    ],
                }).encode()
        if host == "files.pythonhosted.org":
            assert path == "/packages/ab/cd/acme_client-0.9.1-py3-none-any.whl"
            return 200, [], whl_bytes
        raise AssertionError(f"Unexpected request: {host}{path}")

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("151.101.1.63"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "packages", "--root", "example.test",
               "--pypi-packages", "acme-internal-sdk,acme-client") == 0
    out = json.loads(capsys.readouterr().out)
    facts = out["facts"]
    assert facts["unclaimed_pypi_packages"] == ["acme-internal-sdk"]
    assert facts["pypi_archives_scanned"] == ["acme-client"]
    assert facts["claimed_pypi_packages"][0]["domain_email_verified"] is True
    assert facts["hostnames"] == ["git.example.test", "pydocs.example.test"]
    assert facts["secret_hits"] == 1
    assert leaked_token not in (case / "planner.json").read_text()
    assert vault.get(case, value_hash(leaked_token))["value"] == leaked_token

    db = Investigation(case)
    relationships = {
        art.get("relationship"): art.get("facts", {}).get("severity")
        for art in db.planner["artifacts"].values()
        if art.get("relationship")
    }
    assert relationships["unclaimed_pypi_package"] == "high"
    assert "packaged_sensitive_file" in relationships
    categories = sorted(row["category"] for row in db.findings["findings"].values())
    assert categories == ["exposed_service", "exposed_storage", "leaked_credential"]


def test_collect_pypi_sdist_fallback_and_untrusted_host_rejected(case, monkeypatch):
    sdist_bytes = _make_targz({
        "acme-sdist-1.0/.env": "AWS_KEY=AKIA" + "IOSFODNN7EXAMPLE99\n",
    })
    seen_hosts = []

    def fake_request(self, host, address, method, path, **kwargs):
        seen_hosts.append((host, path))
        if host == "pypi.org":
            return 200, [], json.dumps({
                "info": {"name": "acme-sdist", "version": "1.0", "author_email": "ops@example.test"},
                "urls": [
                    # Evil third-party host must be ignored!
                    {"packagetype": "bdist_wheel", "size": 100, "url": "https://evil.invalid/pkg.whl"},
                    {"packagetype": "sdist", "size": len(sdist_bytes),
                     "url": "https://files.pythonhosted.org/packages/11/22/acme-sdist-1.0.tar.gz"},
                ],
            }).encode()
        if host == "files.pythonhosted.org":
            return 200, [], sdist_bytes
        raise AssertionError(f"Unexpected host: {host}")

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("151.101.1.63"))
    monkeypatch.setattr(Network, "request", fake_request)

    net = Network(Scope(case / "scope.json"), "passive", lambda *a: None)
    facts, _, _, platform = package_recon.collect_pypi(net, "example.test", package_names=["acme-sdist"])
    assert platform == "pypi.org"
    assert facts["pypi_archives_scanned"] == ["acme-sdist"]
    assert facts["packaged_sensitive_files"] == [
        {"package": "acme-sdist", "file": "acme-sdist-1.0/.env", "ecosystem": "pypi"}
    ]
    assert all(h in {"pypi.org", "files.pythonhosted.org"} for h, _ in seen_hosts)


# ---------------------------------------------------------------------------
# GitHub Actions static analyzer tests (all 5 checks + clean workflow zero-FP)
# ---------------------------------------------------------------------------

def test_github_actions_detects_pwn_request_critical():
    wf = """
name: PR Check
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"""
    risks = github_actions.analyze_workflow("acme/web", ".github/workflows/pr.yml", wf)
    assert any(r["kind"] == "pwn_request" and r["severity"] == "critical" for r in risks)

    # workflow_run checking out untrusted head_sha is also pwn_request.
    wf_run = """
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
jobs:
  post:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
"""
    risks2 = github_actions.analyze_workflow("acme/web", ".github/workflows/post.yml", wf_run)
    assert any(r["kind"] == "pwn_request" and r["severity"] == "critical" for r in risks2)

    # pull_request_target WITHOUT checking out PR head ref is NOT pwn_request.
    safe_prt = """
on: pull_request_target
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    assert github_actions.analyze_workflow("acme/web", ".github/workflows/label.yml", safe_prt) == []


def test_github_actions_detects_public_self_hosted_runner():
    wf_inline = "on: push\njobs:\n  build:\n    runs-on: [self-hosted, linux, x64]\n    steps:\n      - run: echo ok\n"
    wf_list = "on: push\njobs:\n  build:\n    runs-on:\n      - self-hosted\n      - gpu\n    steps:\n      - run: echo ok\n"
    for wf in (wf_inline, wf_list):
        risks = github_actions.analyze_workflow("acme/ml", ".github/workflows/gpu.yml", wf)
        assert [r["kind"] for r in risks] == ["public_self_hosted_runner"]
        assert risks[0]["severity"] == "high"


def test_github_actions_detects_workflow_script_injection_and_respects_env_mitigation():
    vuln_wf = """
on: [issues, pull_request]
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: Unsafe multiline
        run: |
          echo "Title: ${{ github.event.pull_request.title }}"
          echo "Branch: ${{ github.event.pull_request.head.ref }}"
      - run: echo "${{ github.event.comment.body }}"
"""
    risks = github_actions.analyze_workflow("acme/app", ".github/workflows/greet.yml", vuln_wf)
    inj = [r for r in risks if r["kind"] == "workflow_script_injection"]
    assert len(inj) == 1 and inj[0]["severity"] == "high"
    assert len(inj[0]["expressions"]) == 3

    # Safe env: indirection + safe metadata expressions must produce zero findings.
    safe_wf = """
on: [issues, pull_request]
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: Safe via env
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
          ISSUE_BODY: ${{ github.event.issue.body }}
        run: |
          echo "Title: $PR_TITLE"
          echo "Commit: ${{ github.sha }} Base: ${{ github.event.pull_request.base.ref }}"
"""
    assert github_actions.analyze_workflow("acme/app", ".github/workflows/safe.yml", safe_wf) == []


def test_github_actions_detects_overprivileged_oidc_and_write_all():
    wf_write_all = """
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    r1 = github_actions.analyze_workflow("acme/infra", ".github/workflows/deploy.yml", wf_write_all)
    assert [r["kind"] for r in r1] == ["overprivileged_oidc_or_write_all"]
    assert r1[0]["severity"] == "high"

    wf_oidc_pr = """
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
  id-token: write
jobs:
  auth:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    r2 = github_actions.analyze_workflow("acme/infra", ".github/workflows/oidc.yml", wf_oidc_pr)
    assert [r["kind"] for r in r2] == ["overprivileged_oidc_or_write_all"]
    assert r2[0]["severity"] == "high"

    # OIDC id-token: write on push to main (not PR trigger) is standard and must NOT be flagged.
    wf_oidc_main = """
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    assert github_actions.analyze_workflow("acme/infra", ".github/workflows/release.yml", wf_oidc_main) == []


def test_github_actions_detects_unpinned_third_party_actions_deduplicated():
    wf = """
on: push
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/analyze@v3
      - uses: thirdparty/pinned@0123456789abcdef0123456789abcdef01234567
      - uses: ./local/action
      - uses: docker://alpine:3.19
      - uses: tj-actions/changed-files@v42
      - uses: tj-actions/changed-files@v42
      - uses: custom-vendor/deploy-tool@main
"""
    risks = github_actions.analyze_workflow("acme/api", ".github/workflows/ci.yml", wf)
    assert len(risks) == 1
    assert risks[0]["kind"] == "unpinned_third_party_action"
    assert risks[0]["severity"] == "medium"
    assert risks[0]["actions"] == ["custom-vendor/deploy-tool@main", "tj-actions/changed-files@v42"]


def test_github_actions_clean_workflow_zero_false_positives():
    clean_wf = """
# Hardened CI workflow (never uses runs-on: self-hosted or permissions: write-all)
name: CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - uses: astral-sh/setup-uv@6b9c6063abd6010835644d4c2e1bef4cf56a0e92
      - name: Print PR title safely
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          # ${{ github.event.issue.body }} comment ignored
          echo "Testing PR: $PR_TITLE"
          pytest -q
"""
    assert github_actions.analyze_workflow("acme/clean", ".github/workflows/ci.yml", clean_wf) == []


# ---------------------------------------------------------------------------
# GitHub Actions collector + CLI + Sweep tool registration tests
# ---------------------------------------------------------------------------

def test_cli_github_actions_audits_workflows_opens_findings_and_masks_secrets(case, monkeypatch, capsys):
    hardcoded_key = "ghp_" + "X1y2Z3a4B5c6D7e8F9g0H1i2J3k4L5m6N7o8"
    wf_yaml = f"""
name: Vulnerable Release
on:
  pull_request_target:
    types: [opened]
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{{{ github.head_ref }}}}
      - uses: some-vendor/upload@v2
      - name: Upload
        env:
          API_TOKEN: "{hardcoded_key}"
        run: echo "done"
"""
    wf_b64 = base64.b64encode(wf_yaml.encode("utf-8")).decode("ascii")

    def fake_request(self, host, address, method, path, **kwargs):
        assert host == "api.github.com" and method == "GET"
        if path.startswith("/orgs/acme-corp/repos?"):
            return 200, [], json.dumps([
                {"full_name": "acme-corp/backend", "private": False, "fork": False, "archived": False},
                {"full_name": "acme-corp/forked", "private": False, "fork": True, "archived": False},
                {"full_name": "acme-corp/old", "private": False, "fork": False, "archived": True},
                {"full_name": "acme-corp/nowf", "private": False, "fork": False, "archived": False},
            ]).encode()
        if path == "/repos/acme-corp/nowf/contents/.github/workflows":
            return 404, [], b'{"message":"Not Found"}'
        if path == "/repos/acme-corp/backend/contents/.github/workflows":
            return 200, [], json.dumps([
                {"type": "file", "name": "release.yml", "path": ".github/workflows/release.yml", "size": len(wf_yaml)},
                {"type": "file", "name": "README.md", "path": ".github/workflows/README.md", "size": 50},
            ]).encode()
        if path == "/repos/acme-corp/backend/contents/.github/workflows/release.yml":
            return 200, [], json.dumps({
                "encoding": "base64",
                "content": wf_b64,
            }).encode()
        raise AssertionError(f"Unexpected GitHub API path: {path}")

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("140.82.112.6"))
    monkeypatch.setattr(Network, "request", fake_request)

    assert run(case, "github-actions", "--org", "acme-corp") == 0
    out = json.loads(capsys.readouterr().out)
    facts = out["facts"]
    assert facts["org"] == "acme-corp"
    assert facts["repos_checked"] == 2
    assert facts["workflows_scanned"] == 1
    assert facts["ci_cd_risk"] is True
    assert facts["high_risk_count"] == 2
    assert facts["secret_hits"] == 1
    kinds = [r["kind"] for r in facts["risks"]]
    assert kinds == ["pwn_request", "public_self_hosted_runner", "unpinned_third_party_action"]

    # Hardcoded token must be masked in planner.json and preserved only in vault.json.
    assert hardcoded_key not in (case / "planner.json").read_text()
    assert vault.get(case, value_hash(hardcoded_key))["value"] == hardcoded_key

    db = Investigation(case)
    ci_cd_artifacts = [
        art for art in db.planner["artifacts"].values()
        if art.get("relationship") == "ci_cd_risk"
    ]
    # Only critical and high risks open ci_cd_risk exposed_service findings (not medium).
    assert sorted(art["facts"]["severity"] for art in ci_cd_artifacts) == ["critical", "high"]
    categories = sorted(row["category"] for row in db.findings["findings"].values())
    assert categories == ["exposed_service", "exposed_service", "leaked_credential"]


def test_github_actions_user_fallback_and_vendor_org_rejection(case, monkeypatch):
    def fake_request(self, host, address, method, path, **kwargs):
        assert host == "api.github.com"
        if path.startswith("/orgs/solo-dev/repos?"):
            return 404, [], b'{"message":"Not Found"}'
        if path.startswith("/users/solo-dev/repos?"):
            return 200, [], json.dumps([
                {"full_name": "solo-dev/tool", "private": False, "fork": False, "archived": False},
            ]).encode()
        if path == "/repos/solo-dev/tool/contents/.github/workflows":
            return 404, [], b'{"message":"Not Found"}'
        raise AssertionError(f"Unexpected path: {path}")

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("140.82.112.6"))
    monkeypatch.setattr(Network, "request", fake_request)

    net = Network(Scope(case / "scope.json"), "passive", lambda *a: None)
    facts, _, rows, host = github_actions.collect(net, "solo-dev")
    assert host == "api.github.com"
    assert facts["repos_checked"] == 1
    assert facts["workflows_scanned"] == 0
    assert facts["ci_cd_risk"] is False
    assert rows == []

    with pytest.raises(ValueError, match="third-party vendor"):
        github_actions.collect(net, "microsoft")


def test_sweep_tools_registers_github_actions_and_presets():
    tool = sweep_tools.TOOLS["github_actions"]
    assert tool.tier == "passive"
    assert tool.kinds == ("github_org",)
    assert tool.command("acme-corp", "example.test") == ["github-actions", "--org", "acme-corp"]
    assert "github_actions" in sweep_tools.TOOL_PRESETS["leak_hunt"]["tools"]
    assert "github_actions" in sweep_tools.TOOL_PRESETS["full_passive"]["tools"]
    assert "15 well-known" not in sweep_tools.TOOLS["exposures"].summary
    assert "well-known" in sweep_tools.TOOLS["exposures"].summary


# ---------------------------------------------------------------------------
# Audit security regressions (#2, #4, #5)
# ---------------------------------------------------------------------------

def test_audit_github_actions_redos_linear_time():
    adversarial = "${{ " * 32000
    t0 = time.perf_counter()
    assert github_actions.analyze_workflow("acme/repo", ".github/workflows/ci.yml", adversarial) == []
    elapsed_bare = time.perf_counter() - t0
    assert elapsed_bare < 0.25

    # Also exercise inside an actual `run:` block, with and without trailing real injection
    in_run = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: " + adversarial
    t1 = time.perf_counter()
    assert github_actions.analyze_workflow("acme/repo", ".github/workflows/ci.yml", in_run) == []
    assert (time.perf_counter() - t1) < 0.25

    in_run_with_hit = in_run + "${{ github.event.issue.title }}"
    t2 = time.perf_counter()
    risks = github_actions.analyze_workflow("acme/repo", ".github/workflows/ci.yml", in_run_with_hit)
    assert (time.perf_counter() - t2) < 0.25
    assert any(r["kind"] == "workflow_script_injection" for r in risks)


def test_audit_package_recon_truncated_targz_and_malformed_urls(case, monkeypatch):
    # Mid-stream truncated .tar.gz must return cleanly without raising EOFError/zlib.error
    valid_tgz = _make_targz({
        "pkg/a.py": "x = 1\n" * 200,
        "pkg/.env": "SECRET=ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n",
    })
    truncated = valid_tgz[: len(valid_tgz) // 2]
    files, rows, secrets_found = package_recon.scan_tarball_bytes(truncated, "trunc-pkg", platform="pypi")
    assert isinstance(files, list) and isinstance(rows, list) and isinstance(secrets_found, list)

    # Decompression bomb exceeding 8 MiB must be aborted cleanly without OOM or exception
    bomb_tgz = _make_targz({"pkg/zero.txt": b"\x00" * (9 * 1024 * 1024)})
    assert len(bomb_tgz) < 100_000  # compresses tiny
    b_files, b_rows, b_secrets = package_recon.scan_tarball_bytes(bomb_tgz, "bomb-pkg", platform="pypi")
    assert b_files == [] and b_rows == [] and b_secrets == []

    # Malformed PyPI archive URLs must all be rejected by _select_pypi_archive
    bad_urls = [
        {"url": "http://files.pythonhosted.org/packages/a/b/pkg-1.0.whl"},
        {"url": "https://files.pythonhosted.org:99999/packages/a/b/pkg-1.0.whl"},
        {"url": "https://files.pythonhosted.org:8443/packages/a/b/pkg-1.0.whl"},
        {"url": "https://user:pass@files.pythonhosted.org/packages/a/b/pkg-1.0.whl"},
        {"url": "https://files.pythonhosted.org/packages/a/../secret/pkg-1.0.whl"},
        {"url": "https://files.pythonhosted.org/other/pkg-1.0.whl"},
        {"url": "https://files.pythonhosted.org/packages/a/b/pkg-1.0.zip"},
    ]
    assert package_recon._select_pypi_archive(bad_urls) is None

    good_urls = [
        *bad_urls,
        {"url": "https://files.pythonhosted.org/packages/ab/cd/pkg-1.0-py3-none-any.whl"},
    ]
    assert package_recon._select_pypi_archive(good_urls) == ("whl", "/packages/ab/cd/pkg-1.0-py3-none-any.whl")

    # files.pythonhosted.org must resolve to pythonhosted.org zone in Network.provider_address
    net = Network(Scope(case / "scope.json"), "passive", lambda *a: None)
    with pytest.raises(ValueError, match="overlaps investigation scope"):
        net.provider_address("files.pythonhosted.org", "pythonhosted.org")

    # Malformed npm tarball URLs must be rejected before fetching the tarball
    tarball_fetches = []

    def fake_npm_request(self, host, address, method, path, **kwargs):
        if path.endswith("/latest"):
            return 200, [], json.dumps({
                "dist": {"tarball": "https://registry.npmjs.org:99999/@acme/sdk/-/../evil.tgz"}
            }).encode()
        tarball_fetches.append(path)
        return 200, [], b""

    monkeypatch.setattr(Network, "request", fake_npm_request)
    assert package_recon._fetch_and_scan_tarball(net, ip("104.16.25.34"), "@acme/sdk") == ([], [], [], b"")
    assert tarball_fetches == []


def test_audit_github_actions_public_query_fail_closed_private_and_traversal(case, monkeypatch):
    requested_paths = []

    def fake_request(self, host, address, method, path, **kwargs):
        requested_paths.append(path)
        if path.startswith("/orgs/acme-sec/repos?"):
            qs = parse_qs(urlsplit(path).query)
            assert qs.get("type") == ["public"]
            return 200, [], json.dumps([
                {"full_name": "acme-sec/missing-private-key", "fork": False, "archived": False},
                {"full_name": "acme-sec/null-private-key", "private": None, "fork": False, "archived": False},
                {"full_name": "acme-sec/is-private", "private": True, "fork": False, "archived": False},
                {"full_name": "acme-sec/..", "private": False, "fork": False, "archived": False},
                {"full_name": "acme-sec/.", "private": False, "fork": False, "archived": False},
                {"full_name": "acme-sec/bad..name", "private": False, "fork": False, "archived": False},
                {"full_name": "acme-sec/legit-public", "private": False, "fork": False, "archived": False},
            ]).encode()
        if path == "/repos/acme-sec/legit-public/contents/.github/workflows":
            return 404, [], b'{"message":"Not Found"}'
        raise AssertionError(f"Unexpected path requested: {path}")

    monkeypatch.setattr(Network, "provider_address", lambda *args: ip("140.82.112.6"))
    monkeypatch.setattr(Network, "request", fake_request)

    net = Network(Scope(case / "scope.json"), "passive", lambda *a: None)
    facts, _, _, _ = github_actions.collect(net, "acme-sec")
    assert facts["repos_checked"] == 1
    assert any(p.startswith("/orgs/acme-sec/repos?") and "type=public" in p for p in requested_paths)
    assert requested_paths[-1] == "/repos/acme-sec/legit-public/contents/.github/workflows"
