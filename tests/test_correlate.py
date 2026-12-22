"""Deterministic tests for harness/correlate.py and brief.exposure_chains."""

import hashlib
import json
from types import SimpleNamespace

import ghostrecon
from harness import brief, correlate, priority
from harness.state import Investigation


def _sha(label):
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _add_obs(db, kind, seed_val, source, facts, *, mode="passive", platform="fixture", label=None):
    edge = ghostrecon.pivot(db, kind, seed_val, source, mode)
    sha = _sha(label or f"{source}:{seed_val}:{json.dumps(facts, sort_keys=True)}")
    return ghostrecon.observe(db, edge, platform, facts, sha)["artifact"], edge, sha


def _add_cred(db, kind, seed_val, source, *, secret_type="github_token", classification="private_credential",
              severity="high", repo_or_url="https://github.com/acme/web", masked_preview="ghp_****12",
              secret_hash="h1", jwt_claims=None, status="confirmed_exposure", category="leaked_credential"):
    edge = ghostrecon.pivot(db, kind, seed_val, source, "passive")
    row = {
        "pivot": edge,
        "confidence": "confirmed",
        "source_platform": source,
        "secret_type": secret_type,
        "classification": classification,
        "severity": severity,
        "repo_or_url": repo_or_url,
        "masked_preview": masked_preview,
        "secret_value_hash": secret_hash,
        "sha256_of_evidence": _sha(f"cred:{secret_hash}:{repo_or_url}"),
    }
    if jwt_claims:
        row["jwt_claims"] = jwt_claims
    art_id = db.record("artifacts", row)
    fid = db.finding(art_id, category)
    db.findings["findings"][fid]["status"] = status
    return art_id, fid


def test_empty_case_produces_empty_report_and_brief_notice(tmp_path):
    db = Investigation(tmp_path)
    report = correlate.correlate(db)
    assert report["chains"] == []
    assert report["highest_leverage_fix"] is None
    assert report["summary"] == {
        "total_chains": 0,
        "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "by_type": {},
        "affected_asset_count": 0,
    }
    assert correlate.finding_chain_scores(report) == {}

    scope = SimpleNamespace(investigation="empty", allow=[], exclude=[])
    rendered = brief.render(db.snapshot(), scope)
    assert "## Compound exposure chains & blast radius" in rendered
    assert "No multi-hop exposure chains identified." in rendered


def test_origin_bypass_chain_with_risky_ports_and_kev(tmp_path):
    db = Investigation(tmp_path)
    orig_art, _, _ = _add_obs(
        db, "domain", "www.acme.test", "origin",
        {
            "host": "www.acme.test",
            "candidate_ip": "198.51.100.42",
            "matches_certificate": True,
            "matches_spki": True,
        },
        mode="active",
    )
    orig_fid = db.finding(orig_art, "exposed_service")
    db.findings["findings"][orig_fid]["status"] = "confirmed_exposure"

    port_art, _, _ = _add_obs(
        db, "ip", "198.51.100.42", "ioc-enrich",
        {
            "ip": "198.51.100.42",
            "ports": [443, 6379, 2375],
            "risky_ports": [
                {"port": 2375, "service": "Docker API (unencrypted)", "severity": "critical"},
                {"port": 6379, "service": "Redis", "severity": "high"},
            ],
        },
    )
    port_fid = db.finding(port_art, "exposed_service")
    db.findings["findings"][port_fid]["status"] = "confirmed_exposure"

    vuln_art, _, _ = _add_obs(
        db, "domain", "acme.test", "vulns",
        {
            "product": "nginx",
            "version": "1.18.0",
            "hosts": ["www.acme.test"],
            "kev": [{"id": "CVE-2024-0001", "cvss": 9.8}],
            "kev_total": 1,
        },
    )
    vuln_fid = db.finding(vuln_art, "vulnerable_software")

    # Accepts both Investigation and snapshot dict deterministically
    r1 = correlate.correlate(db)
    r2 = correlate.correlate(db.snapshot())
    assert r1 == r2

    origin_chains = [c for c in r1["chains"] if c["type"] == "origin_bypass_chain"]
    assert len(origin_chains) == 1
    chain = origin_chains[0]
    assert chain["severity"] == "critical"
    assert chain["fix_key"] == "origin_lockdown:198.51.100.42"
    assert 1 <= chain["blast_radius_score"] <= 100
    assert {"www.acme.test", "198.51.100.42"} <= set(chain["affected_assets"])
    assert {orig_fid, port_fid, vuln_fid} <= set(chain["finding_ids"])
    assert len(chain["hops"]) >= 3
    assert all(h["evidence_sha256"] for h in chain["hops"])

    scores = correlate.finding_chain_scores(r1)
    assert scores[orig_fid] == chain["blast_radius_score"]
    assert scores[port_fid] == chain["blast_radius_score"]


def test_secret_to_surface_chain_excludes_cookies_and_public_keys(tmp_path):
    db = Investigation(tmp_path)
    # Noise credentials that must NOT create secret_to_surface_chain
    _add_cred(db, "domain", "api.acme.test", "probe", secret_type="session_cookie",
              classification="issued_session", severity="info", repo_or_url="https://api.acme.test/", secret_hash="cookie1")
    _add_cred(db, "domain", "api.acme.test", "probe", secret_type="service_token",
              classification="public_client_key", severity="low", repo_or_url="https://api.acme.test/app.js", secret_hash="pub1")

    # Live surfaces on api.acme.test and acme-backups bucket
    _add_obs(
        db, "domain", "api.acme.test", "cors",
        {
            "host": "api.acme.test",
            "cors_probes": [{"probe": "arbitrary_origin", "reflected_with_credentials": True}],
            "disclosure": True,
            "severity": "high",
        },
        mode="active",
    )
    _add_obs(
        db, "domain", "acme.test", "cloud-recon",
        {
            "domain": "acme.test",
            "cloud_assets": [
                {"service": "aws_s3", "name": "acme-backups", "url": "https://acme-backups.s3.amazonaws.com/", "access": "open"},
            ],
        },
    )

    # With only cookie + public key, zero secret_to_surface chains
    assert [c for c in correlate.correlate(db)["chains"] if c["type"] == "secret_to_surface_chain"] == []

    # Add a real leaked GitHub token in acme org -> pairs with BOTH surfaces -> highest_leverage_fix severs >= 2 chains!
    _, cred_fid = _add_cred(
        db, "organization", "acme", "github-events",
        secret_type="github_token", classification="private_credential", severity="high",
        repo_or_url="https://github.com/acme/backend", secret_hash="realkey123456",
    )

    report = correlate.correlate(db)
    s2s = [c for c in report["chains"] if c["type"] == "secret_to_surface_chain"]
    assert len(s2s) == 2
    assert all(cred_fid in c["finding_ids"] for c in s2s)
    top_fix = report["highest_leverage_fix"]
    assert top_fix is not None
    assert top_fix["severs_chains"] == 2
    assert top_fix["fix_key"] == "rotate_credential:realkey12345"


def test_ai_gateway_compound_chain(tmp_path):
    db = Investigation(tmp_path)
    _add_obs(
        db, "domain", "ai.acme.test", "exposures",
        {
            "host": "ai.acme.test",
            "address": "203.0.113.55",
            "path": "/mcp/sse",
            "signature_matched": True,
            "severity": "high",
        },
        mode="active",
    )
    _add_obs(
        db, "domain", "ai.acme.test", "cors",
        {
            "host": "ai.acme.test",
            "cors_probes": [{"probe": "arbitrary_origin", "reflected_with_credentials": True}],
            "disclosure": True,
            "severity": "high",
        },
        mode="active",
    )
    _add_obs(
        db, "ip", "203.0.113.55", "ioc-enrich",
        {
            "ip": "203.0.113.55",
            "risky_ports": [{"port": 6333, "service": "Qdrant HTTP API", "severity": "high"}],
        },
    )

    report = correlate.correlate(db)
    ai_chains = [c for c in report["chains"] if c["type"] == "ai_gateway_compound_chain"]
    assert len(ai_chains) >= 1
    assert any(c["fix_key"] == "ai_gateway_lockdown:ai.acme.test" for c in ai_chains)


def test_supply_chain_identity_chain(tmp_path):
    db = Investigation(tmp_path)
    pkg_art, edge, _ = _add_obs(
        db, "domain", "acme.test", "packages",
        {"domain": "acme.test", "unclaimed_packages": ["@acme/internal-sdk"]},
    )
    lead = db.record("artifacts", {
        "pivot": edge, "confidence": "inferred", "related": pkg_art,
        "relationship": "unclaimed_scoped_package",
        "facts": {"package": "@acme/internal-sdk", "severity": "high"},
    })
    pkg_fid = db.finding(lead, "exposed_service")
    db.findings["findings"][pkg_fid]["status"] = "confirmed_exposure"

    _add_obs(
        db, "domain", "acme.test", "dns-records",
        {"host": "acme.test", "dmarc_policy": "none", "spf_policy": "softfail_all"},
    )
    _add_obs(
        db, "domain", "auth.acme.test", "exposures",
        {
            "host": "auth.acme.test",
            "path": "/.well-known/jwks.json",
            "signature_matched": True,
            "jwks_private_key": True,
            "severity": "critical",
            "disclosure": True,
        },
        mode="active",
    )

    report = correlate.correlate(db)
    sc_chains = [c for c in report["chains"] if c["type"] == "supply_chain_identity_chain"]
    assert len(sc_chains) >= 2
    assert any(c["severity"] == "critical" for c in sc_chains)
    assert any(c["fix_key"] == "supply_chain_hardening:acme.test" for c in sc_chains)


def test_shared_infra_blast_radius_excludes_cdn_and_scales_with_cluster(tmp_path):
    db = Investigation(tmp_path)
    # 3 hosts sharing a non-CDN IP and same SPKI
    for sub in ("a.acme.test", "b.acme.test", "c.acme.test"):
        _add_obs(
            db, "domain", sub, "probe",
            {"host": sub, "address": "198.51.100.77", "tls_spki_sha256": "spki-shared-123"},
            mode="active",
        )
    # 2 hosts sharing a Cloudflare CDN IP -> MUST NOT trigger non-CDN IP shared infra chain
    for sub in ("cdn1.acme.test", "cdn2.acme.test"):
        _add_obs(
            db, "domain", sub, "probe",
            {"host": sub, "address": "104.16.1.10"},
            mode="active",
        )
    # Open HIGH finding on a.acme.test and cdn1.acme.test
    exp_a, _, _ = _add_obs(
        db, "domain", "a.acme.test", "exposures",
        {"host": "a.acme.test", "path": "/.env", "signature_matched": True, "severity": "high", "disclosure": True},
        mode="active",
    )
    fa = db.finding(exp_a, "exposed_service")
    db.findings["findings"][fa]["status"] = "confirmed_exposure"

    exp_cdn, _, _ = _add_obs(
        db, "domain", "cdn1.acme.test", "exposures",
        {"host": "cdn1.acme.test", "path": "/.env", "signature_matched": True, "severity": "high", "disclosure": True},
        mode="active",
    )
    fcdn = db.finding(exp_cdn, "exposed_service")
    db.findings["findings"][fcdn]["status"] = "confirmed_exposure"

    report = correlate.correlate(db)
    shared = [c for c in report["chains"] if c["type"] == "shared_infra_blast_radius"]
    assert any("198.51.100.77" in c["fix_key"] for c in shared)
    assert any("tls_spki_sha256" in c["fix_key"] for c in shared)
    assert not any("104.16.1.10" in c["fix_key"] for c in shared)

    ip_chain = next(c for c in shared if "198.51.100.77" in c["fix_key"])
    score_3 = ip_chain["blast_radius_score"]

    # Add 2 more hosts on same IP -> blast radius increases
    for sub in ("d.acme.test", "e.acme.test"):
        _add_obs(db, "domain", sub, "probe", {"host": sub, "address": "198.51.100.77"}, mode="active")
    report2 = correlate.correlate(db)
    ip_chain2 = next(c for c in report2["chains"] if c["type"] == "shared_infra_blast_radius" and "198.51.100.77" in c["fix_key"])
    assert ip_chain2["blast_radius_score"] > score_3


def test_baas_exposure_chain_firebase_and_supabase(tmp_path):
    db = Investigation(tmp_path)
    _add_obs(
        db, "domain", "app.acme.test", "probe",
        {
            "host": "app.acme.test",
            "baas_endpoints": ["https://xyzprojref1234.supabase.co"],
        },
        mode="active",
    )
    _add_cred(
        db, "domain", "app.acme.test", "probe",
        secret_type="jwt", classification="private_credential", severity="critical",
        repo_or_url="https://app.acme.test/main.js", secret_hash="sbservice1",
        jwt_claims={"role": "service_role", "ref": "xyzprojref1234", "iss": "supabase"},
    )
    _add_obs(
        db, "domain", "acme.test", "cloud-recon",
        {
            "domain": "acme.test",
            "cloud_assets": [
                {
                    "service": "firebase_rtdb",
                    "name": "acme-default-rtdb",
                    "url": "https://acme-default-rtdb.firebaseio.com/.json?shallow=true",
                    "access": "open",
                }
            ],
        },
    )

    report = correlate.correlate(db)
    baas = [c for c in report["chains"] if c["type"] == "baas_exposure_chain"]
    assert len(baas) >= 2
    assert any("xyzprojref1234.supabase.co" in c["affected_assets"] and c["severity"] == "critical" for c in baas)
    assert any("acme-default-rtdb.firebaseio.com" in c["affected_assets"] and c["severity"] == "critical" for c in baas)


def test_closed_findings_are_ignored_and_brief_escapes_table(tmp_path):
    db = Investigation(tmp_path)
    orig_art, _, _ = _add_obs(
        db, "domain", "www.acme.test", "origin",
        {"host": "www.acme.test", "candidate_ip": "198.51.100.88", "matches_certificate": True},
        mode="active",
    )
    fid1 = db.finding(orig_art, "exposed_service")
    db.findings["findings"][fid1]["status"] = "false_positive"

    port_art, _, _ = _add_obs(
        db, "ip", "198.51.100.88", "ioc-enrich",
        {"ip": "198.51.100.88", "risky_ports": [{"port": 6379, "service": "Redis", "severity": "high"}]},
    )
    fid2 = db.finding(port_art, "exposed_service")
    db.findings["findings"][fid2]["status"] = "remediated"

    # Both underlying artifacts are exclusively tied to closed findings -> zero chains!
    assert correlate.correlate(db)["chains"] == []

    # Re-open and verify brief renders table + Highest-leverage fix + scrubs secrets
    db.findings["findings"][fid1]["status"] = "confirmed_exposure"
    db.findings["findings"][fid2]["status"] = "confirmed_exposure"
    scope = SimpleNamespace(investigation="acme", allow=[], exclude=[])
    md = brief.render(db.snapshot(), scope)
    assert "## Compound exposure chains & blast radius" in md
    assert "**Highest-leverage fix:**" in md
    assert "| # | Severity | Score | Chain | Affected assets | Hops (Evidence SHA-256) | Remediation |" in md
    assert "origin&#95;lockdown:198.51.100.88" in md
