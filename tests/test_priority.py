"""The remediation-priority ordering: tier parity with the dashboard, and the "reached first" sort."""

from harness import priority


def finding(category, status="unverified", **extra):
    row = {"category": category, "status": status, "artifact": "a1"}
    row.update(extra)
    return row


def confirmed(category, severity, preconditions=(), **extra):
    review = {"verdict": "confirmed", "impact": "data", "preconditions": list(preconditions),
              "reason": "", "severity": severity}
    return finding(category, status="confirmed_exposure", severity=severity, review=review, **extra)


# --- tier() ports findingTier in lineage-graph.js ---

def test_closed_findings_have_no_tier():
    assert priority.tier(finding("exposed_service", status="remediated"), {}) == ""
    assert priority.tier(finding("leaked_credential", status="false_positive"), {}) == ""


def test_session_cookie_and_published_reference_are_info():
    assert priority.tier(finding("leaked_credential"), {"secret_type": "session_cookie"}) == "info"
    assert priority.tier(finding("exposed_service"), {"relationship": "published_endpoint_reference"}) == "info"


def test_unconfirmed_is_a_lead():
    # Unconfirmed on an unconfirmed artifact is a lead...
    assert priority.tier(finding("leaked_credential"), {"confidence": "inferred"}) == "lead"
    # ...and so is anything the reviewer turned down, even on a confirmed artifact.
    assert priority.tier(finding("exposed_service", review={"verdict": "unproven"}),
                         {"confidence": "confirmed"}) == "lead"


def test_unconfirmed_on_confirmed_artifact_without_review_uses_category_default():
    # Matches findingTier: not a lead, so the category fallback applies pending triage.
    assert priority.tier(finding("leaked_credential"), {"confidence": "confirmed"}) == "high"


def test_confirmed_takes_its_reviewed_severity():
    assert priority.tier(confirmed("exposed_service", "critical"), {"confidence": "confirmed"}) == "critical"
    assert priority.tier(confirmed("exposed_service", "medium"), {"confidence": "confirmed"}) == "medium"


def test_category_fallback_when_confirmed_without_severity():
    art = {"confidence": "confirmed"}
    assert priority.tier(finding("dangling_dns", status="confirmed_exposure"), art) == "high"
    assert priority.tier(finding("exposed_storage", status="confirmed_exposure"), art) == "high"
    assert priority.tier(finding("leaked_credential", status="confirmed_exposure"), art) == "high"
    assert priority.tier(finding("shadow_it", status="confirmed_exposure"), art) == "medium"
    assert priority.tier(finding("infrastructure_link", status="confirmed_exposure"), art) == "low"


def test_public_client_key_credential_is_low():
    art = {"confidence": "confirmed", "classification": "public_client_key"}
    assert priority.tier(finding("leaked_credential", status="confirmed_exposure"), art) == "low"


def test_exposed_service_uses_facts_severity_fallback():
    art = {"confidence": "confirmed", "facts": {"severity": "low"}}
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"), art) == "low"
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"),
                         {"confidence": "confirmed", "facts": {}}) == "medium"


# --- ordered(): reached-first sort ---

def test_direct_access_class_outranks_a_foothold_in_the_same_tier():
    findings = {
        "svc": confirmed("exposed_service", "high"),
        "cred": confirmed("leaked_credential", "high"),
    }
    order = [entry["id"] for entry in priority.ordered(findings, {})]
    assert order == ["cred", "svc"]


def test_fewer_preconditions_comes_first_within_a_class_and_tier():
    findings = {
        "needs": confirmed("exposed_service", "high", preconditions=["a valid session", "CSRF token"]),
        "bare": confirmed("exposed_service", "high"),
    }
    order = [entry["id"] for entry in priority.ordered(findings, {})]
    assert order == ["bare", "needs"]


def test_severity_tier_dominates_class():
    findings = {
        "cred_low": confirmed("leaked_credential", "low"),
        "svc_crit": confirmed("exposed_service", "critical"),
    }
    order = [entry["id"] for entry in priority.ordered(findings, {})]
    assert order == ["svc_crit", "cred_low"]


def test_closed_dropped_and_leads_rank_after_confirmed():
    findings = {
        "closed": finding("leaked_credential", status="false_positive"),
        "lead": finding("dangling_dns", review={"verdict": "unproven"}),
        "confirmed": confirmed("exposed_storage", "high"),
    }
    entries = priority.ordered(findings, {"a1": {"confidence": "confirmed"}})
    ids = [entry["id"] for entry in entries]
    assert "closed" not in ids
    assert ids == ["confirmed", "lead"]


# --- immediate() and reason() ---

def test_immediate_is_confirmed_direct_class_with_no_preconditions():
    assert priority.immediate(confirmed("leaked_credential", "high"), {}, "high") is True
    assert priority.immediate(confirmed("leaked_credential", "high", preconditions=["x"]), {}, "high") is False
    # Known-vulnerable software is not a direct-access class, so never "immediate".
    assert priority.immediate(confirmed("vulnerable_software", "high"), {}, "high") is False
    # A lead is never immediate.
    assert priority.immediate(finding("leaked_credential", review={"verdict": "unproven"}), {}, "lead") is False


def test_reason_carries_class_guidance_and_reachability():
    reach = priority.reason(confirmed("leaked_credential", "high"), {}, "high")
    assert "rotate it" in reach and "Reachable as it stands." in reach
    needs = priority.reason(confirmed("exposed_service", "high", preconditions=["a valid session"]), {}, "high")
    assert "Needs a valid session." in needs
    lead = priority.reason(finding("dangling_dns", review={"verdict": "unproven"}), {}, "lead")
    assert lead.startswith("Lead to check first -- ")


# --- brief section rendering ---

def test_brief_remediation_section_orders_and_labels():
    from harness import brief
    planner = {
        "artifacts": {
            "a1": {"confidence": "confirmed", "pivot": "p1", "facts": {"host": "api.example.test"}},
            "a2": {"confidence": "confirmed", "pivot": "p1", "facts": {"host": "www.example.test", "path": "/admin"}},
        },
        "pivots": {"p1": {"seed": "s1"}},
        "seeds": {"s1": {"value": "example.test", "kind": "domain"}},
        "intent_updates": {},
    }
    findings = {
        "svc": confirmed("exposed_service", "high", artifact="a2"),
        "cred": confirmed("leaked_credential", "high", artifact="a1"),
    }
    lines = brief.remediation(planner, findings)
    text = "\n".join(lines)
    assert "## Remediation priority" in text
    assert "Reachable immediately:** 1" in text  # the credential; the exposed service is a foothold, not direct
    # The credential (direct access) is ranked above the exposed service in the same tier.
    assert text.index("Leaked credential") < text.index("Exposed service")
    assert "api.example.test" in text and "/admin" in text


# --- Wave 3A priority tier & chain_scores upgrades ---

def test_exposed_storage_open_honors_facts_severity_or_defaults_high():
    open_crit = {"confidence": "confirmed", "facts": {"access": "open", "severity": "critical"}}
    assert priority.tier(finding("exposed_storage", status="confirmed_exposure"), open_crit) == "critical"
    verified_open = {"confidence": "confirmed", "facts": {"verified_open": True}}
    assert priority.tier(finding("exposed_storage", status="confirmed_exposure"), verified_open) == "high"
    open_invalid = {"confidence": "confirmed", "facts": {"access": "open", "severity": "info"}}
    assert priority.tier(finding("exposed_storage", status="confirmed_exposure"), open_invalid) == "high"


def test_leaked_credential_jwks_private_key_is_critical():
    art = {"confidence": "confirmed", "secret_type": "jwks_private_key"}
    assert priority.tier(finding("leaked_credential", status="confirmed_exposure"), art) == "critical"


def test_exposed_service_supply_chain_and_jwks_tiers():
    jwks_rel = {"confidence": "confirmed", "relationship": "jwks_private_key", "facts": {}}
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"), jwks_rel) == "critical"
    jwks_fact = {"confidence": "confirmed", "facts": {"jwks_private_key": True, "severity": "high"}}
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"), jwks_fact) == "critical"
    unclaimed = {"confidence": "confirmed", "relationship": "unclaimed_scoped_package", "facts": {}}
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"), unclaimed) == "high"
    unclaimed_pypi = {"confidence": "confirmed", "relationship": "unclaimed_pypi_package", "facts": {}}
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"), unclaimed_pypi) == "high"
    cicd_crit = {"confidence": "confirmed", "relationship": "ci_cd_risk", "facts": {"severity": "critical"}}
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"), cicd_crit) == "critical"
    cicd_default = {"confidence": "confirmed", "facts": {"ci_cd_risk": True}}
    assert priority.tier(finding("exposed_service", status="confirmed_exposure"), cicd_default) == "high"


def test_vulnerable_software_kev_and_critical_tiers():
    kev_art = {"confidence": "confirmed", "facts": {"kev": ["CVE-2024-1234"], "critical": []}}
    assert priority.tier(finding("vulnerable_software", status="confirmed_exposure"), kev_art) == "high"
    kev_total_art = {"confidence": "confirmed", "facts": {"kev_total": 1}}
    assert priority.tier(finding("vulnerable_software", status="confirmed_exposure"), kev_total_art) == "high"
    crit_art = {"confidence": "confirmed", "facts": {"critical": ["CVE-2024-9999"]}}
    assert priority.tier(finding("vulnerable_software", status="confirmed_exposure"), crit_art) == "medium"
    crit_high = {"confidence": "confirmed", "facts": {"critical_total": 2, "severity": "high"}}
    assert priority.tier(finding("vulnerable_software", status="confirmed_exposure"), crit_high) == "high"
    plain_art = {"confidence": "confirmed", "facts": {}}
    assert priority.tier(finding("vulnerable_software", status="confirmed_exposure"), plain_art) == "low"


def test_ordered_uses_chain_scores_as_tie_breaker_before_is_new():
    findings = {
        "new_no_chain": confirmed("exposed_service", "high", is_new=True),
        "old_in_chain": confirmed("exposed_service", "high", is_new=False),
    }
    # Without chain_scores, is_new breaks the tie
    assert [e["id"] for e in priority.ordered(findings, {})] == ["new_no_chain", "old_in_chain"]
    # With chain_scores, higher blast-radius score outranks is_new
    assert [e["id"] for e in priority.ordered(findings, {}, chain_scores={"old_in_chain": 88})] == [
        "old_in_chain", "new_no_chain"
    ]
    # Tier still dominates chain_scores
    findings_mixed = {
        "crit": confirmed("exposed_service", "critical"),
        "high_chain": confirmed("exposed_service", "high"),
    }
    assert [e["id"] for e in priority.ordered(findings_mixed, {}, chain_scores={"high_chain": 100})] == [
        "crit", "high_chain"
    ]

