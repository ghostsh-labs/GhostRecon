"""Order the findings a case already recorded by how directly an outsider reaches them, so the operator fixes the
most reachable exposures first.

Nothing here contacts a target, sends a request, or infers anything new. It reads findings already written to
state and sorts them, and writes a short remediation reason for each. This is triage over evidence we already
hold: detection and prioritisation only. It never tests, reaches, or acts on anything, and nothing here is an
instruction for doing so -- the reasons are written for the defender deciding what to remediate first.

The order has two ideas. First the severity tier the dashboard already assigns (critical..info), ported here so
the Markdown brief and the dashboard agree. Then, within a tier, how directly the finding hands an outsider data
or control with no further step: a working credential is access itself, a takeover-able record is control of the
org's own name, open storage is data to read, and so on down to correlations that only widen the picture. A
finding with fewer preconditions is reached sooner than one that needs several, so that breaks remaining ties.
"""

TIERS = ("critical", "high", "medium", "low", "lead", "info")
RISKS = ("critical", "high", "medium", "low")
TIER_RANK = {tier: index for index, tier in enumerate(TIERS)}

# Finding categories ordered by how directly, once the finding is true, an outsider obtains data or control with
# no further step -- most direct first. The rank orders the fix list; the note is remediation guidance for the
# defender, never a method for reaching anything.
EXPOSURE_CLASS = (
    ("leaked_credential", "A working credential is access itself -- rotate it before anything else."),
    ("dangling_dns", "A takeover-able record lets someone serve content on the org's own name -- reclaim or remove it."),
    ("exposed_storage", "Open storage is data an outsider can read directly -- restrict it."),
    ("exposed_service", "An exposed surface or internals disclosure is a foothold to work from -- close or gate it."),
    ("vulnerable_software", "A known-vulnerable version is a documented weakness once matched -- patch to a fixed build."),
    ("shadow_it", "An unmanaged asset widens the surface nobody is watching -- bring it under management or retire it."),
    ("weak_email_posture", "Weak SPF/DKIM/DMARC lets someone send as the domain -- tighten the records."),
    ("infrastructure_link", "A correlation that widens the picture -- review it for context."),
)
CLASS_RANK = {name: index for index, (name, _) in enumerate(EXPOSURE_CLASS)}
CLASS_NOTE = dict(EXPOSURE_CLASS)
# The direct-access classes: a finding here, confirmed and needing nothing, is reachable as it stands.
IMMEDIATE_CLASSES = {"leaked_credential", "dangling_dns", "exposed_storage"}


def facts_of(artifact):
    facts = artifact.get("facts") if isinstance(artifact, dict) else None
    return facts if isinstance(facts, dict) else {}


def tier(finding, artifact):
    """Which bucket a finding belongs in. A faithful port of findingTier in lineage-graph.js; keep the two in
    step. Returns "" for findings that are closed (remediated or ruled a false positive)."""
    artifact = artifact if isinstance(artifact, dict) else {}
    if finding.get("status") in ("false_positive", "remediated"):
        return ""
    if artifact.get("relationship") == "published_endpoint_reference" or artifact.get("secret_type") == "session_cookie":
        return "info"
    confirmed = finding.get("status") == "confirmed_exposure"
    if not confirmed and (finding.get("review") or artifact.get("confidence") != "confirmed"):
        return "lead"
    if confirmed and finding.get("severity") in RISKS:
        return finding["severity"]
    category = finding.get("category")
    facts = facts_of(artifact)
    if category == "dangling_dns":
        return "high"
    if category == "exposed_storage":
        if facts.get("verified_open") is True or facts.get("access") == "open":
            severity = facts.get("severity")
            return severity if severity in RISKS else "high"
        return "high"
    if category == "leaked_credential":
        if artifact.get("secret_type") == "jwks_private_key":
            return "critical"
        if artifact.get("classification") == "public_client_key" or artifact.get("secret_type") == "credential_assignment":
            return "low"
        if artifact.get("severity") == "critical":
            return "critical"
        return "high"
    if category == "exposed_service":
        rel = artifact.get("relationship")
        if rel == "jwks_private_key" or facts.get("jwks_private_key"):
            return "critical"
        if (rel in ("unclaimed_scoped_package", "unclaimed_package", "unclaimed_pypi_package", "ci_cd_risk")
                or facts.get("ci_cd_risk") or facts.get("unclaimed_package")):
            severity = facts.get("severity")
            return severity if severity in TIERS else "high"
        severity = facts.get("severity")
        return severity if severity in TIERS else "medium"
    if category == "vulnerable_software":
        kev = facts.get("kev")
        kev_total = facts.get("kev_total", 0)
        if ((isinstance(kev, (list, tuple, set)) and len(kev) > 0)
                or (isinstance(kev_total, int) and not isinstance(kev_total, bool) and kev_total > 0)):
            return "high"
        crit = facts.get("critical")
        crit_total = facts.get("critical_total", 0)
        if ((isinstance(crit, (list, tuple, set)) and len(crit) > 0)
                or (isinstance(crit_total, int) and not isinstance(crit_total, bool) and crit_total > 0)):
            severity = facts.get("severity")
            return severity if severity in ("high", "medium") else "medium"
        severity = facts.get("severity")
        return severity if severity in TIERS else "low"
    if category == "shadow_it":
        return "medium"
    return "low"


def preconditions(finding):
    review = finding.get("review")
    needs = review.get("preconditions") if isinstance(review, dict) else None
    return [need for need in needs if isinstance(need, str) and need.strip()] if isinstance(needs, list) else []


def immediate(finding, artifact, level):
    """True when the finding is confirmed, in a risk tier, needs nothing further, and is a direct-access class:
    the exposures an opportunistic scan surfaces as they stand, with no credential and no precondition."""
    return (finding.get("status") == "confirmed_exposure" and level in RISKS
            and not preconditions(finding) and finding.get("category") in IMMEDIATE_CLASSES)


def sort_key(finding, artifact, level, chain_score=0):
    confirmed = finding.get("status") == "confirmed_exposure"
    score = int(chain_score) if isinstance(chain_score, (int, float)) and not isinstance(chain_score, bool) else 0
    return (TIER_RANK.get(level, len(TIERS)),
            0 if confirmed else 1,
            CLASS_RANK.get(finding.get("category"), len(EXPOSURE_CLASS)),
            len(preconditions(finding)),
            -score,
            0 if finding.get("is_new") else 1)


def reason(finding, artifact, level):
    """One line of remediation guidance: why this finding sits where it does in the fix list."""
    note = CLASS_NOTE.get(finding.get("category"), "Review it for context.")
    if level == "lead":
        return "Lead to check first -- " + note[0].lower() + note[1:]
    needs = preconditions(finding)
    reach = "Reachable as it stands." if not needs else "Needs " + "; ".join(needs[:3]) + "."
    return note + " " + reach


def ordered(findings, artifacts, *, chain_scores=None):
    """Findings ranked for remediation, closed ones dropped. Each entry is a dict with the finding id, its
    category, tier, the asset-less reason line, whether it is reachable immediately, and the finding/artifact."""
    scores = chain_scores if isinstance(chain_scores, dict) else {}
    entries = []
    for uid, finding in (findings or {}).items():
        artifact = (artifacts or {}).get(finding.get("artifact"), {})
        level = tier(finding, artifact)
        if not level:
            continue
        score = scores.get(uid, 0) if scores else 0
        entries.append({
            "id": uid, "category": finding.get("category"), "tier": level,
            "reason": reason(finding, artifact, level), "immediate": immediate(finding, artifact, level),
            "preconditions": preconditions(finding), "finding": finding, "artifact": artifact,
            "key": sort_key(finding, artifact, level, chain_score=score),
        })
    entries.sort(key=lambda entry: entry["key"])
    return entries
