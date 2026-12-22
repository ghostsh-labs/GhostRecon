"""Settle leads with evidence GhostRecon already holds, so a check closes a question instead of adding to a pile.

Code decides first, with no model call. Suppose a URL was requested and it came back not served, behind
authentication, behind a CDN or WAF challenge, as the host's catch-all page, as a redirect, or as a bare error page.
Then the lead it backed is ruled out, and the reason and evidence hash are recorded on the finding. Only a response
that served distinct content stays open, for the reviewer to judge against the hypothesis.
"""

import re
from datetime import datetime, timezone

from .secrets import scrub

# Interstitials served instead of the resource: Cloudflare, Akamai, Imperva/Incapsula, Sucuri, DDoS-Guard.
CHALLENGE_TITLE = re.compile(r"(?i)^\s*(?:just a moment\.\.\.|attention required! \| cloudflare|access denied|"
                             r"sucuri website firewall|ddos-guard|request rejected)")
CHALLENGE_TEXT = re.compile(r"(?i)cf-chl|challenge-platform|incapsula incident id|_incapsula_resource|"
                            r"errors\.edgesuite\.net")
# Outcomes that answer "is something exposed at this URL?" with no.
NEGATIVE = {"not_served", "cdn_challenge", "auth_required", "denied", "redirect", "server_error", "app_shell"}


def now():
    return datetime.now(timezone.utc).isoformat()


def responses(db):
    """{url: (facts, evidence sha256)} for the latest recorded GET/HEAD of each URL (verify or exposures)."""
    latest = {}
    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if (artifact.get("confidence") != "confirmed" or not isinstance(facts, dict)
                or not isinstance(facts.get("url"), str) or not isinstance(facts.get("http_status"), int)):
            continue
        stamp = artifact.get("last_seen") or artifact.get("first_seen") or ""
        if facts["url"] not in latest or stamp >= latest[facts["url"]][0]:
            latest[facts["url"]] = (stamp, facts, artifact.get("sha256_of_evidence", ""))
    return {url: (facts, sha256) for url, (_, facts, sha256) in latest.items()}


def signature(facts):
    return (facts.get("http_status"), facts.get("title") or "", facts.get("content_type") or "",
            facts.get("content_length"))


def catch_all(db, recorded):
    """{host: {signature}} for pages a host serves for any path. One is the exposures run's random not-found
    path when it answered 2xx. Another is the same page coming back for two different paths."""
    pages = {}
    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        baseline = facts.get("baseline") if isinstance(facts, dict) else None
        if isinstance(baseline, dict) and isinstance(facts.get("host"), str) and isinstance(baseline.get("status"), int):
            if 200 <= baseline["status"] < 300:
                pages.setdefault(facts["host"], set()).add(
                    (baseline["status"], baseline.get("title") or "", baseline.get("content_type") or "",
                     baseline.get("length")))
    seen = {}
    for url, (facts, _) in recorded.items():
        if facts.get("method") == "HEAD" or not 200 <= facts["http_status"] < 300:
            continue
        seen.setdefault((facts.get("host"), signature(facts)), set()).add(url)
    for (host, key), urls in seen.items():
        if len(urls) >= 2:
            pages.setdefault(host, set()).add(key)
    return pages


def outcome(facts, shells=()):
    """(outcome, reason) for one recorded response. "content" means it served something distinct."""
    status = facts["http_status"]
    text = str(facts.get("body_snippet") or facts.get("preview") or "")
    named = re.search(r"(?is)<title>(.*?)</title>", text)  # exposures keeps a snippet, not a parsed title
    title = str(facts.get("title") or (" ".join(named.group(1).split()) if named else ""))
    kind = facts.get("content_type") or "content"
    if facts.get("disclosure") is True:
        return "content", f"HTTP {status}: {facts.get('note') or 'shows a disclosure GhostRecon verified'}"
    if status in (404, 410):
        return "not_served", f"HTTP {status}: not served"
    if CHALLENGE_TITLE.search(title) or CHALLENGE_TEXT.search(text):
        return "cdn_challenge", f"HTTP {status}: a CDN or WAF challenge page ({title or 'no title'}), not the resource"
    if status == 401 or facts.get("www_authenticate"):
        return "auth_required", f"HTTP {status}: requires authentication"
    if status == 403:
        return "denied", "HTTP 403: access denied"
    if 300 <= status < 400:
        where = facts.get("redirect_location")
        return "redirect", f"HTTP {status}: redirects" + (f" to {scrub(str(where))[:120]}" if where else "")
    if status >= 500:
        return "server_error", f"HTTP {status}: an error page without debug output"
    if facts.get("method") == "HEAD":
        return "content", f"HTTP {status}: the file is served ({kind}, {facts.get('content_length')} bytes)"
    if signature(facts) in shells:
        return "app_shell", (f"HTTP {status}: the page this host serves for any path"
                             + (f" ('{title[:60]}', {facts.get('content_length')} bytes)" if title else ""))
    if facts.get("auth_wall"):
        return "auth_required", f"HTTP {status}: a login page"
    return "content", f"HTTP {status}: serves {kind}" + (f" titled '{title[:80]}'" if title else "")


def url_outcome(db, url, recorded=None, shells=None):
    """(outcome, reason, evidence sha256) for a URL GhostRecon requested, or None if it never did."""
    recorded = responses(db) if recorded is None else recorded
    if url not in recorded:
        return None
    facts, sha256 = recorded[url]
    shells = catch_all(db, recorded) if shells is None else shells
    result, reason = outcome(facts, shells.get(facts.get("host"), set()))
    return result, reason, sha256


def close(row, check, reason, sha256, by="ghostrecon check"):
    """Rule a lead out: the check answered no. An operator's own triage is never overridden."""
    row["check"] = check
    if row.get("status") == "unverified":
        row["status"] = "false_positive"
        row["history"].append({"status": "false_positive", "ir_escalated": False, "at": now(), "by": by,
                               "reason": scrub(reason)[:300], "evidence_sha256": sha256})


def _tool_artifacts(db, source, target):
    """Confirmed artifacts for ``(source, target)`` sorted newest first: [(stamp, facts, sha256)]."""
    planner = db.planner
    pivots = planner.get("pivots") or {}
    seeds = planner.get("seeds") or {}
    rows = []
    for artifact in planner.get("artifacts", {}).values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        pivot = pivots.get(artifact.get("pivot"))
        if not pivot or pivot.get("source") != source:
            continue
        seed_val = (seeds.get(pivot.get("seed")) or {}).get("value")
        if seed_val != target and facts.get("host") != target:
            continue
        stamp = artifact.get("last_seen") or artifact.get("first_seen") or ""
        rows.append((stamp, facts, artifact.get("sha256_of_evidence", "")))
    rows.sort(key=lambda item: item[0], reverse=True)
    return rows


def tool_outcome(db, tool, target):
    """(outcome, reason, evidence_sha256) when recorded confirmed evidence for ``tool`` clearly refutes
    a pending hypothesis on ``target``, else None."""
    if not isinstance(target, str) or not target:
        return None
    if tool == "takeover":
        for _, facts, sha256 in _tool_artifacts(db, "takeover", target):
            classification = facts.get("classification")
            if not isinstance(classification, str) or not classification:
                continue
            if classification in ("claimed", "none"):
                reason = (f"takeover check for {target}: CNAME target is claimed and resolving"
                          if classification == "claimed"
                          else f"takeover check for {target}: no takeover-prone CNAME service found")
                return classification, reason, sha256
            return None
        return None
    if tool == "cors":
        for _, facts, sha256 in _tool_artifacts(db, "cors", target):
            probes = facts.get("cors_probes")
            if not isinstance(probes, list):
                continue
            if not probes:
                return None
            if not facts.get("disclosure") and not any(
                isinstance(p, dict) and p.get("reflected_with_credentials") is True for p in probes
            ):
                return "no_cors_reflection", f"CORS check on {target}: no credentialed untrusted-Origin reflection", sha256
            return None
        return None
    if tool == "graphql":
        for _, facts, sha256 in _tool_artifacts(db, "graphql", target):
            intro = facts.get("graphql_introspection")
            if not isinstance(intro, dict):
                continue
            if not facts.get("disclosure") and intro.get("open") is False:
                return "introspection_closed", f"GraphQL check on {target}: schema introspection is closed", sha256
            return None
        return None
    if tool == "exposures":
        for _, facts, sha256 in _tool_artifacts(db, "exposures", target):
            checked = facts.get("checked")
            if not isinstance(checked, list):
                continue
            if not checked:
                return None
            if not facts.get("exposed") and not facts.get("debug_pages"):
                return "no_exposures", f"exposures check on {target}: no sensitive paths or debug pages exposed", sha256
            return None
        return None
    if tool == "origin":
        records = _tool_artifacts(db, "origin", target)
        if not records:
            return None
        for _, facts, _ in records:
            if facts.get("matches_certificate") is True or facts.get("matches_spki") is True:
                return None
        for _, facts, sha256 in records:
            fps = facts.get("fingerprints")
            if not isinstance(fps, dict):
                continue
            candidates = facts.get("candidates")
            if not any(fps.values()) or not isinstance(candidates, list) or not candidates:
                return None
            if all(isinstance(c, dict) and c.get("result") == "different certificate" for c in candidates):
                return "no_matching_origin", f"origin check on {target}: no candidate served the target's certificate or SPKI", sha256
            return None
        return None
    return None


def settle(db):
    """Settle every lead the recorded responses already answer. Returns how many findings changed."""
    recorded = responses(db)
    shells = catch_all(db, recorded)
    artifacts = db.planner["artifacts"]
    changed = 0
    for row in db.findings["findings"].values():
        if row.get("status") != "unverified":
            continue
        artifact = artifacts.get(row.get("artifact"), {})
        facts = artifact.get("facts") if isinstance(artifact.get("facts"), dict) else {}
        current = row.get("check") if isinstance(row.get("check"), dict) else {}
        if artifact.get("relationship") == "published_endpoint_reference" and not current:
            url = facts.get("url_reference")
            found = url_outcome(db, url, recorded, shells) if isinstance(url, str) else None
            if not found:
                continue
            result, reason, sha256 = found
            check = {"tool": "verify", "target": url, "state": "refuted" if result in NEGATIVE else "open",
                     "outcome": result, "reason": reason, "evidence_sha256": sha256, "at": now()}
            if result in NEGATIVE:
                close(row, check, reason, sha256)
            else:
                row["check"] = check  # served content: still a lead, now with the evidence to look at
            changed += 1
        elif current.get("state") == "pending" and current.get("tool") == "verify":
            found = url_outcome(db, current.get("target"), recorded, shells)
            if found and found[0] in NEGATIVE:
                result, reason, sha256 = found
                close(row, {**current, "state": "refuted", "outcome": result, "reason": reason,
                            "evidence_sha256": sha256, "at": now()}, reason, sha256)
                changed += 1
        elif current.get("state") == "pending" and current.get("tool") in ("takeover", "cors", "graphql", "exposures", "origin"):
            found = tool_outcome(db, current.get("tool"), current.get("target"))
            if found:
                result, reason, sha256 = found
                close(row, {**current, "state": "refuted", "outcome": result, "reason": reason,
                            "evidence_sha256": sha256, "at": now()}, reason, sha256)
                changed += 1
    if changed:
        db.changed = True
    return changed


def tally(db):
    """Counts of hypotheses by where their checks stand, for the end-of-sweep summary."""
    counts = {"confirmed": 0, "refuted": 0, "open": 0, "needs_scope": 0, "inconclusive": 0, "pending": 0}
    for row in db.findings["findings"].values():
        check = row.get("check")
        if isinstance(check, dict) and check.get("state") in counts:
            counts[check["state"]] += 1
    return counts
