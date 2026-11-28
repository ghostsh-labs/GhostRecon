import json

import ghostbounty as g


SCOPE = {
    "program_name": "Acme (authorized)", "jurisdiction": "US-ONLY",
    "in_scope_domains": ["acme.test", "*.acme.test"],
    "out_of_scope_paths": ["/admin", "*/billing/*"],
}


def test_host_of_normalizes():
    assert g.host_of("https://App.Acme.test:8443/a/b?x=1") == "app.acme.test"
    assert g.host_of("acme.test.") == "acme.test"
    assert g.host_of("user@acme.test") == "acme.test"


def test_domain_matches_wildcard_and_exact():
    assert g.domain_matches("acme.test", "acme.test")
    assert g.domain_matches("a.acme.test", "*.acme.test")
    assert g.domain_matches("a.b.acme.test", "*.acme.test")
    assert not g.domain_matches("acme.test.evil.com", "*.acme.test")
    assert not g.domain_matches("notacme.test", "acme.test")


def test_scope_gate_refuses_and_accepts():
    assert g.validate_scope("https://app.acme.test/x", SCOPE)[0] is True
    ok, why = g.validate_scope("evil.com", SCOPE)
    assert ok is False and "not matched" in why
    ok, why = g.validate_scope("app.acme.test", {**SCOPE, "jurisdiction": "GLOBAL"})
    assert ok is False and "US-ONLY" in why


def test_scope_gate_refuses_placeholder_for_real_target():
    placeholder = json.load(open("state/scope.json"))
    ok, why = g.validate_scope("app.realco.com", placeholder)
    assert ok is False  # not in example.com, and still the placeholder program


def test_path_in_scope():
    assert g.path_in_scope("/reports/5", SCOPE) is True
    assert g.path_in_scope("/admin", SCOPE) is False
    assert g.path_in_scope("/orgs/9/billing/invoice", SCOPE) is False


def test_extract_patch_markers_and_fallback():
    body = {"reasoning": "r", "telemetry": "t"}
    marked = "noise\n" + g.PATCH_START + "\n" + json.dumps(body) + "\n" + g.PATCH_END + "\ntail"
    assert g.extract_state_patch(marked) == body
    assert g.extract_state_patch('lead {"reasoning":"x","telemetry":"y"} trail')["reasoning"] == "x"
    assert g.extract_state_patch("no json here") is None


def test_apply_patch_assigns_ids_and_resolves_new_parent():
    planner = g.init_fresh("obj")
    findings = {"findings": []}
    patch = {
        "reasoning": "did a thing",
        "task_updates": [{"id": "t1", "status": "completed", "reasoning": "mapped"}],
        "new_hypotheses": [{"statement": "reads skip ownership", "confidence": "high"}],
        "new_tasks": [{"parent_hypothesis": "reads skip ownership", "skill": "idor",
                       "depth_level": 2, "reasoning": "cross-org read"}],
        "findings_add": [{"title": "IDOR on /reports", "severity": "high",
                          "endpoint": "/reports/{id}", "hypothesis_id": "h1",
                          "root_cause": "no org check", "reproduction_notes": "steps"}],
        "telemetry": "one",
    }
    summ = g.apply_patch(planner, findings, patch, 1)
    assert summ == {"tasks_done": 1, "tasks_dead": 0, "hyps_added": 1,
                    "tasks_added": 1, "findings_added": 1}
    assert g._find(planner["task_queue"], "t1")["status"] == "completed"
    assert planner["hypotheses"][0]["id"] == "h1"
    # new task's textual parent reference resolved to the just-created h1
    assert planner["task_queue"][1]["id"] == "t2"
    assert planner["task_queue"][1]["parent_hypothesis"] == "h1"
    assert findings["findings"][0]["id"] == "f1"


def test_pick_task_is_depth_first():
    planner = g.init_fresh("obj")  # t1 depth 1 queued
    planner["task_queue"].append({"id": "t2", "skill": "idor", "depth_level": 2,
                                  "status": "queued"})
    assert g.pick_task(planner)["id"] == "t2"
    planner["task_queue"][1]["status"] = "completed"
    assert g.pick_task(planner)["id"] == "t1"
    for t in planner["task_queue"]:
        t["status"] = "completed"
    assert g.pick_task(planner) is None


def test_skill_fallback_to_claude_playbooks():
    _text, path = g.resolve_skill("idor")
    assert path is not None and "idor-hunting" in str(path)
    assert "recon" in g.available_skills()
    assert "idor" in g.available_skills()


def test_dry_run_patch_is_parseable():
    recon = g.init_fresh("obj")["task_queue"][0]
    patch = g.extract_state_patch(g._dry_run_patch(recon))
    assert patch["new_tasks"][0]["skill"] == "idor"
