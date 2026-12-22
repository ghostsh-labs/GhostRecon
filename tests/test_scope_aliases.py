"""A subdomain that is a CNAME to another party's service (ServiceNow, a marketing platform...) sends active requests
to that party's servers, so the case scope does not cover it. The sweep says so before anything is sent, and a scope
refusal never takes a tool out of the sweep for every other host."""

import pytest

from harness import batch
from harness.scope import Scope
from harness.state import Investigation
from test_sweep_engine import Planner, Tools, activity, case, record, sweep  # noqa: F401 (case: fixture)


def aliased(case, host, *names):
    record(case, "takeover", host, {"host": host, "cname_chain": list(names), "classification": "claimed"})


def test_an_alias_for_a_third_party_service_is_refused_before_anything_is_sent(case):
    record(case, "ct", "example.test", ["now.example.test", "app.example.test"])
    aliased(case, "now.example.test", "exampleprod.service-now.com")
    aliased(case, "app.example.test", "lb.example.test")  # an alias that stays inside scope is fine
    tools = Tools(case)
    planner = Planner([[{"tool": "exposures", "target": "now.example.test"},
                        {"tool": "exposures", "target": "app.example.test"}], []])
    sweep(case, planner, tools, mode="active")
    assert tools.calls == [("exposures", "app.example.test")]
    payload = planner.planner_payloads()[0]
    assert payload["aliases_outside_scope"] == [{"host": "now.example.test", "alias": "exampleprod.service-now.com"}]
    assert "ALIASES_OUTSIDE_SCOPE" in payload["instructions"]
    assert not any(hint["target"] == "now.example.test" for hint in payload.get("unexplored", []))
    (warning,) = [row["summary"] for row in activity(case) if "now.example.test is an alias" in row["summary"]]
    assert "scope add exampleprod.service-now.com" in warning


@pytest.mark.parametrize("message", [
    "Active destination is outside investigation scope",
    "TLS certificate verification failed: unable to get local issuer certificate",
])
def test_refusals_about_one_host_never_take_a_tool_out_of_the_sweep(case, message):
    hosts = [f"h{i}.example.test" for i in range(4)]
    record(case, "ct", "example.test", hosts)
    tools = Tools(case, {("exposures", name): ValueError(message) for name in hosts[:3]})
    planner = Planner([[{"tool": "exposures", "target": name} for name in hosts[:3]],
                       [{"tool": "exposures", "target": hosts[3]}], []])
    sweep(case, planner, tools, mode="active")
    assert ("exposures", hosts[3]) in tools.calls
    assert not any(row["summary"].startswith("Disabled") for row in activity(case))


@pytest.mark.parametrize("message", [
    # The operator may widen the scope between sweeps.
    "now.example.test is an alias for x.service-now.com, which is outside investigation scope",
    # Sweeps before missing intermediates were fetched recorded this as final.
    "TLS certificate verification failed: unable to get local issuer certificate",
])
def test_a_failure_a_later_sweep_may_answer_is_tried_again_in_the_next_sweep(case, message):
    record(case, "ct", "example.test", ["now.example.test"])
    tools = Tools(case, {("exposures", "now.example.test"): ValueError(message)})
    sweep(case, Planner([[{"tool": "exposures", "target": "now.example.test"}], []]), tools, mode="active")
    tools.produces = {}
    sweep(case, Planner([[{"tool": "exposures", "target": "now.example.test"}], []]), tools, mode="active")
    assert tools.calls.count(("exposures", "now.example.test")) == 2


def test_batches_of_active_checks_skip_hosts_aliased_outside_scope(case):
    record(case, "ct", "example.test", ["now.example.test", "app.example.test"])
    aliased(case, "now.example.test", "exampleprod.service-now.com")
    db = Investigation(case)
    scope = Scope(case / "scope.json")
    assert batch.aliases(db) == {"now.example.test": ["exampleprod.service-now.com"]}
    probe = batch.pending_hosts(db, scope, "probe", root="example.test")[0]
    assert "now.example.test" not in probe and "app.example.test" in probe
    # A passive lookup never contacts the host, so it still covers it.
    assert "now.example.test" in batch.pending_hosts(db, scope, "dnsx", root="example.test")[0]
