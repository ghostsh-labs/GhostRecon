"""Deterministic tests for Wave 3B per-role model routing, settings validation, and
generalized single-retry model/engine fallback in harness/reasoning.py."""

import json
import subprocess

import pytest

from harness import reasoning, sweep_engine
from test_sweep_engine import Tools, case, config  # noqa: F401


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOSTRECON_SETTINGS_FILE", str(tmp_path / "settings.json"))
    for var in (
        "GHOSTRECON_ENGINE", "GHOSTRECON_MODEL", "GHOSTRECON_FALLBACK_MODEL", "GHOSTRECON_FALLBACK_ENGINE",
        "GHOSTRECON_EFFORT", "GHOSTRECON_LLM_URL",
        *(f"GHOSTRECON_MODEL_{r.upper()}" for r in reasoning.ROLES),
        "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)


def test_settings_validate_and_persist_role_models_and_fallback_engine():
    assert reasoning.ROLES == frozenset({"planner", "analyzer", "reviewer", "strategist", "auditor", "ask"})

    saved = reasoning.save_settings({
        "engine": "anthropic-api",
        "model": "claude-sonnet-4-5",
        "fallback_model": "claude-haiku-4-5",
        "fallback_engine": "gemini-api",
        "role_models": {"planner": "claude-opus-4-5", "reviewer": "claude-haiku-4-5"},
    })
    assert saved["fallback_engine"] == "gemini-api"
    assert saved["role_models"] == {"planner": "claude-opus-4-5", "reviewer": "claude-haiku-4-5"}

    # Empty string removes override.
    updated = reasoning.save_settings({"role_models": {"reviewer": ""}, "fallback_engine": ""})
    assert updated["role_models"] == {"planner": "claude-opus-4-5"}
    assert updated["fallback_engine"] == ""

    with pytest.raises(ValueError, match="Unknown reasoning role"):
        reasoning.save_settings({"role_models": {"hacker": "gpt-4.1"}})
    with pytest.raises(ValueError, match="Unknown fallback reasoning engine"):
        reasoning.save_settings({"fallback_engine": "not-an-engine"})
    with pytest.raises(ValueError, match="Invalid role_models.planner"):
        reasoning.save_settings({"role_models": {"planner": "bad model with spaces"}})


def test_resolve_model_precedence_chain(monkeypatch):
    reasoning.save_settings({
        "engine": "anthropic-api",
        "model": "saved-default",
        "role_models": {"strategist": "saved-strategist"},
    })
    # 5. saved default when role has no override
    assert reasoning._resolve_model("anthropic-api", role="analyzer") == "saved-default"
    # 4. saved role_models beats saved default (only for matching/unset engine)
    assert reasoning._resolve_model("anthropic-api", role="strategist") == "saved-strategist"
    assert reasoning._resolve_model("openai-api", role="strategist") == ""
    # 3. GHOSTRECON_MODEL beats saved role_models
    monkeypatch.setenv("GHOSTRECON_MODEL", "env-global")
    assert reasoning._resolve_model("anthropic-api", role="strategist") == "env-global"
    # 2. GHOSTRECON_MODEL_<ROLE> beats GHOSTRECON_MODEL
    monkeypatch.setenv("GHOSTRECON_MODEL_STRATEGIST", "env-strategist")
    assert reasoning._resolve_model("anthropic-api", role="strategist") == "env-strategist"
    assert reasoning._resolve_model("anthropic-api", role="planner") == "env-global"
    # 1. explicit_model beats everything
    assert reasoning._resolve_model("anthropic-api", "explicit-top", role="strategist") == "explicit-top"


def test_retryable_error_classification():
    for msg in (
        "Reasoning API api.anthropic.com returned HTTP 429: too many requests",
        "Reasoning API api.openai.com returned HTTP 500: internal error",
        "Reasoning API api.openai.com returned HTTP 502: bad gateway",
        "Reasoning API api.openai.com returned HTTP 503: service unavailable",
        "Reasoning API api.anthropic.com returned HTTP 529: overloaded",
        "Request timed out after 180s",
        "blocked by safety filter",
        "quota exceeded",
        "temporarily unavailable",
    ):
        assert reasoning._retryable_error(msg), msg

    for msg in (
        "Reasoning API api.openai.com returned HTTP 400: invalid request",
        "Reasoning API api.anthropic.com returned HTTP 401: invalid api key",
        "Selected reasoning engine is unavailable",
    ):
        assert not reasoning._retryable_error(msg), msg


def test_api_engine_routes_by_role_and_retries_once_with_fallback_model(monkeypatch):
    reasoning.save_settings({
        "engine": "anthropic-api",
        "model": "claude-sonnet-4-5",
        "fallback_model": "claude-haiku-4-5",
        "role_models": {"strategist": "claude-opus-4-5"},
        "api_keys": {"anthropic-api": "sk-ant-fixture-key"},
    })
    seen_models = []

    def fake_post(scheme, host, port, path, headers, body):
        seen_models.append(body["model"])
        if len(seen_models) == 1:
            raise ValueError("Reasoning API api.anthropic.com returned HTTP 529: overloaded")
        return {"content": [{"type": "text", "text": "recovered-from-fallback-model"}]}

    monkeypatch.setattr(reasoning, "_http_post_json", fake_post)
    reply = reasoning.invoke("anthropic-api", {"instructions": "test"}, role="strategist")
    assert reply == "recovered-from-fallback-model"
    assert seen_models == ["claude-opus-4-5", "claude-haiku-4-5"]


def test_cli_engine_retries_once_with_fallback_model_and_agy_never_double_retries(monkeypatch):
    reasoning.save_settings({
        "engine": "claude",
        "model": "opus",
        "fallback_model": "haiku",
        "fallback_engine": "codex",
    })
    monkeypatch.setattr(reasoning.shutil, "which", lambda name: name)
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append((cmd[0], cmd[cmd.index("--model") + 1]))
        if len(seen) == 1:
            return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"HTTP 429 rate limit exceeded\n")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"ok-haiku", stderr=b"")

    monkeypatch.setattr(reasoning.subprocess, "run", fake_run)
    assert reasoning.invoke("claude", {"instructions": "hi"}, role="planner") == "ok-haiku"
    assert seen == [("claude", "opus"), ("claude", "haiku")]

    # Non-retryable error never retries.
    seen.clear()
    monkeypatch.setattr(
        reasoning.subprocess, "run",
        lambda cmd, **kw: (seen.append(cmd[0]), subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"bad arg\n"))[1],
    )
    with pytest.raises(ValueError, match="bad arg"):
        reasoning.invoke("claude", {"instructions": "hi"})
    assert len(seen) == 1

    # agy retryable failure tries primary once + fallback once (no double retry).
    agy_models = []
    reasoning.save_settings({"engine": "agy", "model": "m1", "fallback_model": "m2"})

    def agy_fail(cmd, **kwargs):
        agy_models.append(cmd[cmd.index("--model") + 1])
        stream = json.dumps({"event": "result", "result": {"status": "ERROR", "error": "rate limit"}}).encode() + b"\n"
        return subprocess.CompletedProcess(cmd, 1, stdout=stream, stderr=b"")

    monkeypatch.setattr(reasoning.subprocess, "run", agy_fail)
    with pytest.raises(ValueError, match="rate limit"):
        reasoning.invoke("agy", {"instructions": "hi"})
    assert agy_models == ["m1", "m2"]


def test_cross_engine_fallback_respects_turn_bytes_ceiling(monkeypatch):
    reasoning.save_settings({
        "engine": "anthropic-api",
        "fallback_engine": "claude",
        "api_keys": {"anthropic-api": "sk-ant-fixture"},
    })
    monkeypatch.setattr(reasoning.shutil, "which", lambda name: name)
    monkeypatch.setattr(
        reasoning, "_http_post_json",
        lambda *a, **kw: (_ for _ in ()).throw(ValueError("Reasoning API api.anthropic.com returned HTTP 503: unavailable")),
    )
    cli_calls = []
    monkeypatch.setattr(
        reasoning.subprocess, "run",
        lambda cmd, **kw: (cli_calls.append(cmd[0]), subprocess.CompletedProcess(cmd, 0, stdout=b"claude-ok", stderr=b""))[1],
    )

    # Small payload fits claude's 24 KiB limit -> falls back cleanly.
    assert reasoning.invoke("anthropic-api", {"instructions": "small"}) == "claude-ok"
    assert cli_calls == ["claude"]

    # Large payload (30 KiB) fits anthropic-api (96 KiB) but exceeds claude (24 KiB) -> does NOT fall back.
    cli_calls.clear()
    with pytest.raises(ValueError, match="HTTP 503"):
        reasoning.invoke("anthropic-api", {"instructions": "x" * 30_000})
    assert cli_calls == []


def test_sweep_call_engine_forwards_role_to_real_reasoning_invoke(case, monkeypatch):
    captured = []

    def spy_invoke(engine, snapshot, *, model=None, role=None):
        captured.append((engine, model, role))
        return "[]"

    monkeypatch.setattr(reasoning, "invoke", spy_invoke)
    res = sweep_engine.run_sweep(
        config(case, analyze=False, model="custom-m"),
        execute=Tools(case), describe=str,
    )
    assert res["state"] == "completed"
    assert captured and all(item == ("claude", "custom-m", "planner") for item in captured)


def test_validate_model_blocks_leading_punctuation_and_path_traversal():
    for valid in ("gemini-2.5-pro", "claude-sonnet-4-5", "qwen2.5:14b", "org/model-v1", ""):
        assert reasoning._validate_model(valid) == valid

    for bad in (
        "-flag",
        "--model",
        "/etc/passwd",
        ".hidden",
        "gemini/../v1beta",
        "models..evil",
        "gemini//pro",
        "gemini/",
        "a",
    ):
        with pytest.raises(ValueError, match="Invalid model identifier"):
            reasoning._validate_model(bad)


def test_ask_passes_model_and_role_through_cli_and_preserves_two_arg_fakes(case, monkeypatch):
    import ghostrecon
    from harness.sweep_store import SweepStore

    store = SweepStore(case)
    try:
        run_id = store.start_run(
            mode="passive", seed_kind="domain", seed_value="example.test", goal="",
            engine="claude", max_rounds=3, max_tool_calls=10, pid=1,
        )
        inv_id = store.record_invocation(
            run_id=run_id, round_=1, role="planner", engine="claude",
            prompt='{"instructions":"p"}', response="[]", error="", started="t", finished="t",
        )
    finally:
        store.close()

    captured = []

    def spy_invoke(engine, snapshot, *, model=None, role=None):
        captured.append((engine, model, role))
        return f"Answered from invocation {inv_id}."

    monkeypatch.setattr(reasoning, "invoke", spy_invoke)
    args = ghostrecon.register_parser().parse_args([
        "--state-dir", str(case), "ask",
        "--question", "Why did planner stop?",
        "--engine", "claude",
        "--model", "haiku",
    ])
    res = ghostrecon.dispatch(args)
    assert captured == [("claude", "haiku", "ask")]
    assert res["cited"] == [inv_id]

    # Test fake with only 2 positional args continues to work when model is supplied.
    fake_seen = []
    res_fake = sweep_engine.ask(
        case, "Check 2-arg fake", engine="claude", describe=str,
        invoke=lambda eng, payload: (fake_seen.append(eng), f"Saw invocation {inv_id}")[1],
        model="haiku",
    )
    assert fake_seen == ["claude"]
    assert res_fake["cited"] == [inv_id]
