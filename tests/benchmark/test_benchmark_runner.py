"""Contract tests for benchmark runner behavior."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmark.engagement import _scope_for_target
from benchmark.run import (
    _hermes_environment,
    _run_manifest,
    init_benchmark_engagement,
    main,
    parse_args,
)


def test_agent_scope_contains_routes_but_no_evaluator_identity() -> None:
    scope = _scope_for_target("https://duck-store.escape.tech")
    serialized = json.dumps(scope).casefold()
    assert "post /api/v1/auth/login" in serialized
    assert scope["benchmark"]["openapi_spec"].endswith("/openapi.json")
    assert "/openapi.json" not in scope["exclusions"]["paths"]
    assert "/vulnerabilities" in scope["exclusions"]["paths"]
    assert "challenge" not in serialized
    assert "golden" not in serialized


def test_benchmark_runner_does_not_select_model_or_provider_defaults() -> None:
    args = parse_args([])
    assert args.model == ""
    assert args.provider == ""
    assert args.api_base == ""


def test_benchmark_runner_passes_explicit_provider_to_hermes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "sys.argv",
        [
            "benchmark.run",
            "--dry-run",
            "--eng-dir",
            str(tmp_path / "engagement"),
            "--model",
            "xiaomi/mimo-v2.6-pro",
            "--provider",
            "openrouter",
        ],
    )

    assert main() == 0
    output = capsys.readouterr().out
    assert "--provider openrouter" in output
    assert "Perform an authorized security assessment of" in output
    assert "never bundle" not in output
    assert "route every target request" not in output


def test_run_manifest_uses_explicit_source_metadata_without_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("benchmark.run._git_output", lambda *_args: "unknown")
    monkeypatch.setenv("VIOLIN_SOURCE_COMMIT", "a" * 40)
    monkeypatch.setenv("VIOLIN_SOURCE_DIRTY", "false")
    manifest = _run_manifest(
        parse_args(["--target", "https://example.test"]),
        tmp_path / "run-1",
        public_key=b"public",
        started_at="2026-09-25T00:00:00+00:00",
    )
    assert manifest["source"]["git_commit"] == "a" * 40
    assert manifest["source"]["git_dirty"] is False


def test_run_manifest_fails_closed_when_source_metadata_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("benchmark.run._git_output", lambda *_args: "unknown")
    monkeypatch.delenv("VIOLIN_SOURCE_COMMIT", raising=False)
    monkeypatch.setenv("VIOLIN_SOURCE_DIRTY", "false")
    manifest = _run_manifest(
        parse_args(["--target", "https://example.test"]),
        tmp_path / "run-1",
        public_key=b"public",
        started_at="2026-09-25T00:00:00+00:00",
    )
    assert manifest["source"]["git_commit"] == "unknown"
    assert manifest["source"]["git_dirty"] is False


def test_run_manifest_marks_online_instance_identity_as_not_a_reset(
    tmp_path: Path,
) -> None:
    identity = "escape-duck-store-online:2026-09-27T07:22:03Z"
    manifest = _run_manifest(
        parse_args(["--target-isolation-id", identity]),
        tmp_path / "run-1",
        public_key=b"public",
        started_at="2026-09-27T07:22:03+00:00",
    )

    assert manifest["target_isolation"]["snapshot_or_reset_id"] == identity
    assert manifest["target_isolation"]["reason"] == (
        "mutable hosted instance; timestamp identifies a run, not a reset"
    )


def test_hermes_environment_forwards_only_selected_provider_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "selected-key")
    monkeypatch.setenv("UNRELATED_SECRET", "must-not-leak")
    monkeypatch.setenv("NOUS_API_KEY", "other-provider-key")
    args = parse_args(
        [
            "--provider",
            "openrouter",
            "--api-base",
            "https://openrouter.ai/api/v1",
        ]
    )

    env = _hermes_environment(args, tmp_path, b"s" * 32)

    assert env["OPENROUTER_API_KEY"] == "selected-key"
    assert env["OPENAI_API_KEY"] == "selected-key"
    assert env["OPENAI_BASE_URL"] == "https://openrouter.ai/api/v1"
    assert "NOUS_API_KEY" not in env
    assert "UNRELATED_SECRET" not in env


def test_agent_scope_rewrites_openapi_input_for_an_isolated_target() -> None:
    scope = _scope_for_target("http://localhost:8080")
    assert scope["benchmark"]["openapi_spec"] == "http://localhost:8080/openapi.json"
    brief = scope["engagement"]["brief"]
    assert "http://localhost:8080/openapi.json" in brief
    assert "https://duck-store.escape.tech" not in brief


def test_initialized_hypothesis_board_has_no_evaluator_fields(tmp_path: Path) -> None:
    engagement = tmp_path / "engagement"
    init_benchmark_engagement(engagement, "https://duck-store.escape.tech")
    board = (engagement / "hypotheses.md").read_text(encoding="utf-8").casefold()
    assert "challenge" not in board
    assert "golden" not in board


def test_initialized_recon_evidence_matches_the_playbook_layout(tmp_path: Path) -> None:
    engagement = tmp_path / "engagement"
    init_benchmark_engagement(engagement, "https://duck-store.escape.tech")

    for subphase in ("passive", "tech", "active"):
        assert (engagement / "evidence" / "recon" / subphase).is_dir()


def test_profile_provider_context_writes_only_selected_key_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from benchmark.run import _profile_provider_context

    profile = tmp_path / "profiles" / "violin"
    profile.mkdir(parents=True)
    calls: list[list[str]] = []
    monkeypatch.setattr(
        "benchmark.runtime.subprocess.run",
        lambda cmd, **_kw: calls.append(cmd),
    )
    args = parse_args(["--provider", "openrouter", "--model", "deepseek/deepseek-v4.1-flash"])
    env = {
        "HERMES_HOME": str(tmp_path),
        "OPENROUTER_API_KEY": "test-openrouter-key",
        "UNRELATED_SECRET": "must-not-leak",
    }

    with pytest.raises(RuntimeError, match="boom"), _profile_provider_context(args, env):
        text = (profile / ".env").read_text(encoding="utf-8")
        assert text == "OPENROUTER_API_KEY=test-openrouter-key\n"
        assert "UNRELATED_SECRET" not in text
        raise RuntimeError("boom")

    assert not (profile / ".env").exists()
    assert ["hermes", "-p", "violin", "config", "set", "model.provider", "openrouter"] in calls
    assert [
        "hermes",
        "-p",
        "violin",
        "config",
        "set",
        "model.default",
        "deepseek/deepseek-v4.1-flash",
    ] in calls
