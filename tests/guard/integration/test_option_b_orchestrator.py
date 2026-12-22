"""Regression tests for native sub-agent lane auto-registration and surface planner."""

from __future__ import annotations

import json
from pathlib import Path

from benchmark import run as benchmark_run
from plugins.violin_guard import hooks, orchestrator
from plugins.violin_guard.core.commands.http_proof import normalize_http_proof_flags
from plugins.violin_guard.core.engagement import bootstrap, runtime, sessions, state
from plugins.violin_guard.gates.terminal_policy import block_terminal_command


def test_discover_schema_families_groups_untested_openapi_ops(tmp_path: Path) -> None:
    recon = tmp_path / "evidence" / "recon"
    recon.mkdir(parents=True)
    (recon / "openapi.json").write_text(
        "HTTP/2 200 \r\ncontent-type: application/json\r\n\r\n"
        + json.dumps(
            {
                "paths": {
                    "/api/v1/users/": {"get": {}},
                    "/api/v1/admin/orders": {"get": {}, "delete": {}},
                    "/api/v1/uploads/fetch-url": {"get": {}},
                }
            }
        ),
        encoding="utf-8",
    )
    exec_dir = tmp_path / "evidence" / "executions"
    exec_dir.mkdir(parents=True)
    (exec_dir / "r1.json").write_text(
        json.dumps({"command": "curl -isS https://example.test/api/v1/users/"}),
        encoding="utf-8",
    )

    families = [f for f in orchestrator.discover_schema_families(tmp_path) if f["untested_ops"]]
    assert [f["family"] for f in families] == ["admin", "uploads"]
    assert not hasattr(orchestrator, "build_wave_plan")
    assert not hasattr(benchmark_run, "_run_orchestrated_waves")


def test_subagent_start_auto_registers_isolated_lane(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-102 | [~] | Research | web-app | x |\n",
        encoding="utf-8",
    )
    hooks._record_session_engagement("parent-1", str(eng))
    hooks._subagent_start_hook(
        parent_session_id="parent-1",
        child_session_id="child-1",
        child_subagent_id="sa-0-abc123",
        child_role="leaf",
    )
    assert sessions.lane_for_session(eng, "child-1") == "sa-0-abc123"
    lane = runtime.get_lane(eng, "sa-0-abc123")
    assert lane is not None and lane["task_id"] == "PT-102" and lane["session_id"] == "child-1"
    hooks._subagent_stop_hook(
        parent_session_id="parent-1", child_session_id="child-1", child_status="completed"
    )
    stopped = runtime.get_lane(eng, "sa-0-abc123")
    assert stopped is not None and stopped["status"] != "active"


def test_status_returns_completed_without_ptt_blocker(tmp_path: Path) -> None:
    from plugins.violin_guard.handlers import target_handlers

    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "state" / "ptt.md").write_text(
        "## Phase: REPORTING\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-105 | [x] | Report | pentest | done |\n",
        encoding="utf-8",
    )
    (eng / "state" / "checkpoint.json").write_text(
        json.dumps({"engagement_state": "completed", "phase_current": "REPORTING"}),
        encoding="utf-8",
    )
    res = json.loads(target_handlers.handle_status({"eng_dir": str(eng)}, session_id="s1"))
    assert res["status"] == "completed"
    assert not any(b.get("code") == "ptt" for b in res["blockers"])


def test_reserve_sync_credit_auto_creates_named_lane_partition(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    res_a = runtime.reserve_sync_credit(eng, "VULN_RESEARCH", 2, lane_id="api-admin")
    res_b = runtime.reserve_sync_credit(eng, "VULN_RESEARCH", 2, lane_id="api-uploads")
    assert res_a != res_b
    assert runtime.get_lane(eng, "api-admin") is not None
    assert runtime.get_lane(eng, "api-uploads") is not None


def test_check_turn_binding_uses_lane_owned_task_id(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-102 | [ ] | Admin | identity-auth | x |\n",
        encoding="utf-8",
    )
    sessions.register_child_session(
        eng, parent_session_id="p1", child_session_id="c1", lane_id="api-admin"
    )
    state.register_lane(eng, lane_id="api-admin", task_id="PT-102")
    msg = hooks._check_turn_binding(
        "violin_exec", {"eng_dir": str(eng)}, {"session_id": "c1", "turn_id": "t1"}
    )
    assert msg is not None and "no delivered skill binding" in msg


def test_http_proof_skips_header_injection_on_redirected_json_and_terminal_allows_closeout_script() -> (
    None
):
    rewritten = normalize_http_proof_flags(
        "curl -sS https://example.test/openapi.json > openapi.json"
    )
    assert " -i" not in rewritten and "stderr" in rewritten
    rewritten_txt = normalize_http_proof_flags("curl -sS https://example.test/a -o proof.txt")
    assert " -i " in rewritten_txt
    rewritten_json = normalize_http_proof_flags("curl -sS https://example.test/a -o out.json")
    assert " -w " in rewritten_json and " -i " not in rewritten_json
    assert (
        block_terminal_command(
            "python scripts/generate-closeout.py --eng-dir eng --target https://example.test"
        )
        is None
    )
    assert (
        block_terminal_command(
            "python scripts/violin_guard.py check-bootstrap --eng-dir eng --host example.test"
        )
        is None
    )


def test_vuln_research_close_flags_untested_openapi_families(tmp_path: Path) -> None:
    import pytest

    from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit

    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    (eng / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-102 | [~] | Research | web-app | x |\n",
        encoding="utf-8",
    )
    recon = eng / "evidence" / "recon"
    recon.mkdir(parents=True, exist_ok=True)
    (recon / "openapi.json").write_text(
        json.dumps(
            {"paths": {"/api/v1/admin/users": {"get": {}}, "/api/v1/uploads/file": {"post": {}}}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="OWASP API9 inventory gap"):
        _validate_phase_exit(eng, "PT-102", "[x]")
    note = eng / "evidence" / "vuln-research" / "untested-routes.md"
    note.parent.mkdir(parents=True, exist_ok=True)
    note.write_text("admin and uploads deferred out-of-scope for this test.\n", encoding="utf-8")
    _validate_phase_exit(eng, "PT-102", "[x]")


def test_submit_finding_rejects_redaction_marker_and_ptt_attaches_lanes(tmp_path: Path) -> None:
    from plugins.violin_guard.handlers import finding_handlers, ptt_handlers

    res = json.loads(
        finding_handlers.handle_submit_finding(
            {
                "eng_dir": str(tmp_path),
                "title": "Broken authorization: POST *** allows any user",
                "severity": "Medium",
                "summary": "test",
                "receipt_paths": [],
            }
        )
    )
    assert res["status"] == "refused" and "***" in res["error"]

    recon = tmp_path / "evidence" / "recon"
    recon.mkdir(parents=True, exist_ok=True)
    (recon / "openapi.json").write_text(
        json.dumps({"paths": {"/api/v1/admin/users": {"get": {}}}}), encoding="utf-8"
    )
    payload: dict = {}
    ptt_handlers._attach_recommended_lanes(payload, str(tmp_path), "VULN_RESEARCH")
    assert payload["recommended_lanes"][0]["lane_id"] == "api-admin"
    assert "delegate_task" in payload["parallel_hint"]
