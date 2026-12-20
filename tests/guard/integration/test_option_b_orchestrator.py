"""Regression tests for native sub-agent lane auto-registration and surface planner."""

from __future__ import annotations

import json
from pathlib import Path

from benchmark import run as benchmark_run
from plugins.violin_guard import hooks, orchestrator
from plugins.violin_guard.core.commands.http_proof import normalize_http_proof_flags
from plugins.violin_guard.core.engagement import bootstrap, runtime, sessions, state
from plugins.violin_guard.gates.terminal_policy import block_terminal_command


def test_build_wave_plan_groups_untested_openapi_families_and_js(tmp_path: Path) -> None:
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
    (recon / "app.js").write_text("// bundle", encoding="utf-8")
    exec_dir = tmp_path / "evidence" / "executions"
    exec_dir.mkdir(parents=True)
    (exec_dir / "r1.json").write_text(
        json.dumps({"command": "curl -isS https://example.test/api/v1/users/"}),
        encoding="utf-8",
    )

    plan = orchestrator.build_wave_plan(tmp_path, "https://example.test", only_untested=True)
    wave2 = next(w for w in plan["waves"] if w["name"] == "api_families")
    assert [lane["lane_id"] for lane in wave2["lanes"]] == ["api-admin", "api-uploads"]
    assert all(lane["operations"] for lane in wave2["lanes"])
    wave3 = next(w for w in plan["waves"] if w["name"] == "client_and_workflow")
    js_lane = next(lane for lane in wave3["lanes"] if lane["lane_id"] == "js-audit")
    assert js_lane["artifacts"] == ["evidence/recon/app.js"]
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


def test_http_proof_skips_header_injection_on_redirected_json_and_terminal_allows_closeout_script() -> None:
    rewritten = normalize_http_proof_flags("curl -sS https://example.test/openapi.json > openapi.json")
    assert " -i" not in rewritten and "stderr" in rewritten
    assert block_terminal_command("python scripts/generate-closeout.py --eng-dir eng --target https://example.test") is None
