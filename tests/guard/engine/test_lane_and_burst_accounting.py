"""Regression tests for lane_id propagation, serial burst credit refunds, docker_container env, and child turn binding."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import sessions, state
from plugins.violin_guard.core.skills import skill_receipts
from plugins.violin_guard.engine import execution_process
from plugins.violin_guard.gates.command import CheckCommandArgs, check_command
from plugins.violin_guard.handlers import exec_handlers


def _write_valid_engagement(eng: Path) -> None:
    (eng / "scope").mkdir(parents=True, exist_ok=True)
    (eng / "state").mkdir(parents=True, exist_ok=True)
    (eng / "evidence" / "executions").mkdir(parents=True, exist_ok=True)
    (eng / "scope" / "scope.yaml").write_text(
        "engagement:\n"
        "  name: lane-test\n"
        "authorized_parties:\n"
        "  - op\n"
        "authorisation:\n"
        "  confirmed: true\n"
        "  operator: op\n"
        "  ticket: T-1\n"
        "rules_of_engagement:\n"
        "  allowed_actions:\n"
        "    - active_recon\n"
        "targets:\n"
        "  domains:\n"
        "    - target.example\n"
        "  urls:\n"
        "    - https://target.example\n",
        encoding="utf-8",
    )
    (eng / "state" / "ptt.md").write_text(
        "## Phase: RECON\n- [~] PT-001: Probe target\n",
        encoding="utf-8",
    )


def test_serial_burst_refunds_unstarted_credit_on_prespawn_and_retains_on_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_valid_engagement(tmp_path)
    state.register_lane(
        tmp_path, lane_id="lane-a", session_id="child-a", task_id="PT-001", role="worker"
    )
    items = [
        {
            "index": 1,
            "command": "curl -isS https://target.example/1",
            "review_warnings": [],
            "local": False,
            "target": "target.example",
        },
        {
            "index": 2,
            "command": "curl -isS https://target.example/2",
            "review_warnings": [],
            "local": False,
            "target": "target.example",
        },
    ]

    # Pre-spawn failure (executed=False) refunds all reserved slots on lane-a.
    res_id_1 = state.reserve_sync_credit(tmp_path, "RECON", 2, lane_id="lane-a")
    monkeypatch.setattr(
        exec_handlers.execution,
        "execute",
        lambda **_kwargs: {"status": "failed_to_start", "executed": False, "exit_code": -1},
    )
    exec_handlers._run_burst_serial(
        preflight=items,
        eng_dir=str(tmp_path),
        phase="RECON",
        backend="auto",
        timeout_seconds=30,
        cwd="",
        label="test",
        continue_on_error=False,
        burst_evidence_outputs=[],
        active_task_id="PT-001",
        reservation_id=res_id_1,
        deadline=None,
        required_slots=2,
        lane_id="lane-a",
    )
    assert not state.has_reserved_sync_credit(tmp_path, lane_id="lane-a")

    # Generic exception after launch retains the launched slot on lane-a and refunds the unattempted one.
    res_id_2 = state.reserve_sync_credit(tmp_path, "RECON", 2, lane_id="lane-a")
    before = state.sync_credit_remaining(tmp_path, "RECON", lane_id="lane-a")

    def boom_execute(**_kwargs):
        raise RuntimeError("backend disappeared before spawn")

    monkeypatch.setattr(exec_handlers.execution, "execute", boom_execute)
    status_name, payload = exec_handlers._run_burst_serial(
        preflight=items,
        eng_dir=str(tmp_path),
        phase="RECON",
        backend="auto",
        timeout_seconds=30,
        cwd="",
        label="test",
        continue_on_error=False,
        burst_evidence_outputs=[],
        active_task_id="PT-001",
        reservation_id=res_id_2,
        deadline=None,
        required_slots=2,
        lane_id="lane-a",
    )
    assert status_name == "execution_failed"
    assert payload["error"] == "backend disappeared before spawn"
    assert state.has_reserved_sync_credit(tmp_path, lane_id="lane-a")
    assert state.sync_credit_remaining(tmp_path, "RECON", lane_id="lane-a") == before + 1


def test_execution_execute_honors_violin_kali_container_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_valid_engagement(tmp_path)
    seen_containers: list[str | None] = []

    def fake_resolve(backend, engagement, *, container=None):
        seen_containers.append(container)
        raise RuntimeError("stop after resolve")

    monkeypatch.setenv("VIOLIN_KALI_CONTAINER", "custom-kali-box")
    monkeypatch.setattr(execution_process, "resolve_backend", fake_resolve)

    with pytest.raises(RuntimeError, match="stop after resolve"):
        execution_process.execute(
            "echo hi",
            eng_dir=str(tmp_path),
            phase="RECON",
            backend="docker",
        )
    assert seen_containers == [None]


def test_record_binding_turn_updates_child_composite_key(tmp_path: Path) -> None:
    content = "# web-app skill"
    parent = "parent-sess"
    child = "child-sess"
    sessions.register_child_session(
        tmp_path, parent_session_id=parent, child_session_id=child, lane_id="lane-child"
    )
    res = skill_receipts.prepare_delivery(
        tmp_path,
        session_id=child,
        skill="web-app",
        content_digest=skill_receipts.skill_content_digest(content),
        phase="recon",
    )
    assert res.owner
    done = skill_receipts.complete_delivery(
        tmp_path,
        res,
        skill_receipts.SkillViewResult(True, content=content),
        delivered_turn_id="turn-0",
    )
    assert done is not None
    skill_receipts.bind_task(tmp_path, task_id="PT-001", delivery_id=done.id)

    skill_receipts.record_binding_turn(
        tmp_path,
        task_id="PT-001",
        session_id=child,
        turn_id="turn-42",
        api_request_id="req-42",
    )
    data = json.loads((tmp_path / "state" / "skills.json").read_text(encoding="utf-8"))
    scoped = data["bindings"][f"PT-001::{child}"]
    assert scoped["bound_turn_id"] == "turn-42"
    assert scoped["bound_api_request_id"] == "req-42"


def test_check_command_ignores_untrusted_args_session_id_and_uses_trusted_child(
    tmp_path: Path,
) -> None:
    _write_valid_engagement(tmp_path)
    state.record_session_id(tmp_path, "parent-sess")
    sessions.register_child_session(
        tmp_path, parent_session_id="parent-sess", child_session_id="child-sess", lane_id="lane-c"
    )
    # Untrusted args.session_id must NOT override session resolution.
    untrusted_res = check_command(
        CheckCommandArgs(
            command="curl -isS https://target.example/",
            phase="RECON",
            eng_dir=str(tmp_path),
            target="https://target.example/",
            session_id="stranger-sess",
        )
    )
    assert not any("stranger-sess" in e for e in untrusted_res.errors)

    # Trusted child session_id is honored, while an unknown trusted_session_id is rejected.
    stranger_res = check_command(
        CheckCommandArgs(
            command="curl -isS https://target.example/",
            phase="RECON",
            eng_dir=str(tmp_path),
            target="https://target.example/",
            trusted_session_id="stranger-sess",
        )
    )
    assert any("session" in e.lower() for e in stranger_res.errors)
