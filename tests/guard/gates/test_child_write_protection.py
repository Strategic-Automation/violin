"""Tests for subagent lineage hooks and child write protection."""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import sessions, state
from plugins.violin_guard.gates.state_write_guard import check_child_write_protection


def test_child_write_protection_blocks_orchestrator_files_and_foreign_lane(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    (eng / "evidence" / "recon" / "lane-a").mkdir(parents=True)
    (eng / "evidence" / "recon" / "lane-b").mkdir(parents=True)

    for rel in (
        "state/coverage-matrix.yaml",
        "state/methodology-gates.yaml",
        "state/phase-summary.md",
        "state/checkpoint.json",
        "state/ptt.md",
        "state/runtime.json",
        "scope/scope.yaml",
        "reporting/report.md",
        "evidence/findings.jsonl",
        "evidence/executions/exec-1.json",
    ):
        msg = check_child_write_protection(
            "write_file",
            {"path": str(eng / rel), "content": "x"},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="recon",
        )
        assert msg is not None and "blocked" in msg.lower(), rel

    # Relative path traversal into orchestrator file is blocked.
    msg = check_child_write_protection(
        "patch",
        {"path": "evidence/recon/lane-a/../../../state/ptt.md"},
        is_child=True,
        eng_dir=eng,
        lane_id="lane-a",
        lane_phase="recon",
    )
    assert msg is not None

    # Own lane evidence directory is allowed; another lane's directory is blocked.
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "evidence" / "recon" / "lane-a" / "notes.md"), "content": "ok"},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="recon",
        )
        is None
    )
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "evidence" / "recon" / "lane-b" / "notes.md"), "content": "nope"},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="recon",
        )
        is not None
    )
    # Non-lane-prefixed sibling directories (e.g. alpha vs beta) are also isolated.
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "evidence" / "recon" / "beta" / "poc.txt"), "content": "nope"},
            is_child=True,
            eng_dir=eng,
            lane_id="alpha",
            lane_phase="recon",
        )
        is not None
    )
    # Non-child parent call is unaffected.
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "state" / "coverage-matrix.yaml"), "content": "ok"},
            is_child=False,
            eng_dir=eng,
            lane_id="default",
        )
        is None
    )


def test_subagent_hooks_isolate_child_reset_and_finalize(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    parent = "parent-session-a"
    child = "child-session-a"

    hooks._record_session_engagement(parent, eng)
    hooks._subagent_start_hook(
        parent_session_id=parent,
        child_session_id=child,
        child_role="researcher",
        child_subagent_id="sub-1",
    )
    assert sessions.is_child_session(eng, child)
    assert hooks._get_session_engagement(child) == str(eng)

    # Child reset and finalize must not trip parent's heartbeat.
    hooks._on_session_reset_hook(session_id=child)
    hooks._on_session_finalize_hook(session_id=child)
    assert not state.has_heartbeat_pending(eng)
    child_record = sessions.get_session(eng, child)
    assert child_record is not None and child_record["status"] == "stopped"

    # Unknown parent/child in subagent_stop must fail safe without raising.
    hooks._subagent_stop_hook(parent_session_id="missing-p", child_session_id="missing-c")
