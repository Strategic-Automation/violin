"""Regression tests for patch-tool protection of hypotheses.md and state/ptt.md (#376)."""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.gates.state_write_guard import (
    check_child_write_protection,
    check_orchestrator_state_write,
    check_state_file_patch,
)


def test_patch_hook_blocks_direct_edits_to_hypotheses_and_ptt(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="example.test")

    hyp_block = hooks._pre_tool_call_hook(
        "patch",
        {"path": str(eng / "hypotheses.md"), "patch": "@@ -1 +1 @@\n-old\n+new\n"},
        session_id="sess-patch-1",
    )
    assert hyp_block is not None
    assert hyp_block["action"] == "block"
    assert "violin_record_hypothesis" in hyp_block["message"]

    ptt_block = hooks._pre_tool_call_hook(
        "patch",
        {
            "file_path": str(eng / "state" / "ptt.md"),
            "diff": "--- a/state/ptt.md\n+++ b/state/ptt.md\n",
        },
        session_id="sess-patch-1",
    )
    assert ptt_block is not None
    assert ptt_block["action"] == "block"
    assert "violin_record_ptt" in ptt_block["message"]


def test_patch_guard_inspects_multifile_headers_and_malformed_args() -> None:
    multi = {
        "patch": (
            "*** Begin Patch\n"
            "*** Update File: notes.md\n"
            "@@\n+ok\n"
            "*** Update File: engagements/demo/hypotheses.md\n"
            "@@\n-### H-001: SQLi\n"
            "*** End Patch\n"
        )
    }
    block = check_state_file_patch(multi)
    assert block is not None and "hypotheses.md" in block

    ambiguous = {"patch": "@@ -1 +1 @@\n-hypotheses.md\n+wiped\n"}
    assert check_state_file_patch(ambiguous) is not None
    assert check_state_file_patch("not-a-dict") is not None
    assert check_state_file_patch({"files": [123]}) is not None


def test_patch_guard_allows_ordinary_files(tmp_path: Path) -> None:
    note = tmp_path / "notes.md"
    assert (
        hooks._pre_tool_call_hook(
            "patch",
            {"path": str(note), "patch": "*** Update File: notes.md\n@@\n+hello\n"},
            session_id="sess-patch-1",
        )
        is None
    )


def test_patch_guard_blocks_v4a_move_file_and_spaceless_headers() -> None:
    move_ptt_after_notes = {
        "mode": "patch",
        "patch": (
            "*** Begin Patch\n"
            "*** Update File: notes.md\n"
            "@@\n+ok\n"
            "*** Move File: state/ptt.md -> tmp.md\n"
            "*** End Patch\n"
        ),
    }
    ptt_block = check_state_file_patch(move_ptt_after_notes)
    assert ptt_block is not None and "state/ptt.md" in ptt_block

    move_notes_to_hypotheses = {
        "mode": "patch",
        "patch": (
            "*** Begin Patch\n"
            "*** Move File: notes.md -> hypotheses.md\n"
            "@@\n+overwritten\n"
            "*** End Patch\n"
        ),
    }
    hyp_move_block = check_state_file_patch(move_notes_to_hypotheses)
    assert hyp_move_block is not None and "hypotheses.md" in hyp_move_block

    spaceless_after_notes = {
        "mode": "patch",
        "path": "notes.md",
        "patch": (
            "*** Begin Patch\n"
            "*** Update File: notes.md\n"
            "@@\n+ok\n"
            "***Update File: hypotheses.md\n"
            "@@\n-### H-001: SQLi\n"
            "*** End Patch\n"
        ),
    }
    spaceless_block = check_state_file_patch(spaceless_after_notes)
    assert spaceless_block is not None and "hypotheses.md" in spaceless_block

    allowed_multifile_move = {
        "mode": "patch",
        "patch": (
            "*** Begin Patch\n"
            "*** Update File: notes.md\n"
            "@@\n+ok\n"
            "*** Move File: a.md -> b.md\n"
            "*** End Patch\n"
        ),
    }
    assert check_state_file_patch(allowed_multifile_move) is None
    assert check_state_file_patch({"mode": 123, "path": "notes.md"}) is not None


def test_write_hook_blocks_non_text_guard_state_content(tmp_path: Path) -> None:
    ptt = tmp_path / "ptt.md"
    original = "| PT-001 | [ ] | Task | Notes |\n"
    ptt.write_text(original, encoding="utf-8")

    decision = hooks._pre_tool_call_hook("write_file", {"path": str(ptt), "content": []})

    assert decision is not None
    assert decision["action"] == "block"
    assert "content must be text" in decision["message"]
    assert ptt.read_text(encoding="utf-8") == original


def test_write_hook_blocks_replacing_undecodable_task_tree(tmp_path: Path) -> None:
    ptt = tmp_path / "ptt.md"
    original = b"\xff"
    ptt.write_bytes(original)

    decision = hooks._pre_tool_call_hook("write_file", {"path": str(ptt), "content": "new"})

    assert decision is not None
    assert decision["action"] == "block"
    assert "existing file unreadable" in decision["message"]
    assert ptt.read_bytes() == original


def test_state_write_hook_recognizes_relative_symlink_to_task_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ptt = tmp_path / "ptt.md"
    original = (
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n"
        "|---|---|---|---|---|\n| PT-001 | [ ] | Task | pentest | Notes |\n"
    )
    ptt.write_text(original, encoding="utf-8")
    alias = tmp_path / "notes.md"
    try:
        alias.symlink_to(ptt)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlink creation unavailable: {exc}")
    monkeypatch.chdir(tmp_path)

    write = hooks._pre_tool_call_hook("write_file", {"path": alias.name, "content": "new"})
    patch = hooks._pre_tool_call_hook(
        "patch", {"patch": "*** Begin Patch\n*** Delete File: notes.md\n*** End Patch\n"}
    )

    assert write is not None and write["action"] == "block"
    assert "PT-001" in write["message"]
    assert patch is not None and patch["action"] == "block"
    assert "state/ptt.md" in patch["message"]
    assert ptt.read_text(encoding="utf-8") == original


def test_child_write_blocks_unresolved_lane_and_windows_symlinks(tmp_path: Path) -> None:
    eng = tmp_path / "eng-1"
    (eng / "evidence" / "testing" / "lane-a").mkdir(parents=True)
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "evidence/testing/lane-a/out.txt")},
            is_child=True,
            eng_dir=eng,
            lane_id="default",
            lane_phase="testing",
        )
        is not None
    )
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "evidence/testing/lane-a/out.txt")},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="",
        )
        is not None
    )
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "evidence/testing/lane-a/out.txt")},
            is_child=True,
            eng_dir="",
            lane_id="lane-a",
            lane_phase="testing",
        )
        is not None
    )
    assert (
        check_child_write_protection(
            "patch",
            {"path": 12345},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="testing",
        )
        is not None
    )
    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(eng / "evidence/testing/lane-a/out.txt")},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="testing",
        )
        is None
    )
    blocked = check_child_write_protection(
        "write_file",
        {"path": str(eng / "evidence\\testing\\lane-a\\..\\lane-b\\x.txt")},
        is_child=True,
        eng_dir=eng,
        lane_id="lane-a",
        lane_phase="testing",
    )
    assert blocked is not None and "evidence/testing/lane-a/" in blocked

    phase_mismatch = check_child_write_protection(
        "write_file",
        {"path": str(eng / "evidence/recon/lane-a/x.txt")},
        is_child=True,
        eng_dir=eng,
        lane_id="lane-a",
        lane_phase="testing",
    )
    assert phase_mismatch is not None and "evidence/testing/lane-a/" in phase_mismatch


def test_child_write_blocks_symlink_escape_from_own_lane(tmp_path: Path) -> None:
    eng = tmp_path / "eng-1"
    lane_a = eng / "evidence" / "testing" / "lane-a"
    lane_b = eng / "evidence" / "testing" / "lane-b"
    lane_a.mkdir(parents=True)
    lane_b.mkdir(parents=True)
    target = lane_b / "secret.txt"
    target.write_text("secret", encoding="utf-8")
    link = lane_a / "escape.txt"
    try:
        link.symlink_to(target)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlink creation unavailable: {exc}")

    blocked = check_child_write_protection(
        "write_file",
        {"path": str(link)},
        is_child=True,
        eng_dir=eng,
        lane_id="lane-a",
        lane_phase="testing",
    )
    assert blocked is not None and "evidence/testing/lane-a/" in blocked


def test_child_write_blocks_symlink_component_and_allows_diff_content_in_own_lane(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = tmp_path / "eng-1"
    lane_a = eng / "evidence" / "testing" / "lane-a"
    lane_a.mkdir(parents=True)
    own_file = lane_a / "notes.diff"

    assert (
        check_child_write_protection(
            "write_file",
            {"path": str(own_file), "content": "--- a/app.py\n+++ b/app.py\n@@\n-1\n+2\n"},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="testing",
        )
        is None
    )

    real_is_symlink = Path.is_symlink

    def _fake_is_symlink(self: Path) -> bool:
        if self.name == "lane-a":
            return True
        return real_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
    blocked = check_child_write_protection(
        "write_file",
        {"path": str(own_file), "content": "ok"},
        is_child=True,
        eng_dir=eng,
        lane_id="lane-a",
        lane_phase="testing",
    )
    assert blocked is not None
    assert "symlink" in blocked.lower()
    assert "evidence/testing/lane-a/" in blocked


def test_orchestrator_raw_write_blocks_guard_files_and_allows_four_agent_files(
    tmp_path: Path,
) -> None:
    eng = tmp_path / "eng-1"
    (eng / "state").mkdir(parents=True)
    (eng / "scope").mkdir(parents=True)
    for blocked in (
        "state/ptt.md",
        "hypotheses.md",
        "state/coverage-matrix.yaml",
        "state/methodology-gates.yaml",
        "state/checkpoint.json",
        "state/runtime.json",
        "state/sessions.json",
        "state/skills.json",
        "state/target-slots.json",
        "state/history.jsonl",
        "evidence/findings.jsonl",
        "evidence/executions/r1.json",
    ):
        assert (
            check_orchestrator_state_write(
                "edit_file",
                {"path": str(eng / blocked)},
                eng_dir=eng,
                current_phase="TESTING",
            )
            is not None
        ), blocked
    assert (
        check_orchestrator_state_write(
            "write_file",
            {"path": str(eng / "scope/scope.yaml")},
            eng_dir=eng,
            current_phase="SCOPING",
        )
        is None
    )
    assert (
        check_orchestrator_state_write(
            "write_file",
            {"path": str(eng / "scope/scope.yaml")},
            eng_dir=eng,
            current_phase="TESTING",
        )
        is not None
    )
    for allowed in (
        "state/service-inventory.jsonl",
        "state/component-inventory.jsonl",
        "state/framework_feedback.md",
        "reporting/report.md",
        "evidence/testing/notes.md",
    ):
        assert (
            check_orchestrator_state_write(
                "write_file",
                {"path": str(eng / allowed)},
                eng_dir=eng,
                current_phase="RECON",
            )
            is None
        ), allowed

    assert (
        check_orchestrator_state_write(
            "multi_edit",
            {"path": str(eng / "state/runtime.json")},
            eng_dir=eng,
            current_phase="RECON",
        )
        is not None
    )
    assert (
        check_orchestrator_state_write(
            "edit_file",
            {"path": str(eng / "state/ptt.md") + ":evil"},
            eng_dir=eng,
            current_phase="RECON",
        )
        is not None
    )
    for win_bypass in (
        f"\\\\?\\{eng}\\state\\runtime.json",
        f"\\\\.\\{eng}\\scope\\scope.yaml",
        r"\\?\UNC\server\share\state\runtime.json",
        "C:state\\runtime.json",
        "state/ptt.md:evil",
    ):
        assert (
            check_orchestrator_state_write(
                "write_file",
                {"path": win_bypass},
                eng_dir=eng,
                current_phase="SCOPING",
            )
            is not None
        ), win_bypass
        assert (
            check_child_write_protection(
                "write_file",
                {"path": win_bypass},
                is_child=True,
                eng_dir=eng,
                lane_id="lane-a",
                lane_phase="testing",
            )
            is not None
        ), win_bypass
    assert (
        check_orchestrator_state_write(
            "write_file",
            {"path": str(eng / "state/framework_feedback.md")},
            eng_dir=eng,
            current_phase="SCOPING",
        )
        is None
    )
    assert (
        check_orchestrator_state_write(
            "patch",
            {"path": 12345},
            eng_dir=eng,
            current_phase="RECON",
        )
        is not None
    )
    assert (
        check_orchestrator_state_write(
            "write_file",
            {"path": str(eng / "scope/scope.yaml")},
            eng_dir=eng,
            current_phase="",
        )
        is not None
    )


def test_hooks_wire_child_lane_phase_and_orchestrator_state_guard(tmp_path: Path) -> None:
    from plugins.violin_guard.core.engagement import sessions, state

    eng = tmp_path / "eng-hook"
    bootstrap.init_engagement(eng, host="example.test")
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        "## Phase: TESTING\n\n| ID | Status | Task | Evidence / Notes |\n"
        "|---|---|---|---|\n| PT-030 | [~] | Test endpoint | evidence/testing/ |\n",
        encoding="utf-8",
    )
    # Orchestrator edit_file to a guard-owned file is blocked via hook.
    orch_block = hooks._pre_tool_call_hook(
        "edit_file",
        {"eng_dir": str(eng), "path": str(eng / "state/runtime.json")},
        session_id="parent-orch-1",
    )
    assert orch_block is not None and orch_block["action"] == "block"

    # Orchestrator write_file to scope/scope.yaml outside SCOPING is blocked.
    scope_block = hooks._pre_tool_call_hook(
        "write_file",
        {"eng_dir": str(eng), "path": str(eng / "scope/scope.yaml"), "content": "ok"},
        session_id="parent-orch-1",
    )
    assert scope_block is not None and scope_block["action"] == "block"

    # Delegated child in lane-a (TESTING) can write inside evidence/testing/lane-a/
    # and is blocked outside (including evidence/recon/lane-a/).
    sessions.register_child_session(
        eng,
        parent_session_id="parent-orch-1",
        child_session_id="child-lane-a",
        lane_id="lane-a",
    )
    state.register_lane(
        eng, lane_id="lane-a", session_id="child-lane-a", task_id="PT-030", role="worker"
    )
    assert (
        hooks._pre_tool_call_hook(
            "write_file",
            {
                "eng_dir": str(eng),
                "path": str(eng / "evidence/testing/lane-a/out.txt"),
                "content": "ok",
            },
            session_id="child-lane-a",
        )
        is None
    )
    cross_phase = hooks._pre_tool_call_hook(
        "write_file",
        {
            "eng_dir": str(eng),
            "path": str(eng / "evidence/recon/lane-a/out.txt"),
            "content": "nope",
        },
        session_id="child-lane-a",
    )
    assert cross_phase is not None and cross_phase["action"] == "block"
    assert "evidence/testing/lane-a/" in cross_phase["message"]
