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


def test_bound_eng_dir_cannot_be_spoofed_by_args_for_child_or_orchestrator(
    tmp_path: Path,
) -> None:
    from plugins.violin_guard.core.engagement import sessions, state

    eng = tmp_path / "eng-real"
    spoof = tmp_path / "eng-spoof"
    bootstrap.init_engagement(eng, host="example.test")
    bootstrap.init_engagement(spoof, host="other.test")
    parent_sid = "parent-bound-rt1"
    child_sid = "child-bound-rt1"
    hooks._SESSION_ENGAGEMENTS.pop(parent_sid, None)
    hooks._SESSION_ENGAGEMENTS.pop(child_sid, None)

    # Binding occurs via Violin tool for parent, never via write tool.
    assert (
        hooks._pre_tool_call_hook("violin_status", {"eng_dir": str(eng)}, session_id=parent_sid)
        is None
    )
    assert hooks._get_session_engagement(parent_sid) == str(eng)

    # Orchestrator passing spoofed args["eng_dir"] still cannot edit real engagement's state.
    blocked = hooks._pre_tool_call_hook(
        "edit_file",
        {"eng_dir": str(spoof), "path": str(eng / "state" / "runtime.json")},
        session_id=parent_sid,
    )
    assert blocked is not None and blocked["action"] == "block"
    assert hooks._get_session_engagement(parent_sid) == str(eng)

    # Orchestrator passing blank/whitespace eng_dir still uses bound_eng_dir.
    blocked_blank = hooks._pre_tool_call_hook(
        "edit_file",
        {"eng_dir": "   ", "path": "state/session.json"},
        session_id=parent_sid,
    )
    assert blocked_blank is not None and blocked_blank["action"] == "block"

    # Unbound non-Violin write tool does not bind _SESSION_ENGAGEMENTS.
    unbound_sid = "unbound-write-rt1"
    hooks._SESSION_ENGAGEMENTS.pop(unbound_sid, None)
    hooks._pre_tool_call_hook(
        "write_file",
        {"eng_dir": str(eng), "path": str(tmp_path / "plain.txt"), "content": "ok"},
        session_id=unbound_sid,
    )
    assert hooks._get_session_engagement(unbound_sid) == ""

    # Bound delegated child attempting to override eng_dir fails closed.
    sessions.register_child_session(
        eng,
        parent_session_id=parent_sid,
        child_session_id=child_sid,
        lane_id="lane-a",
        lane_phase="TESTING",
    )
    state.register_lane(
        eng, lane_id="lane-a", session_id=child_sid, task_id="PT-030", role="worker"
    )
    hooks._record_session_engagement(child_sid, str(eng))
    spoof_block = hooks._pre_tool_call_hook(
        "write_file",
        {
            "eng_dir": str(spoof),
            "path": str(spoof / "evidence/testing/lane-a/out.txt"),
            "content": "nope",
        },
        session_id=child_sid,
    )
    assert spoof_block is not None and spoof_block["action"] == "block"
    assert "cannot override bound engagement directory" in spoof_block["message"]


def test_blank_eng_dir_infers_root_for_edit_str_replace_and_create_file(tmp_path: Path) -> None:
    eng = tmp_path / "eng-infer"
    bootstrap.init_engagement(eng, host="example.test")
    assert "create_file" not in hooks.CHILD_ALLOWED_TOOLS

    for tool_name, rel in (
        ("edit_file", "state/checkpoint.json"),
        ("str_replace", "state/session.json"),
        ("create_file", "state/phase-summary.md"),
        ("create_file", "state/runtime.json"),
    ):
        decision = hooks._pre_tool_call_hook(
            tool_name,
            {"path": str(eng / rel), "content": "tampered"},
            session_id="unbound-infer-rt1",
        )
        assert decision is not None and decision["action"] == "block", (tool_name, rel)


def test_quoted_diff_headers_strip_prefix_only_from_headers(tmp_path: Path) -> None:
    eng = tmp_path / "eng-quoted"
    bootstrap.init_engagement(eng, host="example.test")

    for patch_text in (
        'diff --git "a/state/checkpoint.json" "b/state/checkpoint.json"\n@@ -1 +1 @@\n-a\n+b\n',
        '--- "a/state/checkpoint.json"\n+++ "b/state/checkpoint.json"\n@@ -1 +1 @@\n-a\n+b\n',
        'rename from "a/state/session.json"\nrename to "b/tmp/moved.json"\n',
        'copy from "a/state/phase-summary.md"\ncopy to "b/tmp/copy.md"\n',
    ):
        blocked = check_orchestrator_state_write(
            "patch",
            {"patch": patch_text},
            eng_dir=eng,
            current_phase="TESTING",
        )
        assert blocked is not None, patch_text

    # Explicit path argument "a/state/checkpoint.json" must NOT strip leading "a/".
    assert (
        check_orchestrator_state_write(
            "write_file",
            {"path": "a/state/checkpoint.json", "content": "ok"},
            eng_dir=eng,
            current_phase="TESTING",
        )
        is None
    )


def test_relative_path_cwd_confinement_for_child_and_orchestrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = tmp_path / "eng-rel"
    other = tmp_path / "other-cwd"
    (eng / "evidence" / "testing" / "lane-a").mkdir(parents=True)
    (eng / "state").mkdir(parents=True)
    other.mkdir(parents=True)
    monkeypatch.chdir(other)

    # Delegated child relative path is rejected whenever cwd != eng_root.
    child_block = check_child_write_protection(
        "write_file",
        {"path": "evidence/testing/lane-a/out.txt", "content": "x"},
        is_child=True,
        eng_dir=eng,
        lane_id="lane-a",
        lane_phase="TESTING",
    )
    assert child_block is not None and "cwd" in child_block.lower()

    # Orchestrator resolves relative paths against both eng_root and cwd.
    orch_eng_block = check_orchestrator_state_write(
        "edit_file",
        {"path": "state/ptt.md"},
        eng_dir=eng,
        current_phase="TESTING",
    )
    assert orch_eng_block is not None

    # When cwd itself is inside another engagement, relative path hitting its state/ is blocked.
    bootstrap.init_engagement(other, host="other.test")
    orch_cwd_block = check_orchestrator_state_write(
        "edit_file",
        {"path": "state/session.json"},
        eng_dir=eng,
        current_phase="TESTING",
    )
    assert orch_cwd_block is not None


def test_unc_loopback_and_trailing_dots_spaces_are_blocked(tmp_path: Path) -> None:
    eng = tmp_path / "eng-norm"
    bootstrap.init_engagement(eng, host="example.test")

    for unc in (
        r"\\localhost\C$\Windows\temp\state\runtime.json",
        "//localhost/C$/Windows/temp/state/runtime.json",
    ):
        assert (
            check_orchestrator_state_write(
                "write_file", {"path": unc}, eng_dir=eng, current_phase="SCOPING"
            )
            is not None
        ), unc
        assert (
            check_child_write_protection(
                "write_file",
                {"path": unc},
                is_child=True,
                eng_dir=eng,
                lane_id="lane-a",
                lane_phase="TESTING",
            )
            is not None
        ), unc

    for trailing in (
        "state/coverage-matrix.yaml.",
        "state/coverage-matrix.yaml ",
        "state/ptt.md. .",
        "state /session.json",
        "state/phase-summary.md.",
    ):
        assert (
            check_orchestrator_state_write(
                "write_file",
                {"path": str(eng / trailing)},
                eng_dir=eng,
                current_phase="TESTING",
            )
            is not None
        ), trailing

    # Guard state basename check also strips trailing dots/spaces.
    ptt_file = eng / "state" / "ptt.md"
    ptt_file.write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-001 | [ ] | Task | Notes |\n",
        encoding="utf-8",
    )
    assert (
        hooks._pre_tool_call_hook("write_file", {"path": f"{ptt_file}.", "content": "wiped"})
        is not None
    )


def test_alternative_path_keys_and_dual_keys_in_files_and_edits(tmp_path: Path) -> None:
    eng = tmp_path / "eng-keys"
    bootstrap.init_engagement(eng, host="example.test")
    target = str(eng / "state" / "runtime.json")

    for key in ("filename", "filepath", "dest", "destination"):
        assert (
            check_orchestrator_state_write(
                "edit_file", {key: target}, eng_dir=eng, current_phase="TESTING"
            )
            is not None
        ), key

    # Dual keys in files / edits dict entries must not short-circuit on the first safe key.
    for list_key in ("files", "edits"):
        blocked = check_orchestrator_state_write(
            "patch",
            {
                list_key: [
                    {
                        "path": str(eng / "evidence/testing/safe.txt"),
                        "file_path": target,
                    }
                ]
            },
            eng_dir=eng,
            current_phase="TESTING",
        )
        assert blocked is not None, list_key

    # Valid multi_edit edits entries without per-edit path keys still pass.
    assert (
        check_orchestrator_state_write(
            "multi_edit",
            {
                "path": str(eng / "evidence/testing/notes.md"),
                "edits": [{"old_string": "a", "new_string": "b"}],
            },
            eng_dir=eng,
            current_phase="TESTING",
        )
        is None
    )


def test_patch_and_content_header_scan_avoids_sql_and_hunk_false_positives(tmp_path: Path) -> None:
    eng = tmp_path / "eng-fp"
    lane_a = eng / "evidence" / "testing" / "lane-a"
    lane_a.mkdir(parents=True)
    own_report = lane_a / "report.md"

    # Non-patch tools never scan content for diff headers.
    for tool_name in ("edit_file", "str_replace", "multi_edit", "write"):
        assert (
            check_child_write_protection(
                tool_name,
                {
                    "path": str(own_report),
                    "content": "--- select 1\n--- a/state/ptt.md\n+++ b/state/ptt.md\n",
                },
                is_child=True,
                eng_dir=eng,
                lane_id="lane-a",
                lane_phase="TESTING",
            )
            is None
        ), tool_name

    # Inside a V4A hunk, SQL comments and Markdown diff snippets are ignored.
    v4a_patch = (
        "*** Begin Patch\n"
        f"*** Update File: {own_report}\n"
        "@@\n"
        "--- select 1\n"
        "--- a/state/ptt.md\n"
        "+++ b/state/ptt.md\n"
        "*** End Patch\n"
    )
    assert (
        check_child_write_protection(
            "patch",
            {"patch": v4a_patch},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="TESTING",
        )
        is None
    )

    # Inside a unified @@ ... @@ hunk, --- select 1 and Markdown diff lines are ignored.
    unified_patch = (
        f"diff --git a/{own_report.as_posix()} b/{own_report.as_posix()}\n"
        f"--- a/{own_report.as_posix()}\n"
        f"+++ b/{own_report.as_posix()}\n"
        "@@ -1,1 +1,3 @@\n"
        " intro\n"
        "--- select 1\n"
        "+++ b/state/ptt.md\n"
    )
    assert (
        check_child_write_protection(
            "patch",
            {"patch": unified_patch},
            is_child=True,
            eng_dir=eng,
            lane_id="lane-a",
            lane_phase="TESTING",
        )
        is None
    )


def test_scope_yaml_editable_in_scoping_when_checkpoint_has_scoping_without_active_task(
    tmp_path: Path,
) -> None:
    import json

    eng = tmp_path / "eng-scoping"
    bootstrap.init_engagement(eng, host="example.test")
    checkpoint_path = eng / "state" / "checkpoint.json"
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    checkpoint["phase_current"] = "SCOPING"
    checkpoint_path.write_text(json.dumps(checkpoint, indent=2), encoding="utf-8")

    # No [~] task yet, checkpoint says SCOPING -> scope/scope.yaml is editable.
    assert (
        hooks._pre_tool_call_hook(
            "write_file",
            {
                "eng_dir": str(eng),
                "path": str(eng / "scope" / "scope.yaml"),
                "content": "targets: {}",
            },
            session_id="parent-scoping-rt1",
        )
        is None
    )

    # Checkpoint says TESTING with no [~] task -> scope/scope.yaml is blocked.
    checkpoint["phase_current"] = "TESTING"
    checkpoint_path.write_text(json.dumps(checkpoint, indent=2), encoding="utf-8")
    blocked = hooks._pre_tool_call_hook(
        "write_file",
        {"eng_dir": str(eng), "path": str(eng / "scope" / "scope.yaml"), "content": "targets: {}"},
        session_id="parent-scoping-rt1",
    )
    assert blocked is not None and blocked["action"] == "block"


def test_evidence_outputs_rejects_ads_and_detects_reparse_point_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import stat

    from plugins.violin_guard.core.engagement import storage
    from plugins.violin_guard.engine.execution_support import _validate_evidence_outputs

    eng = tmp_path / "eng-ads"
    (eng / "evidence" / "testing").mkdir(parents=True)

    for bad in ("evidence/testing/out.txt:ads", "out.txt:ads"):
        with pytest.raises(ValueError, match="invalid|disallowed|ADS"):
            _validate_evidence_outputs(eng, [bad])

    # Python 3.11 Windows reparse-point junction fallback.
    target = eng / "evidence" / "testing" / "junc"
    target.mkdir()

    class _FakeStat:
        st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400, raising=False)
    monkeypatch.setattr(Path, "is_symlink", lambda _self: False)
    monkeypatch.setattr(Path, "is_junction", lambda _self: False, raising=False)
    monkeypatch.setattr(os, "lstat", lambda _path: _FakeStat())
    assert storage.is_link_or_junction(target) is True
