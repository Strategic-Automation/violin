"""Regression tests for patch-tool protection of hypotheses.md and state/ptt.md (#376)."""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.gates.state_write_guard import check_state_file_patch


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
