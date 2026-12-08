"""Regression tests for patch-tool protection of hypotheses.md and state/ptt.md (#376)."""

from __future__ import annotations

from pathlib import Path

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
