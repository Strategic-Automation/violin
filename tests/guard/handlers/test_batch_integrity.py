"""Pending-sync batches must stay bound to their original PTT task."""

from __future__ import annotations

import json
from pathlib import Path

from plugins.violin_guard import handlers as service
from plugins.violin_guard.core.engagement import bootstrap, state
from plugins.violin_guard.core.evidence import history
from plugins.violin_guard.handlers.ptt_gates import _redact_sensitive_note
from tests.guard.receipt_fixture import record_started_command


def _engagement(tmp_path: Path) -> Path:
    eng = tmp_path / "10.10.10.10-2026-07-13"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace("| PT-010 | [ ] |", "| PT-010 | [~] |"),
        encoding="utf-8",
    )
    return eng


def test_record_ptt_refuses_to_reconcile_a_pending_batch(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    command = "nmap -p 80 10.10.10.10"
    history.append_history(eng, command, "RECON", 0, "evidence/executions/test.json")
    record_started_command(eng, command)
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8")
        .replace("| PT-010 | [~] |", "| PT-010 | [x] |")
        .replace("| PT-011 | [ ] |", "| PT-011 | [~] |"),
        encoding="utf-8",
    )
    result = json.loads(
        service.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-011",
                "status": "[~]",
                "note": "review",
                "skill": "pentest",
                "technique": "recon",
            }
        )
    )
    assert result["status"] == "refused"
    assert "violin_review_batch" in result["error"]
    assert state.get_pending_sync(eng)["ptt_task_id"] == "PT-010"


def test_appending_work_invalidates_an_earlier_review(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    record_started_command(eng, "nmap -p 80 10.10.10.10")

    def mark_reviewed(runtime):
        runtime.sync.pending.ptt_reviewed = True

    state._mutate_runtime(eng, mark_reviewed)
    record_started_command(eng, "nmap -p 443 10.10.10.10")
    assert state.get_pending_sync(eng)["ptt_reviewed"] is False


def test_new_pending_batches_use_unique_uuid_ids(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    record_started_command(eng, "nmap -p 80 10.10.10.10")
    first = state.get_pending_sync(eng)["batch_id"]
    state.clear_pending_sync(eng)
    record_started_command(eng, "nmap -p 443 10.10.10.10")
    second = state.get_pending_sync(eng)["batch_id"]
    assert first != second
    assert len(first) == 36
    assert len(second) == 36


def test_redact_sensitive_note_collapses_multiline() -> None:
    collapsed = _redact_sensitive_note("line one\nline two\rmixed")
    assert collapsed == "line one line two mixed"
    # No line is left with a trailing ``|`` orphaned / row framework intact.
    assert "\n" not in collapsed
    assert "\r" not in collapsed
