"""Regression tests for exact command deduplication against JSONL history."""

from pathlib import Path

import pytest

from plugins.violin_guard.core.evidence.history import (
    append_history,
    check_history_staleness,
    history_contains,
    load_history,
)


def test_history_deduplication_compares_the_recorded_command_field(tmp_path: Path) -> None:
    for receipt in ("", "evidence/executions/test.json"):
        append_history(tmp_path, "echo done", "RECON", 0, receipt)

        errors, _, _ = check_history_staleness(tmp_path, "echo")
        assert not errors

        errors, _, _ = check_history_staleness(tmp_path, "echo done")
        assert errors


def test_history_jsonl_preserves_embedded_markers_and_execution_id(tmp_path: Path) -> None:
    command = "printf 'value | receipt=fake | command_length=1 | execution_id=fake'"
    append_history(
        tmp_path,
        command,
        "RECON",
        0,
        receipt_path="",
        execution_id="exec-real-1",
    )
    # Duplicate execution_id is idempotent.
    append_history(
        tmp_path,
        command,
        "RECON",
        0,
        receipt_path="",
        execution_id="exec-real-1",
    )

    entries = load_history(tmp_path)
    assert len(entries) == 1
    assert entries[0].command == command
    assert entries[0].execution_id == "exec-real-1"
    assert history_contains(tmp_path, command)

    errors, _, _ = check_history_staleness(tmp_path, command)
    assert errors

    errors, _, infos = check_history_staleness(tmp_path, command, allow_pending_repeat=True)
    assert not errors
    assert any("pending batch" in info for info in infos)


def test_malformed_history_jsonl_fails_explicitly(tmp_path: Path) -> None:
    history = tmp_path / "state" / "history.jsonl"
    history.parent.mkdir()
    history.write_text("previous command: echo done\n", encoding="utf-8")

    with pytest.raises(ValueError, match="corrupt history.jsonl"):
        check_history_staleness(tmp_path, "echo done")


def test_exact_repeat_after_a_failed_run_is_allowed(tmp_path: Path) -> None:
    """A re-run after a failed attempt is legitimate, not drift."""
    command = "curl -o evidence/recon/tech.json https://shop.example.test/openapi.json"
    append_history(tmp_path, command, "RECON", 23, status="failed")

    errors, _, infos = check_history_staleness(tmp_path, command)
    assert not errors, errors
    assert any("did not complete successfully" in info for info in infos), infos


def test_exact_repeat_after_a_successful_run_is_still_rejected(tmp_path: Path) -> None:
    command = "nmap -sV 10.10.10.10"
    append_history(tmp_path, command, "RECON", 0, status="completed")

    errors, _, infos = check_history_staleness(tmp_path, command)
    assert errors, "a repeat after a successful run is still drift"
    assert not infos
