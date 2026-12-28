"""Tests for violin_record_checkpoint continuity snapshot tool and recovery."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest

from plugins.violin_guard import handlers, registry
from plugins.violin_guard.core import schema_continuity, schemas
from plugins.violin_guard.core.engagement import bootstrap, continuity, state


def _init_engagement(tmp_path: Path, name: str = "10.10.10.5") -> Path:
    eng_dir = tmp_path / name
    assert bootstrap.init_engagement(eng_dir, host="10.10.10.5", ctf=True, session_id="s1") == 0
    return eng_dir


def _set_ptt_statuses(eng_dir: Path, statuses: dict[str, str]) -> None:
    ptt_path = eng_dir / "state" / "ptt.md"
    lines = ptt_path.read_text(encoding="utf-8").splitlines(keepends=True)
    updated: list[str] = []
    for line in lines:
        for task_id, status in statuses.items():
            if f"| {task_id} |" in line:
                for token in ("[ ]", "[~]", "[x]", "[!]", "[-]"):
                    if f"| {token} |" in line:
                        line = line.replace(f"| {token} |", f"| {status} |", 1)
                        break
        updated.append(line)
    ptt_path.write_text("".join(updated), encoding="utf-8")


def _invoker():
    definition = next(d for d in registry.TOOL_DEFINITIONS if d.name == "violin_record_checkpoint")
    return registry._validated_handler(definition)


def test_schema_reexports_and_strict_validation() -> None:
    assert schemas.RecordCheckpointArgsModel is schema_continuity.RecordCheckpointArgsModel
    assert schemas.RECORD_CHECKPOINT_SCHEMA is schema_continuity.RECORD_CHECKPOINT_SCHEMA
    assert schemas.RECORD_CHECKPOINT_SCHEMA["name"] == "violin_record_checkpoint"

    invoke = _invoker()
    extra_err = json.loads(
        invoke(
            {
                "eng_dir": "x",
                "summary": "phase update",
                "next_action": "continue",
                "unexpected": 1,
            }
        )
    )
    assert extra_err["status"] == "invalid_arguments"

    blank_err = json.loads(invoke({"eng_dir": "x", "summary": "   ", "next_action": "next"}))
    assert blank_err["status"] == "invalid_arguments"

    neg_rev_err = json.loads(
        invoke(
            {
                "eng_dir": "x",
                "summary": "ok",
                "next_action": "next",
                "expected_revision": -1,
            }
        )
    )
    assert neg_rev_err["status"] == "invalid_arguments"


def test_active_task_checkpoint_and_unmodified_scope_ptt_sync(tmp_path: Path) -> None:
    eng_dir = _init_engagement(tmp_path)
    state.commit_execution_start(
        eng_dir,
        command="nmap -sV 10.10.10.5",
        command_phase="RECON",
        ptt_task_id="PT-CTF-001",
        execution_id="exec-1",
    )
    scope_before = (eng_dir / "scope" / "scope.yaml").read_text(encoding="utf-8")
    ptt_before = (eng_dir / "state" / "ptt.md").read_text(encoding="utf-8")
    runtime_before = (eng_dir / "state" / "runtime.json").read_text(encoding="utf-8")

    invoke = _invoker()
    resp = json.loads(
        invoke(
            {
                "eng_dir": str(eng_dir),
                "summary": "Completed initial service scan with bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcde.12345",
                "open_items": [
                    "Enumerate HTTP routes on port 8080",
                    "Enumerate HTTP routes on port 8080",
                    "password=supersecretvalue inspect /login",
                ],
                "next_action": "Run directory enumeration with api_key=sk-1234567890abcdef123456",
                "completed_highlights": [
                    "Identified SSH and HTTP 8080",
                    "Identified SSH and HTTP 8080",
                ],
                "expected_phase": "recon",
                "expected_task_id": "PT-CTF-001",
                "expected_revision": 1,
            }
        )
    )

    assert resp == {
        "schema_version": 2,
        "status": "ok",
        "revision": 2,
        "phase_current": "RECON",
        "active_task_id": "PT-CTF-001",
        "engagement_state": "active",
        "checkpoint_path": "state/checkpoint.json",
        "summary_path": "state/phase-summary.md",
    }

    ckpt = json.loads((eng_dir / "state" / "checkpoint.json").read_text(encoding="utf-8"))
    assert ckpt["version"] == 2
    assert ckpt["revision"] == 2
    assert ckpt["phase_current"] == "RECON"
    assert ckpt["active_task_id"] == "PT-CTF-001"
    assert ckpt["active_task_title"] == "Enumerate services and attack surface"
    assert ckpt["engagement_state"] == "active"
    assert ckpt["scope_file"] == "scope/scope.yaml"
    assert ckpt["ptt_file"] == "state/ptt.md"
    assert ckpt["history_file"] == "state/history.md"
    assert ckpt["hypotheses_file"] == "hypotheses.md"
    assert ckpt["phase_summary_file"] == "state/phase-summary.md"
    parsed_ts = datetime.fromisoformat(ckpt["last_checkpoint"])
    assert parsed_ts.utcoffset() is not None

    # Deduplication & redaction
    assert ckpt["open_items"] == [
        "Enumerate HTTP routes on port 8080",
        "password=[REDACTED] inspect /login",
    ]
    assert ckpt["completed_highlights"] == ["Identified SSH and HTTP 8080"]
    assert "supersecretvalue" not in json.dumps(ckpt)
    assert "eyJhbGci" not in json.dumps(ckpt)
    assert "sk-1234567890abcdef123456" not in json.dumps(ckpt)

    summary_text = (eng_dir / "state" / "phase-summary.md").read_text(encoding="utf-8")
    expected_marker = f"<!-- violin-checkpoint: revision=2 sha256={ckpt['summary_sha256']} -->"
    assert expected_marker in summary_text
    assert continuity.verify_phase_summary(eng_dir)["consistent"] is True

    # Scope, PTT, and pending sync state are untouched
    assert (eng_dir / "scope" / "scope.yaml").read_text(encoding="utf-8") == scope_before
    assert (eng_dir / "state" / "ptt.md").read_text(encoding="utf-8") == ptt_before
    assert (eng_dir / "state" / "runtime.json").read_text(encoding="utf-8") == runtime_before


def test_no_active_task_and_completed_engagement_states(tmp_path: Path) -> None:
    eng_dir = _init_engagement(tmp_path)

    # Transition to no_active_task (PT-CTF-001 completed, others still [ ])
    _set_ptt_statuses(eng_dir, {"PT-CTF-001": "[x]"})
    res_no_active = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Recon task closed; preparing exploitation.",
                "next_action": "Start PT-CTF-002",
            }
        )
    )
    assert res_no_active["status"] == "ok"
    assert res_no_active["engagement_state"] == "no_active_task"
    assert res_no_active["active_task_id"] is None
    assert res_no_active["phase_current"] == "RECON"

    # Transition all tasks to [x] -> completed
    _set_ptt_statuses(
        eng_dir,
        {
            "PT-CTF-001": "[x]",
            "PT-CTF-002": "[x]",
            "PT-CTF-003": "[x]",
        },
    )
    res_completed = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "All engagement tasks completed and flags captured.",
                "next_action": "Deliver final report.",
            }
        )
    )
    assert res_completed["status"] == "ok"
    assert res_completed["revision"] == 3
    assert res_completed["engagement_state"] == "completed"
    assert res_completed["active_task_id"] is None
    assert res_completed["phase_current"] == "POST_EXPLOITATION"


def test_expected_phase_and_task_id_mismatch_fail_closed(tmp_path: Path) -> None:
    eng_dir = _init_engagement(tmp_path)
    before_ckpt = (eng_dir / "state" / "checkpoint.json").read_text(encoding="utf-8")

    phase_err = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Wrong phase attempt",
                "next_action": "Retry",
                "expected_phase": "TESTING",
            }
        )
    )
    assert phase_err["status"] == "refused"
    assert "expected_phase" in phase_err["error"]
    assert (eng_dir / "state" / "checkpoint.json").read_text(encoding="utf-8") == before_ckpt
    assert not (eng_dir / "state" / "phase-summary.md").exists()

    task_err = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Wrong task attempt",
                "next_action": "Retry",
                "expected_task_id": "PT-CTF-999",
            }
        )
    )
    assert task_err["status"] == "refused"
    assert "expected_task_id" in task_err["error"]
    assert (eng_dir / "state" / "checkpoint.json").read_text(encoding="utf-8") == before_ckpt
    assert not (eng_dir / "state" / "phase-summary.md").exists()


def test_v1_rejected_and_concurrent_revision_guard(tmp_path: Path) -> None:
    eng_dir = _init_engagement(tmp_path)
    ckpt_path = eng_dir / "state" / "checkpoint.json"
    v2_init = json.loads(ckpt_path.read_text(encoding="utf-8"))
    assert v2_init["version"] == 2
    assert v2_init["revision"] == 1
    orig_id = v2_init["engagement_id"]

    # v1 checkpoints are rejected non-destructively (clean-break v2 requirement)
    v1_payload = json.dumps({"version": 1, "engagement_id": orig_id})
    ckpt_path.write_text(v1_payload, encoding="utf-8")
    v1_refused = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Should reject v1",
                "next_action": "Repair",
            }
        )
    )
    assert v1_refused["status"] == "refused"
    assert "expected version 2" in v1_refused["error"]
    assert ckpt_path.read_text(encoding="utf-8") == v1_payload

    # Restore valid v2 bootstrap checkpoint and verify optimistic concurrency guard
    ckpt_path.write_text(json.dumps(v2_init), encoding="utf-8")
    stale_rev = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Stale rev",
                "next_action": "Retry",
                "expected_revision": 0,
            }
        )
    )
    assert stale_rev["status"] == "refused"
    assert "expected_revision" in stale_rev["error"]

    # First writer advances revision 1 -> 2
    writer1 = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Writer 1 update",
                "next_action": "Continue",
                "expected_revision": 1,
            }
        )
    )
    assert writer1["status"] == "ok"
    assert writer1["revision"] == 2
    v2_data = json.loads(ckpt_path.read_text(encoding="utf-8"))
    assert v2_data["version"] == 2
    assert v2_data["revision"] == 2
    assert v2_data["engagement_id"] == orig_id

    # Concurrent stale writer with expected_revision=1 fails closed without overwriting rev 2
    writer2 = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Stale writer 2 update",
                "next_action": "Should fail",
                "expected_revision": 1,
            }
        )
    )
    assert writer2["status"] == "refused"
    assert "stale expected_revision=1" in writer2["error"]
    persisted = json.loads(ckpt_path.read_text(encoding="utf-8"))
    assert persisted["revision"] == 2
    assert persisted["summary"] == "Writer 1 update"


@pytest.mark.parametrize(
    "raw_content",
    [
        "{not valid json",
        "[]",
        json.dumps({"version": 1, "engagement_id": "legacy"}),
        json.dumps({"version": 3, "revision": 1}),
        json.dumps({"version": True, "revision": 1}),
        json.dumps({"version": "2", "revision": 1}),
        json.dumps({"version": 2, "revision": 0}),
    ],
)
def test_malformed_or_unsupported_checkpoint_is_non_destructive(
    tmp_path: Path, raw_content: str
) -> None:
    eng_dir = _init_engagement(tmp_path)
    ckpt_path = eng_dir / "state" / "checkpoint.json"
    ckpt_path.write_text(raw_content, encoding="utf-8")

    resp = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Should not overwrite corrupt checkpoint",
                "next_action": "Repair",
            }
        )
    )
    assert resp["status"] == "refused"
    assert ckpt_path.read_text(encoding="utf-8") == raw_content


def test_idempotent_retry_does_not_duplicate_open_items(tmp_path: Path) -> None:
    eng_dir = _init_engagement(tmp_path)
    payload = {
        "eng_dir": str(eng_dir),
        "summary": "Initial recon checkpoint",
        "open_items": ["Item A", "Item B", "Item A"],
        "completed_highlights": ["Done 1", "Done 1"],
        "next_action": "Run dir fuzzing",
    }
    first = json.loads(handlers.handle_record_checkpoint(payload))
    second = json.loads(handlers.handle_record_checkpoint(payload))
    assert first["status"] == "ok"
    assert second["status"] == "ok"
    assert second["revision"] == 3

    ckpt = json.loads((eng_dir / "state" / "checkpoint.json").read_text(encoding="utf-8"))
    assert ckpt["open_items"] == ["Item A", "Item B"]
    assert ckpt["completed_highlights"] == ["Done 1"]


def test_interrupted_summary_write_detection_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng_dir = _init_engagement(tmp_path)

    # First successful checkpoint at revision 1
    assert (
        json.loads(
            handlers.handle_record_checkpoint(
                {
                    "eng_dir": str(eng_dir),
                    "summary": "Rev 1 baseline",
                    "next_action": "Proceed to rev 2",
                }
            )
        )["status"]
        == "ok"
    )

    # Simulate an interrupted write during revision 2 where checkpoint.json succeeds
    # and phase-summary.md write raises OSError.
    real_atomic_text = continuity.atomic_text
    calls = {"count": 0}

    def flaky_atomic_text(path: Path, content: str) -> None:
        calls["count"] += 1
        if path.name == "phase-summary.md":
            raise OSError("simulated disk interruption")
        real_atomic_text(path, content)

    monkeypatch.setattr(continuity, "atomic_text", flaky_atomic_text)
    interrupted = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng_dir),
                "summary": "Rev 2 interrupted summary write",
                "open_items": ["Verify recovery"],
                "next_action": "Repair summary",
            }
        )
    )
    assert interrupted["status"] == "refused"
    assert "simulated disk interruption" in interrupted["error"]
    monkeypatch.undo()

    # Detection sees stale revision=2 summary vs revision=3 checkpoint
    check_stale = continuity.verify_phase_summary(eng_dir)
    assert check_stale["consistent"] is False
    assert check_stale["checkpoint_revision"] == 3
    assert check_stale["summary_revision"] == 2

    # Also test missing summary and corrupted body detection
    summary_path = eng_dir / "state" / "phase-summary.md"
    summary_path.unlink()
    assert continuity.verify_phase_summary(eng_dir)["consistent"] is False

    # Deterministic recovery restores exact revision=3 phase-summary.md
    repaired = continuity.repair_phase_summary_from_checkpoint(eng_dir)
    assert repaired["status"] == "ok"
    assert repaired["repaired"] is True
    assert repaired["revision"] == 3
    assert continuity.verify_phase_summary(eng_dir)["consistent"] is True

    # Corrupting body while keeping marker intact is also detected and repaired
    content = summary_path.read_text(encoding="utf-8")
    summary_path.write_text(content.replace("Rev 2", "Tampered"), encoding="utf-8")
    assert continuity.verify_phase_summary(eng_dir)["consistent"] is False
    repaired_again = continuity.repair_phase_summary_from_checkpoint(eng_dir)
    assert repaired_again["repaired"] is True
    assert continuity.verify_phase_summary(eng_dir)["consistent"] is True

    # Verify body hash matches checkpoint summary_sha256
    ckpt = json.loads((eng_dir / "state" / "checkpoint.json").read_text(encoding="utf-8"))
    repaired_text = summary_path.read_text(encoding="utf-8")
    body_only = repaired_text.split("<!-- violin-checkpoint:", 1)[0]
    assert hashlib.sha256(body_only.encode("utf-8")).hexdigest() == ckpt["summary_sha256"]
