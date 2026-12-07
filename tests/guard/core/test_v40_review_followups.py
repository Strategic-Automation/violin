"""Regression tests for v4.0 integration review follow-ups (#287)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import yaml

from plugins.violin_guard.core.commands.targets import resolve_target
from plugins.violin_guard.core.engagement import bootstrap, ptt, state
from plugins.violin_guard.core.skills import skill_receipt_store, skill_receipts, skill_view
from plugins.violin_guard.engine import execution_lifecycle
from plugins.violin_guard.handlers import base as handlers_base
from plugins.violin_guard.handlers import ptt_review


def _make_engagement(tmp_path: Path, scope_yaml: str) -> Path:
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="10.0.2.5")
    (eng / "scope" / "scope.yaml").write_text(scope_yaml, encoding="utf-8")
    return eng


def test_ptt_review_surfaces_actual_validation_error_on_malformed_row(tmp_path: Path):
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="example.test")
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        "# PTT\n\n## Phase: RECON\n\n"
        "| ID | Status | Task | Notes |\n"
        "| --- | --- | --- | --- |\n"
        "| PT-001 | [~] | Recon | active |\n"
        "| PT-002 | [bad] | Bad status row | drift |\n",
        encoding="utf-8",
    )
    pending = {"batch_id": "b1", "ptt_task_id": "PT-001", "commands": []}
    with pytest.raises(ValueError) as exc_info:
        ptt_review._validate_review_ptt_state(str(eng), "PT-001", "[~]", "b1", pending)
    msg = str(exc_info.value)
    assert "PT-002" in msg
    assert "non-standard status" in msg


def test_ptt_status_drift_error_names_valid_status_tokens():
    tasks = [
        ptt.PttTask(id="PT-001", status="[~]", title="Active", phase="RECON"),
        ptt.PttTask(id="PT-002", status="[done]", title="Bad", phase="RECON"),
    ]
    res = ptt.validate_ptt(tasks)
    assert any("[ ]" in err and "[~]" in err and "[x]" in err for err in res.errors)


def test_resolve_target_reports_excluded_host_clearly(tmp_path: Path):
    eng = _make_engagement(
        tmp_path,
        """
engagement:
  name: test
  authorized_by: tester
targets:
  cidrs:
    - 10.0.2.0/24
exclusions:
  ip_addresses:
    - 10.0.2.99
""",
    )
    with pytest.raises(ValueError, match="excluded"):
        resolve_target(
            yaml.safe_load((eng / "scope" / "scope.yaml").read_text(encoding="utf-8")),
            None,
            "10.0.2.99",
        )


def test_resolve_target_rejects_overlapping_listed_cidrs_as_ambiguous(tmp_path: Path):
    eng = _make_engagement(
        tmp_path,
        """
engagement:
  name: test
  authorized_by: tester
targets:
  cidrs:
    - 10.0.2.0/24
    - 10.0.2.0/25
""",
    )
    with pytest.raises(ValueError, match="multiple"):
        resolve_target(
            yaml.safe_load((eng / "scope" / "scope.yaml").read_text(encoding="utf-8")),
            None,
            None,
        )


def test_execution_status_handles_null_terminal_exit_code(tmp_path: Path):
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="example.test")
    exec_id = "11111111-1111-4111-8111-111111111111"
    manifest = eng / "evidence" / "executions" / f"{exec_id}.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    state.atomic_json(
        manifest,
        {
            "execution_id": exec_id,
            "status": "finalizing",
            "command": "echo hi",
            "phase": "RECON",
            "ptt_task_id": "PT-001",
            "terminal": {"exit_code": None, "status": "completed"},
            "started_at": datetime.now(UTC).isoformat(),
            "output_path": str(eng / "evidence" / "executions" / f"{exec_id}.out"),
        },
    )
    (eng / "evidence" / "executions" / f"{exec_id}.out").write_text("hi\n", encoding="utf-8")
    rec = execution_lifecycle.status(str(eng), exec_id)
    assert rec["status"] == "completed"
    assert rec["exit_code"] == -1


def test_background_monitor_start_failure_terminates_and_finalizes(tmp_path: Path):
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="example.test")
    exec_id = "22222222-2222-4222-8222-222222222222"
    manifest = eng / "evidence" / "executions" / f"{exec_id}.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    out_file = eng / "evidence" / "executions" / f"{exec_id}.out"
    out_file.write_text("", encoding="utf-8")
    state.atomic_json(
        manifest,
        {
            "execution_id": exec_id,
            "status": "running",
            "command": "sleep 60",
            "phase": "RECON",
            "ptt_task_id": "PT-001",
            "started_at": datetime.now(UTC).isoformat(),
            "output_path": str(out_file),
        },
    )

    terminated = []

    class _FakeThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise RuntimeError("thread exhaustion")

    fake_proc = SimpleNamespace(pid=99999)
    fake_locks = SimpleNamespace(release=lambda: None)
    record = state.read_json(manifest)
    with (
        patch.object(execution_lifecycle.threading, "Thread", _FakeThread),
        patch.object(
            execution_lifecycle,
            "_terminate_process",
            side_effect=lambda p: terminated.append(p.pid),
        ),
        pytest.raises(RuntimeError, match="thread exhaustion"),
    ):
        execution_lifecycle._start_background_monitor(
            fake_proc,
            record=record,
            engagement=eng,
            manifest_path=manifest,
            stdout_path=out_file,
            stderr_path=out_file,
            timeout=10,
            execution_id=exec_id,
            accounting=(1, False, 1, False),
            output_locks=fake_locks,
        )

    assert terminated == [99999]
    final_rec = state.read_json(manifest)
    assert final_rec["status"] == "failed_to_track"


def test_skill_receipt_store_prunes_expired_reservations_and_bounds_bindings():
    now = datetime.now(UTC)
    expired = (now - timedelta(hours=2)).isoformat()
    fresh = (now + timedelta(hours=2)).isoformat()
    store = {
        "schema_version": 3,
        "deliveries": {},
        "view_reservations": {
            "old": {"expires_at": expired},
            "new": {"expires_at": fresh},
        },
        "bindings": {
            f"PT-{i:04d}": {"bound_at": (now - timedelta(minutes=300 - i)).isoformat()}
            for i in range(250)
        },
    }
    skill_receipt_store._prune(store)
    assert "old" not in store["view_reservations"]
    assert "new" in store["view_reservations"]
    assert len(store["bindings"]) <= skill_receipt_store._MAX_BINDINGS


def test_reserve_skill_view_docstring_does_not_claim_content_addressing():
    doc = (skill_view.reserve_skill_view.__doc__ or "").lower()
    assert "content-addressed" not in doc


def test_non_owner_preparing_path_returns_skill_preparing_not_missing_receipt(tmp_path: Path):
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="example.test")
    state.record_session_id(str(eng), "sess-1")
    digest = skill_receipts.skill_content_digest("# pentest content")
    first = skill_receipts.prepare_delivery(
        eng,
        session_id="sess-1",
        skill="pentest",
        content_digest=digest,
        phase="RECON",
    )
    assert first.owner is True

    class _FakeAdapter:
        def view(self, skill, task_id=None):
            return skill_view.SkillViewResult(True, content="# pentest content", path="SKILL.md")

    _, _, early_raw = handlers_base._prepare_skill_reservation_payload(
        eng,
        skill="pentest",
        phase="RECON",
        task_id="PT-001",
        adapter_cls=_FakeAdapter,
    )
    assert early_raw is not None
    payload = json.loads(early_raw)
    assert payload["status"] == "skill_preparing"
    assert "delivered skill receipt is required" not in early_raw.lower()
