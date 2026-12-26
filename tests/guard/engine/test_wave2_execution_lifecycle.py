"""Wave 2 regression tests for execution slot leaks, readiness polling, and lock order."""

from __future__ import annotations

import sys
import threading
import uuid
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import state
from plugins.violin_guard.core.evidence import receipt_integrity
from plugins.violin_guard.engine import (
    execution,
    execution_concurrency,
    execution_lifecycle,
    execution_process,
)


def test_background_monitor_start_failure_releases_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "state").mkdir()

    def _boom_start(self: threading.Thread) -> None:
        raise RuntimeError("cannot spawn monitor thread")

    monkeypatch.setattr(execution_lifecycle.threading.Thread, "start", _boom_start)
    receipt = execution.execute(
        "bg probe",
        eng_dir=str(tmp_path),
        phase="recon",
        backend="local",
        background=True,
        ptt_task_id="PT-001",
        argv=[sys.executable, "-c", "import time; time.sleep(5)"],
    )
    assert receipt["status"] == "failed_to_track"
    assert execution_concurrency.active_slots(tmp_path) == []


def test_await_background_readiness_without_port_returns_running_without_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.json"
    stdout = tmp_path / "stdout.txt"
    stderr = tmp_path / "stderr.txt"
    state.atomic_json(manifest, {"status": "starting"})
    stdout.write_bytes(b"")
    stderr.write_bytes(b"")

    killed: list[int] = []
    monkeypatch.setattr(execution_process, "_terminate_pid", lambda pid: killed.append(pid))

    class _AliveProc:
        pid = 12345

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    with stdout.open("wb") as out_f, stderr.open("wb") as err_f:
        status_name, exit_code, detail = execution_process._await_background_readiness(
            _AliveProc(),  # type: ignore[arg-type]
            manifest_path=manifest,
            stdout_path=stdout,
            stderr_path=stderr,
            stdout_file=out_f,
            stderr_file=err_f,
            overall_deadline=execution_process.time.monotonic() + 5.0,
            startup_window_seconds=0.05,
            ready_port=None,
            ready_host="127.0.0.1",
            ready_timeout_seconds=0.05,
        )
    assert (status_name, exit_code, detail) == ("running", 0, "")
    assert killed == []


def test_status_reconciles_accounting_without_holding_manifest_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "state").mkdir()
    evidence = tmp_path / "evidence" / "executions"
    evidence.mkdir(parents=True)
    stdout = evidence / "stdout.txt"
    stdout.write_text("ok", encoding="utf-8")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    execution_id = str(uuid.uuid4())
    manifest = evidence / f"{execution_id}.json"
    record = receipt_integrity.seal_execution_receipt(
        {
            "execution_id": execution_id,
            "command": "probe",
            "phase": "recon",
            "ptt_task_id": "PT-001",
            "status": "failed_to_track",
            "history_recorded": True,
            "receipt_kind": "execution",
            "accounting_pending": True,
            "accounting_error": "disk full",
            "evidence_paths": {
                "stdout": stdout.relative_to(tmp_path).as_posix(),
                "manifest": manifest.relative_to(tmp_path).as_posix(),
            },
        },
        tmp_path,
    )
    state.atomic_json(manifest, record)

    held_locks: list[Path] = []
    real_lock = state.lock_file

    from contextlib import contextmanager

    @contextmanager
    def _tracking_lock(path: Path):
        held_locks.append(Path(path))
        try:
            with real_lock(path):
                yield
        finally:
            held_locks.pop()

    saw_manifest_locked = False
    real_reconcile = execution_lifecycle._reconcile_execution_accounting

    def _spy_reconcile(engagement: Path, rec: dict):
        nonlocal saw_manifest_locked
        saw_manifest_locked = manifest in held_locks
        return real_reconcile(engagement, rec)

    monkeypatch.setattr(state, "lock_file", _tracking_lock)
    monkeypatch.setattr(execution_lifecycle, "_reconcile_execution_accounting", _spy_reconcile)

    recovered = execution.status(str(tmp_path), execution_id)
    assert recovered["accounting_pending"] is False
    assert saw_manifest_locked is False
