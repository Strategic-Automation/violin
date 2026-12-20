"""Target-slot integration and violin_exec_burst background/parallel."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import psutil
import pytest
from pydantic import ValidationError

from plugins.violin_guard import handlers as service
from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.engagement import state
from plugins.violin_guard.engine import execution, execution_concurrency, execution_process
from plugins.violin_guard.gates.command import CheckResult
from plugins.violin_guard.handlers import exec_handlers
from tests.guard.handlers._burst_helpers import eng as eng  # noqa: F401

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _write_scope_max_parallel(eng_dir: Path, limit: int) -> None:
    scope = eng_dir / "scope" / "scope.yaml"
    scope.write_text(
        scope.read_text(encoding="utf-8")
        + f"\nexecution:\n  max_concurrent_target_execs: {limit}\n",
        encoding="utf-8",
    )


def _saturate(eng_dir: Path, count: int) -> None:
    create_time = psutil.Process().create_time()
    for index in range(count):
        execution_concurrency.acquire_slot(
            eng_dir,
            execution_id=f"saturate-{index}",
            target="10.10.10.10",
            pid=os.getpid(),
            pid_create_time=create_time,
        )


def _patch_burst_preflight(monkeypatch, released: list | None = None) -> None:
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda args: CheckResult())
    monkeypatch.setattr(exec_handlers.state, "is_local_bookkeeping_command", lambda command: False)
    monkeypatch.setattr(
        exec_handlers.state, "reserve_sync_credit", lambda *args, **kwargs: "reservation"
    )
    if released is not None:
        monkeypatch.setattr(
            exec_handlers.state,
            "release_reserved_sync_credit",
            lambda *args, **kwargs: released.append(kwargs),
        )


class _PopenShim:
    """Delegates everything to the real subprocess module except ``Popen``.

    Rebinding ``execution_process.subprocess`` this way keeps ``platform`` (which
    shells out to ``ver``) working while intercepting the executor's own spawn.
    """

    def __init__(self, real, popen) -> None:
        self._real = real
        self.Popen = popen

    def __getattr__(self, name):
        return getattr(self._real, name)


def _patch_popen(monkeypatch, popen) -> None:
    shim = _PopenShim(execution_process.subprocess, popen)
    monkeypatch.setattr(execution_process, "subprocess", shim)


def _fake_execute(recorder=None, *, delay=0.0, fail_commands=frozenset()):
    def execute(command, **kwargs):
        if recorder is not None:
            recorder.append(command)
        if delay:
            time.sleep(delay)
        exit_code = 23 if command in fail_commands else 0
        return {
            "status": "completed",
            "executed": True,
            "exit_code": exit_code,
            "command": command,
            "phase": kwargs.get("phase", "recon"),
            "evidence_paths": {},
            "sync_required": False,
            "sync_credit_remaining": 0,
            "sync_reservation_consumed": bool(kwargs.get("sync_reservation")),
        }

    return execute


# --------------------------------------------------------------------------- #
# Slot integration in handle_exec / execution.execute
# --------------------------------------------------------------------------- #


def test_handle_exec_saturation_returns_concurrency_limit_reached(eng, monkeypatch) -> None:
    """A saturated engagement refuses cleanly: no subprocess, no credit loss."""
    _saturate(eng, execution_concurrency.DEFAULT_MAX_CONCURRENT_TARGET_EXECS)
    before = state.sync_credit_remaining(eng, "recon")

    spawned: list = []

    def _boom(*args, **kwargs):
        spawned.append(args)
        raise AssertionError("subprocess must not spawn when the slot limit is hit")

    _patch_popen(monkeypatch, _boom)
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda args: CheckResult())

    data = json.loads(
        exec_handlers.handle_exec(
            {
                "command": "nmap -sV 10.10.10.10",
                "eng_dir": str(eng),
                "phase": "recon",
                "timeout_seconds": 5,
            }
        )
    )

    assert data["status"] == "concurrency_limit_reached", data
    assert data["executed"] is False
    assert data["active_slots"] == execution_concurrency.DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    assert data["limit"] == execution_concurrency.DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    assert "concurrency limit reached" in data["error"]
    assert spawned == []
    assert state.sync_credit_remaining(eng, "recon") == before


class _FakeProc:
    def __init__(self, pid: int) -> None:
        self.pid = pid

    def poll(self) -> int:
        return 0

    def wait(self, timeout=None) -> int:
        return 0


def test_execute_acquires_attaches_and_releases_slot(eng, monkeypatch) -> None:
    """A completed foreground execution holds then releases its target slot."""
    _patch_popen(monkeypatch, lambda argv, **kwargs: _FakeProc(os.getpid()))
    calls = {"acquire": 0, "release": 0, "attach": 0}
    real_acquire = execution_concurrency.acquire_slot
    real_release = execution_concurrency.release_slot
    real_attach = execution_concurrency.attach_slot_process

    def spy_acquire(*args, **kwargs):
        calls["acquire"] += 1
        return real_acquire(*args, **kwargs)

    def spy_release(*args, **kwargs):
        calls["release"] += 1
        return real_release(*args, **kwargs)

    def spy_attach(*args, **kwargs):
        calls["attach"] += 1
        return real_attach(*args, **kwargs)

    monkeypatch.setattr(execution_concurrency, "acquire_slot", spy_acquire)
    monkeypatch.setattr(execution_concurrency, "release_slot", spy_release)
    monkeypatch.setattr(execution_concurrency, "attach_slot_process", spy_attach)

    res = execution.execute("echo hi", eng_dir=str(eng), phase="recon", timeout_seconds=5)

    assert res["executed"] is True
    assert calls["acquire"] == 1
    assert calls["attach"] == 1
    assert calls["release"] >= 1
    assert execution_concurrency.active_slots(eng) == []


# --------------------------------------------------------------------------- #
# violin_exec_burst max_parallel / background
# --------------------------------------------------------------------------- #


def test_exec_burst_max_parallel_capped_by_scope(eng, monkeypatch) -> None:
    _write_scope_max_parallel(eng, 2)
    _patch_burst_preflight(monkeypatch)
    monkeypatch.setattr(execution, "execute", _fake_execute(delay=0.1))

    captured: dict = {}
    real_par = exec_handlers._run_burst_parallel

    def spy_par(**kwargs):
        captured["workers"] = kwargs["workers"]
        return real_par(**kwargs)

    monkeypatch.setattr(exec_handlers, "_run_burst_parallel", spy_par)

    peak = {"cur": 0, "max": 0}
    lock = threading.Lock()

    def counting_execute(command, **kwargs):
        with lock:
            peak["cur"] += 1
            peak["max"] = max(peak["max"], peak["cur"])
        time.sleep(0.15)
        with lock:
            peak["cur"] -= 1
        return _fake_execute()(command, **kwargs)

    monkeypatch.setattr(execution, "execute", counting_execute)

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": ["nmap -sV 10.10.10.10"] * 4,
                "max_parallel": 8,
            }
        )
    )

    assert captured["workers"] == 2, captured
    assert peak["max"] == 2, peak
    assert data["status"] == "batch_complete", data
    assert data["executed"] == 4
    assert [entry["index"] for entry in data["results"]] == [1, 2, 3, 4]


def test_exec_burst_rejects_overlapping_evidence_before_reservation(eng, monkeypatch) -> None:
    reserved: list = []
    launched: list = []
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda args: CheckResult())
    monkeypatch.setattr(exec_handlers.state, "is_local_bookkeeping_command", lambda command: False)
    monkeypatch.setattr(
        exec_handlers.state,
        "reserve_sync_credit",
        lambda *args: reserved.append(args) or "reservation",
    )
    monkeypatch.setattr(execution, "execute", _fake_execute(recorder=launched))

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": ["nmap 10.10.10.10", "curl http://10.10.10.10/"],
                "max_parallel": 2,
                "evidence_outputs": [
                    "evidence/recon/a.txt",
                    "./evidence/recon/a.txt",
                ],
            }
        )
    )

    assert data["status"] == "error", data
    assert "evidence/recon/a.txt" in data["overlapping"]
    assert "./evidence/recon/a.txt" in data["overlapping"]
    assert "shared evidence_outputs" in data["error"]
    assert reserved == []
    assert launched == []


def test_exec_burst_parallel_partial_failure_refunds_and_leaves_no_slots(eng, monkeypatch) -> None:
    released: list = []
    _patch_burst_preflight(monkeypatch, released)
    launched: list = []
    monkeypatch.setattr(
        execution, "execute", _fake_execute(recorder=launched, fail_commands=frozenset({"fail"}))
    )

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": ["fail", "ok-1", "ok-2", "ok-3"],
                "max_parallel": 2,
            }
        )
    )

    # Exactly one reservation is released, refunding every command that never
    # started (guaranteed by the shared stop_event).
    assert len(released) == 1, released
    assert released[0]["unstarted_count"] == 4 - len(launched), (released, launched)
    assert released[0]["unstarted_count"] >= 2, released
    assert data["status"] == "batch_stopped", data
    assert data["executed"] == len(launched), (data, launched)
    assert "fail" in launched
    assert any(entry.get("execution_status") == "skipped" for entry in data["results"])
    # No execution leaked a target slot.
    assert execution_concurrency.active_slots(eng) == []


def test_exec_burst_background_returns_immediately_and_completes(eng, monkeypatch) -> None:
    _patch_burst_preflight(monkeypatch)
    launched: list = []
    monkeypatch.setattr(execution, "execute", _fake_execute(recorder=launched, delay=0.05))

    started = time.monotonic()
    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": ["nmap 10.10.10.10", "curl http://10.10.10.10/"],
                "background": True,
            }
        )
    )
    elapsed = time.monotonic() - started

    assert data["status"] == "running", data
    assert data["burst_id"]
    assert data["max_parallel"] == 1
    assert data["commands"] == ["nmap 10.10.10.10", "curl http://10.10.10.10/"]
    # Returned without waiting for the burst to run.
    assert elapsed < 1.0, elapsed

    status_path = eng / "state" / "bursts" / f"{data['burst_id']}.json"
    deadline = time.monotonic() + 10
    record = {}
    while time.monotonic() < deadline:
        if status_path.exists():
            record = json.loads(status_path.read_text(encoding="utf-8"))
            if record.get("status") != "running":
                break
        time.sleep(0.05)

    assert record.get("status") == "batch_complete", record
    assert record["executed"] == 2
    assert sorted(launched) == ["curl http://10.10.10.10/", "nmap 10.10.10.10"]
    assert execution_concurrency.active_slots(eng) == []


def test_exec_burst_default_serial_order_unchanged(eng, monkeypatch) -> None:
    _patch_burst_preflight(monkeypatch)
    launched: list = []
    monkeypatch.setattr(execution, "execute", _fake_execute(recorder=launched))

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": ["first", "second", "third"],
            }
        )
    )

    assert data["status"] == "batch_complete", data
    assert launched == ["first", "second", "third"]
    assert [entry["index"] for entry in data["results"]] == [1, 2, 3]


# --------------------------------------------------------------------------- #
# Schema
# --------------------------------------------------------------------------- #


def test_exec_burst_model_accepts_background_and_max_parallel() -> None:
    model = schemas.ExecBurstArgsModel(
        eng_dir="eng",
        phase="recon",
        target="10.10.10.10",
        commands=["curl -i http://10.10.10.10/"],
        background=True,
        max_parallel=4,
    )
    assert model.background is True
    assert model.max_parallel == 4

    default = schemas.ExecBurstArgsModel(
        eng_dir="eng", phase="recon", target="10.10.10.10", commands=["x"]
    )
    assert default.background is False
    assert default.max_parallel == 1

    with pytest.raises(ValidationError):
        schemas.ExecBurstArgsModel(
            eng_dir="eng", phase="recon", target="10.10.10.10", commands=["x"], max_parallel=0
        )
