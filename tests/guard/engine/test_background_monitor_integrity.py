"""Regression tests for background monitor sealing integrity and deadline accuracy."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from typing import Any

from plugins.violin_guard.core.engagement import state
from plugins.violin_guard.core.evidence import receipt_integrity
from plugins.violin_guard.core.evidence.receipt_integrity import verify_runtime_receipt
from plugins.violin_guard.engine import execution_lifecycle, execution_process


def _seed_eng(tmp_path: Path) -> Path:
    eng = tmp_path / "eng"
    (eng / "scope").mkdir(parents=True)
    (eng / "state").mkdir(parents=True)
    (eng / "evidence" / "executions").mkdir(parents=True)
    (eng / "scope" / "scope.yaml").write_text(
        "engagement:\n  name: demo\nauthorized_targets:\n  hosts:\n    - 127.0.0.1\n",
        encoding="utf-8",
    )
    (eng / "state" / "ptt.md").write_text(
        "# Pentesting Task Tree\n\n## Phase: RECON\n\n"
        "| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-001 | [~] | Recon | active |\n",
        encoding="utf-8",
    )
    return eng


def test_background_monitor_start_failure_keeps_sealed_stderr_valid(
    tmp_path: Path, monkeypatch: Any
) -> None:
    eng = _seed_eng(tmp_path)

    def fail_start(self: threading.Thread) -> None:
        raise RuntimeError("thread limit reached")

    key = b"k" * 32
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", key)
    monkeypatch.setattr(threading.Thread, "start", fail_start)
    script = "import sys, time; sys.stderr.write('prior-err\\n'); sys.stderr.flush(); time.sleep(5)"
    receipt = execution_process.execute(
        f'"{sys.executable}" -c "{script}"',
        eng_dir=str(eng),
        phase="RECON",
        backend="local",
        ptt_task_id="PT-001",
        background=True,
        startup_window_seconds=0.5,
        argv=[sys.executable, "-c", script],
    )
    assert receipt["status"] == "failed_to_track"
    sealed = state.read_json(eng / receipt["evidence_paths"]["manifest"])
    evidence = verify_runtime_receipt(sealed, eng)
    assert evidence.authenticated
    assert not evidence.stale
    stderr_text = (eng / sealed["evidence_paths"]["stderr"]).read_text(encoding="utf-8")
    assert "prior-err" in stderr_text
    assert "executor error: thread limit reached" in stderr_text


def test_watch_process_honors_deadline_even_with_longer_manifest_interval(
    tmp_path: Path,
) -> None:
    eng = _seed_eng(tmp_path)
    manifest = eng / "evidence" / "executions" / "m.json"
    stdout_path = eng / "evidence" / "executions" / "m.stdout.txt"
    stderr_path = eng / "evidence" / "executions" / "m.stderr.txt"
    state.atomic_json(manifest, {"status": "running"})
    stdout_path.write_bytes(b"")
    stderr_path.write_bytes(b"")

    import subprocess

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    start = time.monotonic()
    status_name, _exit_code = execution_lifecycle._watch_process(
        proc,
        manifest_path=manifest,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        deadline=start + 0.35,
        poll_interval=0.05,
        manifest_interval=5.0,
    )
    elapsed = time.monotonic() - start
    assert status_name == "timed_out"
    assert elapsed < 2.5
