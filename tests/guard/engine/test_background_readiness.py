"""Tests for generic background-service readiness and bind-failure handling."""

from __future__ import annotations

import contextlib
import json
import socket
import sys
import time
from pathlib import Path

import psutil
import pytest
from pydantic import ValidationError

from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.engagement import state
from plugins.violin_guard.engine import execution
from plugins.violin_guard.gates.command import CheckResult
from plugins.violin_guard.handlers import exec_handlers
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler


def _engagement(tmp_path: Path) -> Path:
    eng = tmp_path / "engagement"
    (eng / "state").mkdir(parents=True)
    (eng / "evidence" / "testing").mkdir(parents=True)
    (eng / "state" / "history.md").write_text("# History\n", encoding="utf-8")
    (eng / "state" / "ptt.md").write_text(
        "## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-001 | [~] | Validate listener handling | active |\n",
        encoding="utf-8",
    )
    return eng


def _free_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_terminal_status(eng: Path, execution_id: str, *, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    current = execution.status(str(eng), execution_id)
    while (
        current.get("status") in execution.ACTIVE_BACKGROUND_STATES and time.monotonic() < deadline
    ):
        time.sleep(0.05)
        current = execution.status(str(eng), execution_id)
    return current


def test_occupied_port_bind_failure_reports_failed_with_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path)
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda _args: CheckResult())

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupant:
        occupant.bind(("127.0.0.1", 0))
        occupant.listen(1)
        port = int(occupant.getsockname()[1])

        bind_script = (
            "import socket, sys\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.bind(('127.0.0.1', int(sys.argv[1])))\n"
            "s.listen(1)\n"
        )
        raw = exec_handlers.handle_exec(
            {
                "eng_dir": str(eng),
                "phase": "testing",
                "command": f"python3 -m http.server {port}",
                "target": "127.0.0.1",
                "background": True,
                "startup_window_seconds": 0.5,
                "ready_port": port,
                "ready_host": "127.0.0.1",
                "ready_timeout_seconds": 2.0,
                "evidence_outputs": ["evidence/testing/listener.log"],
            },
            _internal_argv=[sys.executable, "-c", bind_script, str(port)],
        )

    payload = json.loads(raw)
    assert payload["status"] == "execution_failed"
    assert payload["execution_status"] == "failed"
    assert payload["executed"] is True
    assert payload["stderr_preview"]
    assert "OSError" in payload["stderr_preview"]

    status_payload = json.loads(
        exec_handlers.handle_exec_status(
            {"eng_dir": str(eng), "execution_id": payload["execution_id"]}
        )
    )
    assert status_payload["execution_status"] == "failed"
    assert "history_recorded" not in status_payload
    assert "receipt_kind" not in status_payload
    manifest = json.loads(
        (eng / status_payload["evidence_paths"]["manifest"]).read_text(encoding="utf-8")
    )
    assert manifest["receipt_kind"] == "execution"
    assert manifest["history_recorded"] is True

    history_text = (eng / "state" / "history.md").read_text(encoding="utf-8")
    assert "status=failed" in history_text
    assert payload["execution_id"] in history_text

    # Evidence output lock must have been released on bind failure so retry succeeds.
    retry = execution.execute(
        "echo retry-ok",
        argv=[sys.executable, "-c", "print('ok')"],
        eng_dir=str(eng),
        phase="testing",
        ptt_task_id="PT-001",
        evidence_outputs=["evidence/testing/listener.log"],
    )
    assert retry["status"] == "completed"


def test_early_exit_during_startup_window_without_port_marks_failed(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    receipt = execution.execute(
        "nc -lvnp 4444",
        argv=[
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('bind: address already in use\\n'); sys.exit(1)",
        ],
        eng_dir=str(eng),
        phase="testing",
        ptt_task_id="PT-001",
        timeout_seconds=10,
        background=True,
        startup_window_seconds=0.5,
    )
    assert receipt["status"] == "failed"
    assert receipt["exit_code"] == 1
    assert "address already in use" in receipt["stderr_preview"]
    assert receipt["history_recorded"] is True


def test_successful_local_tcp_readiness_returns_ready_with_same_execution_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path)
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda _args: CheckResult())
    port = _free_ephemeral_port()

    server_script = (
        "import socket, sys, time\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', int(sys.argv[1])))\n"
        "s.listen(4)\n"
        "print('listening', flush=True)\n"
        "deadline = time.monotonic() + 30\n"
        "s.settimeout(0.2)\n"
        "while time.monotonic() < deadline:\n"
        "    try:\n"
        "        conn, _ = s.accept()\n"
        "        conn.close()\n"
        "    except TimeoutError:\n"
        "        pass\n"
    )
    raw = exec_handlers.handle_exec(
        {
            "eng_dir": str(eng),
            "phase": "testing",
            "command": f"python3 -m http.server {port} --bind 127.0.0.1",
            "target": "127.0.0.1",
            "background": True,
            "ready_port": port,
            "ready_host": "127.0.0.1",
            "ready_timeout_seconds": 5.0,
            "timeout_seconds": 30,
        },
        _internal_argv=[sys.executable, "-c", server_script, str(port)],
    )
    payload = json.loads(raw)
    assert payload["status"] == "ok"
    assert payload["execution_status"] == "ready"
    assert payload["ready_host"] == "127.0.0.1"
    assert payload["ready_port"] == port
    execution_id = payload["execution_id"]

    status_payload = json.loads(
        exec_handlers.handle_exec_status({"eng_dir": str(eng), "execution_id": execution_id})
    )
    assert status_payload["status"] == "ok"
    assert status_payload["execution_status"] == "ready"
    assert status_payload["execution_id"] == execution_id
    assert status_payload["ready_host"] == "127.0.0.1"
    assert status_payload["ready_port"] == port

    cancel_payload = json.loads(
        exec_handlers.handle_exec_cancel({"eng_dir": str(eng), "execution_id": execution_id})
    )
    assert cancel_payload["status"] == "ok"
    assert cancel_payload["cancel_requested"] is True

    final = _wait_for_terminal_status(eng, execution_id)
    assert final["status"] == "cancelled"


def test_readiness_timeout_terminates_process_group_and_marks_failed(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    unused_port = _free_ephemeral_port()
    child_pid_file = tmp_path / "child.pid"

    spawn_tree_script = (
        "import pathlib, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    )
    receipt = execution.execute(
        f"python3 -m http.server {unused_port}",
        argv=[sys.executable, "-c", spawn_tree_script, str(child_pid_file)],
        eng_dir=str(eng),
        phase="testing",
        ptt_task_id="PT-001",
        timeout_seconds=30,
        background=True,
        ready_port=unused_port,
        ready_host="127.0.0.1",
        ready_timeout_seconds=0.6,
    )

    assert receipt["status"] == "failed"
    assert receipt["ready_port"] == unused_port
    assert receipt["ready_host"] == "127.0.0.1"
    assert "timed out" in receipt["readiness_error"].lower()
    assert receipt["history_recorded"] is True

    parent_pid = receipt["pid"]
    assert not psutil.pid_exists(parent_pid)
    if child_pid_file.exists():
        child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
        with contextlib.suppress(psutil.NoSuchProcess, psutil.TimeoutExpired):
            psutil.Process(child_pid).wait(timeout=2.0)
        assert not psutil.pid_exists(child_pid)

    reloaded = execution.status(str(eng), receipt["execution_id"])
    assert reloaded["status"] == "failed"


def test_violin_exec_cancel_cleans_up_ready_process_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _engagement(tmp_path)
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda _args: CheckResult())
    port = _free_ephemeral_port()
    child_pid_file = tmp_path / "ready_child.pid"

    ready_with_child = (
        "import pathlib, socket, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "pathlib.Path(sys.argv[2]).write_text(str(child.pid), encoding='utf-8')\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', int(sys.argv[1])))\n"
        "s.listen(4)\n"
        "s.settimeout(0.2)\n"
        "deadline = time.monotonic() + 30\n"
        "while time.monotonic() < deadline:\n"
        "    try:\n"
        "        conn, _ = s.accept()\n"
        "        conn.close()\n"
        "    except TimeoutError:\n"
        "        pass\n"
    )
    launch = json.loads(
        exec_handlers.handle_exec(
            {
                "eng_dir": str(eng),
                "phase": "testing",
                "command": f"nc -lvnp {port}",
                "target": "127.0.0.1",
                "background": True,
                "ready_port": port,
                "ready_timeout_seconds": 5.0,
                "timeout_seconds": 30,
            },
            _internal_argv=[sys.executable, "-c", ready_with_child, str(port), str(child_pid_file)],
        )
    )
    assert launch["execution_status"] == "ready"
    execution_id = launch["execution_id"]
    parent_pid = launch["pid"]

    deadline = time.monotonic() + 2.0
    while not child_pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())

    cancel_resp = json.loads(
        exec_handlers.handle_exec_cancel({"eng_dir": str(eng), "execution_id": execution_id})
    )
    assert cancel_resp["status"] == "ok"
    assert cancel_resp["cancel_requested"] is True

    final = _wait_for_terminal_status(eng, execution_id)
    assert final["status"] == "cancelled"
    assert not psutil.pid_exists(parent_pid)
    with contextlib.suppress(psutil.NoSuchProcess, psutil.TimeoutExpired):
        psutil.Process(child_pid).wait(timeout=2.0)
    assert not psutil.pid_exists(child_pid)


@pytest.mark.parametrize("bad_host", ["10.10.10.10", "0.0.0.0", "127.0.0.2", "example.com", ""])
def test_rejects_non_loopback_ready_host(tmp_path: Path, bad_host: str) -> None:
    definition = next(item for item in TOOL_DEFINITIONS if item.name == "violin_exec")
    raw_args = {
        "eng_dir": str(tmp_path),
        "phase": "TESTING",
        "command": "python3 -m http.server 8000",
        "target": "10.10.10.10",
        "background": True,
        "ready_port": 8000,
        "ready_host": bad_host,
    }
    response = json.loads(_validated_handler(definition)(raw_args))
    assert response["status"] == "invalid_arguments"

    with pytest.raises(ValidationError):
        schemas.validate_args(schemas.ExecArgsModel, raw_args)

    eng = _engagement(tmp_path)
    with pytest.raises(ValueError, match="loopback host"):
        execution.execute(
            "echo blocked",
            eng_dir=str(eng),
            phase="testing",
            background=True,
            ready_port=8000,
            ready_host=bad_host,
        )


@pytest.mark.parametrize(
    "good_host,expected", [("127.0.0.1", "127.0.0.1"), ("::1", "::1"), ("LOCALHOST", "localhost")]
)
def test_accepts_loopback_ready_hosts_and_validates_bounds(good_host: str, expected: str) -> None:
    model = schemas.validate_args(
        schemas.ExecArgsModel,
        {
            "eng_dir": "/tmp/eng",
            "phase": "TESTING",
            "command": "python3 -m http.server 8000",
            "target": "10.10.10.10",
            "background": True,
            "startup_window_seconds": 1.0,
            "ready_port": 8000,
            "ready_host": good_host,
            "ready_timeout_seconds": 5.0,
        },
    )
    assert model.ready_host == expected

    for invalid_patch in (
        {"startup_window_seconds": -0.1},
        {"startup_window_seconds": 30.1},
        {"ready_port": 0},
        {"ready_port": 65536},
        {"ready_timeout_seconds": 0.4},
        {"ready_timeout_seconds": 30.1},
    ):
        with pytest.raises(ValidationError):
            schemas.validate_args(
                schemas.ExecArgsModel,
                {
                    "eng_dir": "/tmp/eng",
                    "phase": "TESTING",
                    "command": "python3 -m http.server 8000",
                    "target": "10.10.10.10",
                    **invalid_patch,
                },
            )


def test_background_without_readiness_preserves_running_and_completed_with_error(
    tmp_path: Path,
) -> None:
    eng = _engagement(tmp_path)
    receipt = execution.execute(
        "echo post-start-error",
        argv=[sys.executable, "-c", "import sys, time; time.sleep(0.15); sys.exit(2)"],
        eng_dir=str(eng),
        phase="testing",
        ptt_task_id="PT-001",
        timeout_seconds=10,
        background=True,
    )
    assert receipt["status"] == "running"
    final = _wait_for_terminal_status(eng, receipt["execution_id"])
    assert final["status"] == "completed_with_error"
    assert final["exit_code"] == 2
    assert state.read_counts(eng)["commands"] == 0  # local bookkeeping command ("echo ...")
