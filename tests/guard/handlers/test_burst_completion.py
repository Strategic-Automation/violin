"""Burst results distinguish policy stops from complete attempts."""

import json

import pytest

from plugins.violin_guard.gates.command import CheckResult
from plugins.violin_guard.handlers import exec_handlers


@pytest.mark.parametrize("continue_on_error", [False, True])
@pytest.mark.parametrize("failure", ["nonzero", "exception", "finalization"])
def test_burst_reports_unattempted_commands(tmp_path, monkeypatch, continue_on_error, failure):
    launched = []
    released = []
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda args: CheckResult())
    monkeypatch.setattr(exec_handlers.state, "is_local_bookkeeping_command", lambda command: False)
    monkeypatch.setattr(
        exec_handlers.state, "reserve_sync_credit", lambda *args, **_kwargs: "reservation"
    )
    monkeypatch.setattr(
        exec_handlers.state,
        "release_reserved_sync_credit",
        lambda *args, **kwargs: released.append((args, kwargs)),
    )

    def execute(**kwargs):
        launched.append(kwargs["command"])
        if len(launched) == 1:
            if failure == "exception":
                raise OSError("process did not start")
            if failure == "finalization":
                return {
                    "status": "failed_to_finalize",
                    "executed": True,
                    "exit_code": None,
                    "finalization_error": "history unavailable",
                }
            return {"status": "completed", "executed": True, "exit_code": 23}
        return {"status": "completed", "executed": True, "exit_code": 0}

    monkeypatch.setattr(exec_handlers.execution, "execute", execute)
    commands = ["first", "second", "third"]
    data = json.loads(
        exec_handlers.handle_exec_burst(
            {
                "eng_dir": str(tmp_path),
                "phase": "recon",
                "commands": commands,
                "continue_on_error": continue_on_error,
            }
        )
    )

    assert len(released) == 1
    assert released[0][1]["unstarted_count"] == len(commands) - len(launched)
    if continue_on_error and failure == "nonzero":
        assert launched == commands
        assert data["status"] == "batch_complete"
        assert len(data["results"]) == 3
        assert "skipped" not in data
        assert data["executed"] == (2 if failure == "exception" else 3)
    else:
        assert launched == commands[:1]
        assert data["status"] == ("execution_failed" if failure == "exception" else "batch_stopped")
        assert data["stopped_after_index"] == 1
        assert data["skipped"] == 2
        assert len(data["results"]) == 1
        assert data["executed"] == (0 if failure == "exception" else 1)
        if failure == "exception":
            assert data["review_required"] is True
        if failure == "finalization":
            assert data["review_required"] is True
            assert data["results"][0]["executed"] is True
            assert data["results"][0]["finalization_error"] == "history unavailable"


def test_burst_stop_reason_skipped_commands_and_evidence_suppression(tmp_path, monkeypatch):
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda args: CheckResult())
    monkeypatch.setattr(exec_handlers.state, "is_local_bookkeeping_command", lambda command: True)

    def execute(**kwargs):
        cmd = kwargs["command"]
        if "first" in cmd:
            return {
                "status": "completed",
                "executed": True,
                "exit_code": 0,
                "requested_evidence_outputs": [
                    "evidence/recon/first.txt",
                    "evidence/recon/second.txt",
                    "evidence/recon/third.txt",
                ],
                "declared_evidence_outputs": ["evidence/recon/first.txt"],
                "unproduced_evidence_outputs": [
                    "evidence/recon/second.txt",
                    "evidence/recon/third.txt",
                ],
                "evidence_warning": "missing",
            }
        return {
            "status": "completed",
            "executed": True,
            "exit_code": 1,
            "requested_evidence_outputs": [
                "evidence/recon/first.txt",
                "evidence/recon/second.txt",
                "evidence/recon/third.txt",
            ],
            "declared_evidence_outputs": ["evidence/recon/second.txt"],
            "unproduced_evidence_outputs": ["evidence/recon/third.txt"],
            "evidence_warning": "missing third",
        }

    monkeypatch.setattr(exec_handlers.execution, "execute", execute)
    commands = [
        "curl -isS https://t/a -o evidence/recon/first.txt",
        "curl -isS https://t/b -o evidence/recon/second.txt",
        "curl -isS https://t/c -o evidence/recon/third.txt",
    ]
    data = json.loads(
        exec_handlers.handle_exec_burst(
            {
                "eng_dir": str(tmp_path),
                "phase": "recon",
                "commands": commands,
                "evidence_outputs": [
                    "evidence/recon/first.txt",
                    "evidence/recon/second.txt",
                    "evidence/recon/third.txt",
                ],
                "continue_on_error": False,
            }
        )
    )
    assert data["status"] == "batch_stopped"
    assert data["stopped_after_index"] == 2
    assert data["skipped"] == 1
    assert data["skipped_commands"] == [{"index": 3, "command": commands[2]}]
    assert "exited with code 1" in data["reason"]
    assert "continue_on_error=false" in data["reason"]
    # third.txt belonged only to the skipped command so it must not be flagged unproduced.
    assert "unproduced_evidence_outputs" not in data
    assert "unproduced_evidence_outputs" not in data["results"][0]
    assert "unproduced_evidence_outputs" not in data["results"][1]


def test_burst_preflight_denial_lists_skipped_commands(tmp_path, monkeypatch):
    def _deny(args):
        if "blocked" in args["command"]:
            res = CheckResult()
            res.add_error("scope blocked")
            return res
        return CheckResult()

    monkeypatch.setattr(exec_handlers, "_check_command_internal", _deny)
    monkeypatch.setattr(exec_handlers, "_shell_syntax_error", lambda _cmd: None)
    commands = ["echo ok", "echo blocked", "echo third", "echo fourth"]
    data = json.loads(
        exec_handlers.handle_exec_burst(
            {"eng_dir": str(tmp_path), "phase": "recon", "commands": commands}
        )
    )
    assert data["status"] == "denied"
    assert data["executed"] == 0
    assert data["skipped"] == 2
    assert data["skipped_commands"] == [
        {"index": 3, "command": "echo third"},
        {"index": 4, "command": "echo fourth"},
    ]
