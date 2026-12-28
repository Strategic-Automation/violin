"""Diagnostics for declared evidence_outputs that were not produced."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from plugins.violin_guard import handlers as service
from plugins.violin_guard.core.evidence import findings, receipt_integrity
from plugins.violin_guard.engine import execution, execution_lifecycle
from tests.guard.handlers._burst_helpers import _patch_burst
from tests.guard.handlers._burst_helpers import eng as eng  # noqa: F401


def _write_file_argv(path: Path, content: str) -> list[str]:
    return [
        sys.executable,
        "-c",
        (
            "import pathlib, sys; "
            "p = pathlib.Path(sys.argv[1]); "
            "p.parent.mkdir(parents=True, exist_ok=True); "
            "p.write_text(sys.argv[2], encoding='utf-8')"
        ),
        str(path),
        content,
    ]


def _stdout_argv(text: str) -> list[str]:
    return [sys.executable, "-c", "import sys; sys.stdout.write(sys.argv[1])", text]


def _manifest_record(eng_dir: Path, receipt_or_response: dict) -> dict:
    manifest_rel = receipt_or_response["evidence_paths"]["manifest"]
    return json.loads((eng_dir / manifest_rel).read_text(encoding="utf-8"))


def _single_exec_args(eng_dir: Path, command: str, evidence_outputs: list[str]) -> dict:
    return {
        "eng_dir": str(eng_dir),
        "scope": str(eng_dir / "scope" / "scope.yaml"),
        "phase": "recon",
        "command": command,
        "target": "10.10.10.10",
        "session_id": "ts",
        "evidence_outputs": evidence_outputs,
    }


def test_single_exec_stdout_only_reports_unproduced_declared_files(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stdout-only single exec keeps status=ok and reports unproduced outputs without sealing them."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    data = json.loads(
        service.handle_exec(
            _single_exec_args(
                eng,
                "curl -i http://10.10.10.10/api/users",
                ["evidence/recon/users.txt", "evidence/recon/extra.txt"],
            ),
            _internal_argv=_stdout_argv("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\nok\n"),
        )
    )

    assert data["status"] == "ok"
    assert data["execution_status"] == "completed"
    assert data["executed"] is True
    assert data["exit_code"] == 0
    assert data["requested_evidence_outputs"] == [
        "evidence/recon/users.txt",
        "evidence/recon/extra.txt",
    ]
    assert data["declared_evidence_outputs"] == []
    assert data["unproduced_evidence_outputs"] == [
        "evidence/recon/users.txt",
        "evidence/recon/extra.txt",
    ]
    assert "evidence/recon/users.txt" in data["evidence_warning"]
    assert "evidence/recon/extra.txt" in data["evidence_warning"]
    assert "evidence_outputs" in data["evidence_warning"]
    assert "Save" in data["evidence_warning"] or "save" in data["evidence_warning"]
    assert data["warnings"] == [data["evidence_warning"]]

    manifest = _manifest_record(eng, data)
    assert manifest["requested_evidence_outputs"] == [
        "evidence/recon/users.txt",
        "evidence/recon/extra.txt",
    ]
    assert manifest["declared_evidence_outputs"] == []
    assert "evidence/recon/users.txt" not in manifest[receipt_integrity.DIGESTS_FIELD]
    assert "evidence/recon/extra.txt" not in manifest[receipt_integrity.DIGESTS_FIELD]


def test_burst_collective_production_has_zero_false_warnings(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When burst commands collectively write all declared outputs, no warnings are emitted."""
    real_execute = execution.execute
    _patch_burst(monkeypatch, str(eng))
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    first_out = eng / "evidence" / "recon" / "first.txt"
    second_out = eng / "evidence" / "recon" / "second.txt"
    argv_map = {
        "curl -i http://10.10.10.10/first": _write_file_argv(first_out, "first\n"),
        "curl -i http://10.10.10.10/second": _write_file_argv(second_out, "second\n"),
    }

    def run_with_argv(command: str, **kwargs):
        return real_execute(command, argv=argv_map[command], **kwargs)

    monkeypatch.setattr(execution, "execute", run_with_argv)
    declared = ["evidence/recon/first.txt", "evidence/recon/second.txt"]

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "scope": str(eng / "scope" / "scope.yaml"),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": list(argv_map),
                "evidence_outputs": declared,
                "session_id": "ts",
            }
        )
    )

    assert data["status"] == "batch_complete"
    assert data["executed"] == 2
    assert "unproduced_evidence_outputs" not in data
    assert "evidence_warning" not in data
    assert "warnings" not in data
    for entry in data["results"]:
        assert "unproduced_evidence_outputs" not in entry
        assert "evidence_warning" not in entry

    first_manifest = _manifest_record(eng, data["results"][0])
    second_manifest = _manifest_record(eng, data["results"][1])
    assert first_manifest["requested_evidence_outputs"] == declared
    assert second_manifest["requested_evidence_outputs"] == declared
    assert first_manifest["declared_evidence_outputs"] == ["evidence/recon/first.txt"]
    assert second_manifest["declared_evidence_outputs"] == ["evidence/recon/second.txt"]
    assert "evidence/recon/second.txt" not in first_manifest[receipt_integrity.DIGESTS_FIELD]
    assert "evidence/recon/first.txt" not in second_manifest[receipt_integrity.DIGESTS_FIELD]
    with pytest.raises(ValueError, match="unbound evidence: 'evidence/recon/second.txt'"):
        findings.submit_finding(
            eng,
            title="Cannot cite batch mate output under first receipt",
            severity="High",
            summary="Batch mate file must require its own receipt.",
            receipt_paths=[data["results"][0]["evidence_paths"]["manifest"]],
            evidence_paths=["evidence/recon/second.txt"],
        )


def test_burst_partial_missing_file_warns_only_for_unproduced_union_file(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Burst suppresses warnings for batch-produced files and reports only globally missing ones."""
    real_execute = execution.execute
    _patch_burst(monkeypatch, str(eng))
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    first_out = eng / "evidence" / "recon" / "first.txt"
    second_out = eng / "evidence" / "recon" / "second.txt"
    argv_map = {
        "curl -i http://10.10.10.10/first": _write_file_argv(first_out, "first\n"),
        "curl -i http://10.10.10.10/second": _write_file_argv(second_out, "second\n"),
    }

    def run_with_argv(command: str, **kwargs):
        return real_execute(command, argv=argv_map[command], **kwargs)

    monkeypatch.setattr(execution, "execute", run_with_argv)
    declared = [
        "evidence/recon/first.txt",
        "evidence/recon/second.txt",
        "evidence/recon/never_written.txt",
    ]

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "scope": str(eng / "scope" / "scope.yaml"),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": list(argv_map),
                "evidence_outputs": declared,
                "session_id": "ts",
            }
        )
    )

    assert data["status"] == "batch_complete"
    assert data["unproduced_evidence_outputs"] == ["evidence/recon/never_written.txt"]
    assert "evidence/recon/never_written.txt" in data["evidence_warning"]
    assert "evidence/recon/first.txt" not in data["evidence_warning"]
    assert "evidence/recon/second.txt" not in data["evidence_warning"]
    assert data["warnings"] == [data["evidence_warning"]]

    for entry in data["results"]:
        assert entry.get("unproduced_evidence_outputs") == ["evidence/recon/never_written.txt"]
        assert "evidence/recon/first.txt" not in (entry.get("evidence_warning") or "")
        assert "evidence/recon/second.txt" not in (entry.get("evidence_warning") or "")

    first_manifest = _manifest_record(eng, data["results"][0])
    second_manifest = _manifest_record(eng, data["results"][1])
    assert first_manifest["declared_evidence_outputs"] == ["evidence/recon/first.txt"]
    assert second_manifest["declared_evidence_outputs"] == ["evidence/recon/second.txt"]
    assert "evidence/recon/never_written.txt" not in first_manifest[receipt_integrity.DIGESTS_FIELD]
    assert (
        "evidence/recon/never_written.txt" not in second_manifest[receipt_integrity.DIGESTS_FIELD]
    )


def test_finalization_retry_preserves_requested_and_narrowed_outputs(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retry after a seal crash keeps requested_evidence_outputs and never seals missing files."""
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    written = eng / "evidence" / "recon" / "written.txt"
    missing = eng / "evidence" / "recon" / "missing.txt"
    original_seal = execution_lifecycle.seal_execution_receipt
    crashed_once = False

    def fail_first_seal(receipt: dict, engagement: Path) -> dict:
        nonlocal crashed_once
        if Path(engagement).resolve() == eng.resolve() and not crashed_once:
            crashed_once = True
            raise OSError("simulated crash before sealing")
        return original_seal(receipt, engagement)

    monkeypatch.setattr(execution_lifecycle, "seal_execution_receipt", fail_first_seal)
    response = execution.execute(
        "echo write one of two",
        argv=_write_file_argv(written, "written\n"),
        eng_dir=str(eng),
        phase="recon",
        timeout_seconds=15,
        evidence_outputs=["evidence/recon/written.txt", "evidence/recon/missing.txt"],
    )
    assert response["status"] == "failed_to_finalize"

    # Even if missing.txt is written externally before recovery, retry must not claim it.
    missing.parent.mkdir(parents=True, exist_ok=True)
    missing.write_text("created externally after crash\n", encoding="utf-8")

    monkeypatch.setattr(execution_lifecycle, "seal_execution_receipt", original_seal)
    recovered = json.loads(
        service.handle_exec_status({"eng_dir": str(eng), "execution_id": response["execution_id"]})
    )

    assert recovered["requested_evidence_outputs"] == [
        "evidence/recon/written.txt",
        "evidence/recon/missing.txt",
    ]
    assert recovered["declared_evidence_outputs"] == ["evidence/recon/written.txt"]
    assert recovered["unproduced_evidence_outputs"] == ["evidence/recon/missing.txt"]
    assert "evidence/recon/missing.txt" in recovered["evidence_warning"]
    assert "evidence/recon/written.txt" not in recovered["evidence_warning"]
    assert recovered["warnings"] == [recovered["evidence_warning"]]
    assert receipt_integrity.DIGESTS_FIELD not in recovered
    manifest = json.loads(
        (eng / recovered["evidence_paths"]["manifest"]).read_text(encoding="utf-8")
    )
    assert "evidence/recon/missing.txt" not in manifest[receipt_integrity.DIGESTS_FIELD]
    assert (eng / "state" / "history.md").read_text(encoding="utf-8").count(" | execution_id=") == 1


def test_identical_byte_rewrite_is_sealed_and_not_flagged_unproduced(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rewriting an existing output with identical bytes still counts as produced."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    same = eng / "evidence" / "recon" / "same.txt"
    same.parent.mkdir(parents=True, exist_ok=True)
    payload = "identical bytes\n"
    same.write_text(payload, encoding="utf-8")
    os.utime(same, ns=(1_000_000_000, 1_000_000_000))

    clean = json.loads(
        service.handle_exec(
            _single_exec_args(
                eng,
                "curl -i http://10.10.10.10/same",
                ["evidence/recon/same.txt"],
            ),
            _internal_argv=_write_file_argv(same, payload),
        )
    )
    assert clean["status"] == "ok"
    assert clean["declared_evidence_outputs"] == ["evidence/recon/same.txt"]
    assert "unproduced_evidence_outputs" not in clean
    assert "evidence_warning" not in clean

    os.utime(same, ns=(1_000_000_000, 1_000_000_000))
    partial = json.loads(
        service.handle_exec(
            _single_exec_args(
                eng,
                "curl -i http://10.10.10.10/same-partial",
                ["evidence/recon/same.txt", "evidence/recon/missing.txt"],
            ),
            _internal_argv=_write_file_argv(same, payload),
        )
    )
    assert partial["declared_evidence_outputs"] == ["evidence/recon/same.txt"]
    assert partial["unproduced_evidence_outputs"] == ["evidence/recon/missing.txt"]
    assert "evidence/recon/missing.txt" in partial["evidence_warning"]
    assert "evidence/recon/same.txt" not in partial["evidence_warning"]


def test_empty_stderr_none_is_not_confused_with_missing_evidence(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """evidence_paths.stderr=None on silent-stderr commands never triggers missing-file warnings."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    # 1) No declared outputs, stdout-only -> stderr is None, zero warnings.
    no_outputs = json.loads(
        service.handle_exec(
            _single_exec_args(eng, "echo hello", []),
            _internal_argv=_stdout_argv("hello\n"),
        )
    )
    assert no_outputs["evidence_paths"]["stderr"] is None
    assert "unproduced_evidence_outputs" not in no_outputs
    assert "evidence_warning" not in no_outputs

    # 2) Declared output written, stdout-only (stderr empty -> None) -> zero warnings.
    saved = eng / "evidence" / "recon" / "saved.txt"
    with_output = json.loads(
        service.handle_exec(
            _single_exec_args(eng, "echo saved", ["evidence/recon/saved.txt"]),
            _internal_argv=_write_file_argv(saved, "saved\n"),
        )
    )
    assert with_output["evidence_paths"]["stderr"] is None
    assert with_output["declared_evidence_outputs"] == ["evidence/recon/saved.txt"]
    assert "unproduced_evidence_outputs" not in with_output
    assert "evidence_warning" not in with_output

    # 3) Declared output missing + stderr None -> warning names only the declared output.
    missing = json.loads(
        service.handle_exec(
            _single_exec_args(eng, "echo missing", ["evidence/recon/missing.txt"]),
            _internal_argv=_stdout_argv("only stdout\n"),
        )
    )
    assert missing["evidence_paths"]["stderr"] is None
    assert missing["unproduced_evidence_outputs"] == ["evidence/recon/missing.txt"]
    assert "stderr" not in missing["evidence_warning"].lower()


def test_unproduced_warnings_never_grant_receipt_ownership_or_finding_credit(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Declaring (or getting warned about) an unproduced file never authenticates it for findings."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    data = json.loads(
        service.handle_exec(
            _single_exec_args(
                eng,
                "curl -i http://10.10.10.10/secret",
                ["evidence/recon/unproduced.txt"],
            ),
            _internal_argv=_stdout_argv(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\nsecret\n"
            ),
        )
    )
    assert data["unproduced_evidence_outputs"] == ["evidence/recon/unproduced.txt"]

    # Even if the file is manually written later, the receipt does not authenticate it.
    forged = eng / "evidence" / "recon" / "unproduced.txt"
    forged.parent.mkdir(parents=True, exist_ok=True)
    forged.write_text("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\nsecret\n", encoding="utf-8")

    receipt_rel = data["evidence_paths"]["manifest"]
    receipt = _manifest_record(eng, data)
    verified = receipt_integrity.verify_runtime_receipt(receipt, eng)
    assert forged.resolve() not in verified.authenticated

    with pytest.raises(ValueError, match="unbound evidence: 'evidence/recon/unproduced.txt'"):
        findings.submit_finding(
            eng,
            title="Cannot cite unproduced file",
            severity="High",
            summary="Manually created file after command finished.",
            receipt_paths=[receipt_rel],
            evidence_paths=["evidence/recon/unproduced.txt"],
        )


def test_failed_to_start_and_background_in_flight_omit_unproduced_warnings(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Warnings appear only once an execution actually completes, not on launch failure or while running."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    # 1) Background command still running -> no premature unproduced warning at launch.
    bg = json.loads(
        service.handle_exec(
            _single_exec_args(
                eng,
                "sleep and exit",
                ["evidence/recon/never_written.txt"],
            ),
            _internal_argv=[sys.executable, "-c", "import time; time.sleep(0.15); print('done')"],
            _internal_background=True,
        )
    )
    assert bg["execution_status"] == "running"
    assert "unproduced_evidence_outputs" not in bg
    assert "evidence_warning" not in bg

    deadline = time.monotonic() + 10
    current = execution.status(str(eng), bg["execution_id"])
    while current.get("status") in {"running", "finalizing"} and time.monotonic() < deadline:
        time.sleep(0.05)
        current = execution.status(str(eng), bg["execution_id"])

    assert current["status"] == "completed"
    final_status = json.loads(
        service.handle_exec_status({"eng_dir": str(eng), "execution_id": bg["execution_id"]})
    )
    assert final_status["unproduced_evidence_outputs"] == ["evidence/recon/never_written.txt"]
    assert "evidence/recon/never_written.txt" in final_status["evidence_warning"]
    assert final_status["warnings"] == [final_status["evidence_warning"]]

    # 2) Failed to start -> no unproduced_evidence_outputs / evidence_warning.
    def fail_start(*_args, **_kwargs):
        raise OSError("launch denied")

    monkeypatch.setattr(subprocess, "Popen", fail_start)
    failed = json.loads(
        service.handle_exec(
            _single_exec_args(
                eng,
                "echo unreachable",
                ["evidence/recon/never_written.txt"],
            ),
            _internal_argv=_stdout_argv("never"),
        )
    )
    assert failed["status"] == "execution_failed"
    assert failed["executed"] is False
    assert "unproduced_evidence_outputs" not in failed
    assert "evidence_warning" not in failed
