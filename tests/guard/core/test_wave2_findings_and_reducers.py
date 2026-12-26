"""Wave 2 regression tests for findings verification, supersedes conflicts, and reducer bounds."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard.core.evidence import findings, receipt_integrity, reducers


def _seal_receipt(tmp_path: Path, name: str, content: str) -> str:
    ev = tmp_path / "evidence" / "recon" / f"{name}.txt"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text(content, encoding="utf-8")
    receipt = receipt_integrity.seal_execution_receipt(
        {
            "execution_id": f"exec-{name}",
            "status": "completed",
            "exit_code": 0,
            "declared_evidence_outputs": [f"evidence/recon/{name}.txt"],
        },
        tmp_path,
    )
    rp = tmp_path / "evidence" / "executions" / f"{name}.json"
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(receipt), encoding="utf-8")
    return f"evidence/executions/{name}.json"


def test_supersedes_rejects_duplicate_conflict_with_other_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    r1 = _seal_receipt(tmp_path, "r1", "HTTP/1.1 200 OK\nContent-Type: text/plain\n\none\n")
    r2 = _seal_receipt(tmp_path, "r2", "HTTP/1.1 200 OK\nContent-Type: text/plain\n\ntwo\n")
    f1 = findings.submit_finding(
        tmp_path,
        title="SQL injection on login",
        severity="High",
        summary="First finding summary.",
        receipt_paths=[r1],
    )
    findings.submit_finding(
        tmp_path,
        title="Stored XSS on profile",
        severity="Medium",
        summary="Second finding summary.",
        receipt_paths=[r2],
    )
    with pytest.raises(ValueError, match="conflicts with existing finding"):
        findings.submit_finding(
            tmp_path,
            title="Stored XSS on profile",
            severity="High",
            summary="Attempted overwrite of FIND-001 into FIND-002's title.",
            receipt_paths=[r1],
            supersedes=f1["finding_id"],
        )


def test_generate_closeout_rejects_tampered_receipt_before_writing_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    r1 = _seal_receipt(tmp_path, "r1", "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nok\n")
    findings.submit_finding(
        tmp_path,
        title="Missing security header",
        severity="Low",
        summary="Verified response lacks header.",
        receipt_paths=[r1],
    )
    # Tamper with the receipt itself (signature no longer valid).
    receipt_file = tmp_path / r1
    tampered = json.loads(receipt_file.read_text(encoding="utf-8"))
    tampered["status"] = "cancelled"
    receipt_file.write_text(json.dumps(tampered), encoding="utf-8")

    result = findings.generate_closeout(tmp_path, target="example.test")
    assert result.exit_code() == 1
    assert not (tmp_path / "evidence" / "reporting" / "findings.yaml").exists()
    assert not (tmp_path / "reporting" / "report.md").exists()


def test_ffuf_null_content_type_becomes_empty_string(tmp_path: Path) -> None:
    raw = json.dumps(
        {
            "results": [
                {"url": "https://target.example/a", "status": 200, "content-type": None},
            ]
        }
    )
    path = tmp_path / "ffuf.json"
    path.write_text(raw, encoding="utf-8")
    reduced = reducers.reduce_evidence(tool="ffuf", fmt="json", path=path)
    assert reduced["status"] == "ok"
    assert reduced["items"][0]["content-type"] == ""
    assert "None" not in reduced["counts"]["by_content_type"]


def test_reducer_truncates_escaped_strings_and_counts_within_max_bytes() -> None:
    payload = {
        "status": "ok",
        "counts": {
            "by_template": {f"tpl-{i}": i for i in range(100)},
        },
        "items": [],
        "summary": 'quote " and newline \n ' * 80,
        "reducer_error": 'boom\n\t" ' * 80,
    }
    max_bytes = 350
    bounded = reducers._enforce_max_bytes(payload, max_bytes)
    assert bounded["counts"]["counts_truncated"] is True
    assert reducers._encoded_size(bounded) <= max_bytes


def test_retract_finding_preserves_audit_trail_and_excludes_from_active_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from plugins.violin_guard.core.schema_findings import SubmitFindingArgsModel
    from plugins.violin_guard.handlers import finding_handlers

    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    r1 = _seal_receipt(tmp_path, "r1", "HTTP/1.1 200 OK\nContent-Type: text/plain\n\none\n")
    r2 = _seal_receipt(tmp_path, "r2", "HTTP/1.1 200 OK\nContent-Type: text/plain\n\ntwo\n")

    # Model rejects retraction without supersedes.
    with pytest.raises(ValueError, match="supersedes"):
        SubmitFindingArgsModel(
            eng_dir=str(tmp_path),
            title="Invalid retraction",
            severity="Info",
            summary="Missing supersedes.",
            receipt_paths=[r1],
            status="retracted",
        )

    f1 = findings.submit_finding(
        tmp_path,
        title="Admin endpoint exposed",
        severity="High",
        summary="Initial finding.",
        receipt_paths=[r1],
    )
    assert f1["finding_id"] == "FIND-001"

    # Retract via handler.
    resp = json.loads(
        finding_handlers.handle_submit_finding(
            {
                "eng_dir": str(tmp_path),
                "title": "Retracted: test account had been escalated to admin",
                "severity": "Info",
                "summary": "Re-tested with fresh low-privilege account; endpoint returned 403.",
                "receipt_paths": [r2],
                "supersedes": "FIND-001",
                "status": "retracted",
            }
        )
    )
    assert resp["status"] == "ok"
    assert resp["finding_id"] == "FIND-001"

    # Default load excludes retracted; audit load retains it.
    assert findings.load_findings(tmp_path) == []
    all_records = findings.load_findings(tmp_path, include_retracted=True)
    assert len(all_records) == 1 and all_records[0]["status"] == "retracted"

    # Double retraction fails closed.
    with pytest.raises(ValueError, match="already retracted"):
        findings.submit_finding(
            tmp_path,
            title="Already retracted",
            severity="Info",
            summary="Retry.",
            receipt_paths=[r2],
            supersedes="FIND-001",
            status="retracted",
        )

    # Next finding never reuses FIND-001, and reports exclude the retracted record.
    f2 = findings.submit_finding(
        tmp_path,
        title="Reflected XSS on search",
        severity="Medium",
        summary="Confirmed active finding.",
        receipt_paths=[r2],
    )
    assert f2["finding_id"] == "FIND-002"
    report_text = findings.generate_report_md(tmp_path, target="example.test").read_text(
        encoding="utf-8"
    )
    assert "FIND-002: Reflected XSS on search" in report_text
    assert "FIND-001" not in report_text
    yaml_text = findings.generate_findings_yaml(tmp_path).read_text(encoding="utf-8")
    assert "FIND-002" in yaml_text
    assert "FIND-001" not in yaml_text


def test_unbound_evidence_error_names_receipt_paths_action(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    r1 = _seal_receipt(tmp_path, "r1", "HTTP/1.1 200 OK\nContent-Type: text/plain\n\none\n")
    r2 = _seal_receipt(tmp_path, "r2", "HTTP/1.1 200 OK\nContent-Type: text/plain\n\ntwo\n")
    _ = r2
    with pytest.raises(
        ValueError,
        match=r"\(sealed by: evidence/executions/r2\.json — add the sealing receipt path to receipt_paths\)",
    ):
        findings.submit_finding(
            tmp_path,
            title="Missing receipt link",
            severity="Low",
            summary="Cites r1 receipt with r2 evidence.",
            receipt_paths=[r1],
            evidence_paths=["evidence/recon/r2.txt"],
        )
