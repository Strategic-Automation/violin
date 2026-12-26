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
