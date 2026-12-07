"""Finding updates preserve a validated persistent storage contract."""

import json

import pytest
from pydantic import ValidationError

from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.evidence import findings, receipt_integrity


def test_updates_accumulate_receipts_up_to_the_record_cap(tmp_path, monkeypatch):
    """#285: the stored record carries the same provenance bounds as a submission.

    A finding still accumulates receipts across submissions, but the canonical
    record is capped at eight — a batch that would push it over is rejected
    without disturbing the stored record.
    """
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"f" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    receipts = []
    for index in range(9):
        relative = f"evidence/executions/{index}.json"
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        output = f"evidence/proof-{index}.txt"
        (tmp_path / output).write_text("HTTP/1.1 200 OK\nproof\n", encoding="utf-8")
        receipt = receipt_integrity.seal_execution_receipt(
            {
                "execution_id": str(index),
                "status": "completed",
                "exit_code": 0,
                "declared_evidence_outputs": [output],
            },
            tmp_path,
        )
        path.write_text(json.dumps(receipt), encoding="utf-8")
        receipts.append(relative)

    claim = {"title": "One finding", "severity": "High", "summary": "Verified proof"}
    # Each request carries at most eight receipts; the record accumulates them up
    # to its cap across two submissions.
    for batch in (receipts[:4], receipts[4:8]):
        schemas.SubmitFindingArgsModel(eng_dir=str(tmp_path), receipt_paths=batch, **claim)
        findings.submit_finding(tmp_path, receipt_paths=batch, **claim)
    stored = findings.load_findings(tmp_path)
    assert len(stored) == 1
    assert stored[0]["receipt_paths"] == receipts[:8]
    assert len(stored[0]["execution_ids"]) == 8
    findings.generate_report_md(tmp_path, target="example.test")

    # A further submission that would exceed the record cap is rejected and leaves
    # the stored record untouched.
    path = tmp_path / findings.FINDINGS_PATH
    before = path.read_bytes()
    with pytest.raises(ValidationError):
        findings.submit_finding(tmp_path, receipt_paths=receipts[8:], **claim)
    assert path.read_bytes() == before
    assert len(findings.load_findings(tmp_path)[0]["receipt_paths"]) == 8

    # A single request still cannot carry more than eight receipts.
    with pytest.raises(ValidationError):
        schemas.SubmitFindingArgsModel(eng_dir=str(tmp_path), receipt_paths=receipts, **claim)

    # An invalid claim is rejected before the store is written.
    with pytest.raises(ValidationError):
        findings.submit_finding(
            tmp_path, receipt_paths=receipts[-1:], **{**claim, "severity": "invalid"}
        )
    assert path.read_bytes() == before


def test_existing_over_cap_records_remain_readable_without_truncation(tmp_path):
    legacy = {
        "finding_id": "FIND-001",
        "title": "Existing finding",
        "severity": "High",
        "summary": "Stored by a previous release",
        "receipt_paths": [f"evidence/executions/{index}.json" for index in range(9)],
        "evidence_paths": [f"evidence/{index}.txt" for index in range(17)],
    }
    store = tmp_path / findings.FINDINGS_PATH
    store.parent.mkdir()
    store.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
    before = store.read_bytes()

    (loaded,) = findings.load_findings(tmp_path)
    assert loaded["receipt_paths"] == legacy["receipt_paths"]
    assert loaded["evidence_paths"] == legacy["evidence_paths"]
    report = findings.generate_report_md(tmp_path, target="example.test")
    assert "Existing finding" in report.read_text(encoding="utf-8")
    assert store.read_bytes() == before
