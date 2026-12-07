"""Finding updates preserve a validated persistent storage contract."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.evidence import findings, receipt_integrity


@pytest.mark.parametrize(("field", "cap"), [("receipt_paths", 8), ("evidence_paths", 16)])
def test_finding_record_enforces_submission_provenance_caps(field: str, cap: int) -> None:
    record = {
        "finding_id": "FIND-001",
        "title": "Bounded provenance",
        "severity": "High",
        "summary": "Test record",
        "receipt_paths": ["evidence/executions/0.json"],
    }
    paths = [f"evidence/{index}.txt" for index in range(cap)]
    record[field] = paths
    assert len(getattr(schemas.FindingRecordModel.model_validate(record), field)) == cap
    paths.append("evidence/over-cap.txt")
    with pytest.raises(ValidationError, match=field):
        schemas.FindingRecordModel.model_validate(record)


def test_updates_accumulate_receipts_up_to_the_record_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"f" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    receipts: list[str] = []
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
    for batch in (receipts[:4], receipts[4:8]):
        schemas.SubmitFindingArgsModel(eng_dir=str(tmp_path), receipt_paths=batch, **claim)
        findings.submit_finding(tmp_path, receipt_paths=batch, **claim)
    stored = findings.load_findings(tmp_path)
    assert len(stored) == 1
    assert stored[0]["receipt_paths"] == receipts[:8]
    assert len(stored[0]["execution_ids"]) == 8
    findings.generate_report_md(tmp_path, target="example.test")
    with pytest.raises(ValidationError):
        schemas.SubmitFindingArgsModel(eng_dir=str(tmp_path), receipt_paths=receipts, **claim)

    path = tmp_path / findings.FINDINGS_PATH
    before = path.read_bytes()
    with pytest.raises(ValidationError, match="receipt_paths"):
        findings.submit_finding(tmp_path, receipt_paths=receipts[8:], **claim)
    assert path.read_bytes() == before

    # An invalid claim still cannot change the store.
    with pytest.raises(ValidationError):
        findings.submit_finding(
            tmp_path, receipt_paths=receipts[-1:], **{**claim, "severity": "invalid"}
        )
    assert path.read_bytes() == before


def test_existing_over_cap_records_remain_readable_without_truncation(tmp_path: Path) -> None:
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
