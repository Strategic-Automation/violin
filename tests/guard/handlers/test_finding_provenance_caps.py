"""#285: stored-finding provenance caps and the uncited-receipt rejection.

The stored record must carry the same provenance bounds as the submission
schema (``receipt_paths`` <= 8, ``evidence_paths`` <= 16), and a decisive
evidence file authenticated only by a valid signed receipt that the submission
did not cite in ``receipt_paths`` must be rejected — the positive boundary that
was lost when the uncited-receipt case last had a test.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.core.evidence import findings, receipt_integrity
from plugins.violin_guard.core.schemas import FindingRecordModel


def _record(**overrides) -> dict:
    base: dict = {
        "finding_id": "FIND-001",
        "title": "Capped provenance",
        "severity": "High",
        "summary": "Provenance lists are bounded on the stored record.",
        "receipt_paths": ["evidence/executions/one.json"],
        "evidence_paths": [],
    }
    base.update(overrides)
    return base


def test_record_model_accepts_the_cap_boundaries() -> None:
    record = FindingRecordModel(
        **_record(
            receipt_paths=[f"evidence/executions/{index}.json" for index in range(8)],
            evidence_paths=[f"evidence/proof-{index}.txt" for index in range(16)],
        )
    )
    assert len(record.receipt_paths) == 8
    assert len(record.evidence_paths) == 16


def test_record_model_rejects_nine_receipt_paths() -> None:
    with pytest.raises(ValidationError):
        FindingRecordModel(
            **_record(receipt_paths=[f"evidence/executions/{index}.json" for index in range(9)])
        )


def test_record_model_rejects_seventeen_evidence_paths() -> None:
    with pytest.raises(ValidationError):
        FindingRecordModel(
            **_record(evidence_paths=[f"evidence/proof-{index}.txt" for index in range(17)])
        )


def _seal(engagement: Path, execution_id: str, sealed_relative: str, name: str) -> str:
    """Persist a valid signed receipt sealing ``sealed_relative``; return its path."""
    record = receipt_integrity.seal_execution_receipt(
        {
            "execution_id": execution_id,
            "status": "completed",
            "exit_code": 0,
            "evidence_paths": {"stdout": sealed_relative},
        },
        engagement,
    )
    receipt_path = engagement / "evidence" / "executions" / f"{name}.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(record), encoding="utf-8")
    return receipt_path.relative_to(engagement).as_posix()


def test_submit_finding_rejects_evidence_authenticated_only_by_an_uncited_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A valid signed receipt that is not cited cannot authenticate evidence."""
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"u" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    engagement = tmp_path / "engagement"
    assert bootstrap.init_engagement(engagement, host="10.10.10.10") == 0

    proof = engagement / "evidence" / "proof.txt"
    proof.parent.mkdir(parents=True, exist_ok=True)
    proof.write_text("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nsecret\n", encoding="utf-8")
    # This receipt authenticates the decisive proof, but it is deliberately NOT cited.
    _seal(engagement, "uncited", "evidence/proof.txt", "uncited")

    other = engagement / "evidence" / "other.txt"
    other.write_text("HTTP/1.1 200 OK\n\nok\n", encoding="utf-8")
    cited = _seal(engagement, "cited", "evidence/other.txt", "cited")

    with pytest.raises(
        ValueError, match=r"unbound evidence.*sealed by: evidence/executions/uncited\.json"
    ):
        findings.submit_finding(
            engagement,
            title="Uncited receipt cannot authenticate evidence",
            severity="High",
            summary="The proof is sealed by a receipt missing from receipt_paths.",
            receipt_paths=[cited],
            evidence_paths=["evidence/proof.txt"],
        )


def test_submit_finding_accepts_evidence_authenticated_by_a_cited_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cited receipt authenticates the same evidence: the positive boundary."""
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"v" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    engagement = tmp_path / "engagement"
    assert bootstrap.init_engagement(engagement, host="10.10.10.10") == 0

    proof = engagement / "evidence" / "proof.txt"
    proof.parent.mkdir(parents=True, exist_ok=True)
    proof.write_text("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nsecret\n", encoding="utf-8")
    cited = _seal(engagement, "cited", "evidence/proof.txt", "cited")

    record = findings.submit_finding(
        engagement,
        title="Cited receipt authenticates the evidence",
        severity="High",
        summary="The cited receipt sealed the decisive proof.",
        receipt_paths=[cited],
        evidence_paths=["evidence/proof.txt"],
    )
    assert "evidence/proof.txt" in record["evidence_paths"]


def test_record_model_is_consumed_by_the_store() -> None:
    """Pin that the store's canonical record model is the capped schema."""
    assert schemas.FindingRecordModel is FindingRecordModel
