"""v4.0 receipt-verification semantics: dual keys, malformed keys, stale evidence.

#286 pins three decisions:
1. a configured Ed25519 signing key is exclusive — an HMAC-only receipt must not
   be accepted by a deployment that also holds the stronger key;
2. a malformed key fails fast at seal time (and at import for environment keys)
   instead of silently sealing unsigned output;
3. evidence authentication is per file, and the stale sealed files are surfaced
   in the finding-verification response rather than hidden.

#279 pins the unsigned-receipt path: with no key available the receipt is
explicitly unsigned and the closeout blocker names both cause and remedy.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.violin_guard.core.evidence import findings, receipt_integrity

HMAC_KEY = b"h" * 32
ED25519_KEY = b"e" * 32


def _record(**overrides: object) -> dict:
    record = {
        "execution_id": "exec",
        "status": "completed",
        "exit_code": 0,
        "evidence_paths": {},
    }
    record.update(overrides)
    return record


def test_dual_key_is_exclusive_and_refuses_hmac_only_receipt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A weaker HMAC-only receipt is refused once an Ed25519 key is configured."""
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", HMAC_KEY)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    hmac_only = receipt_integrity.seal_execution_receipt(_record(), tmp_path)
    assert receipt_integrity.SIGNATURE_FIELD in hmac_only
    assert receipt_integrity.PUBLIC_SIGNATURE_FIELD not in hmac_only
    # With only the HMAC key configured it verifies.
    receipt_integrity.verify_runtime_receipt(hmac_only, tmp_path)

    # Both keys configured: the weaker path is not forwarded, so it is refused.
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", HMAC_KEY)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", ED25519_KEY)
    with pytest.raises(ValueError, match="unsigned or foreign"):
        receipt_integrity.verify_runtime_receipt(hmac_only, tmp_path)


def test_dual_key_seals_with_ed25519_and_authenticates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With both keys configured the strongest (Ed25519) is the only one used."""
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", HMAC_KEY)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", ED25519_KEY)

    record = receipt_integrity.seal_execution_receipt(_record(), tmp_path)

    assert receipt_integrity.PUBLIC_SIGNATURE_FIELD in record
    assert receipt_integrity.SIGNATURE_FIELD not in record
    assert receipt_integrity.verify_runtime_receipt(record, tmp_path).authenticated == ()


def test_seal_rejects_malformed_hmac_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", None)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    with pytest.raises(ValueError, match="at least 32 bytes"):
        receipt_integrity.seal_execution_receipt(_record(), tmp_path, key="not-hex")


def test_seal_rejects_malformed_signing_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", None)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        receipt_integrity.seal_execution_receipt(_record(), tmp_path, signing_key=b"short")


def test_malformed_env_signing_key_fails_fast_on_import(tmp_path: Path) -> None:
    """A misconfigured environment key is caught at import, not at verification."""
    repo_root = Path(__file__).resolve().parents[3]
    env = {key: value for key, value in os.environ.items() if key != "VIOLIN_RECEIPT_KEY"}
    env["VIOLIN_RECEIPT_SIGNING_KEY"] = "not-hex"
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import plugins.violin_guard.core.evidence.receipt_integrity",
        ],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
    )
    assert completed.returncode != 0
    assert "exactly 32 bytes" in completed.stderr


def test_absent_key_seals_unsigned_receipt_with_cause_and_remedy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """#279: no key -> explicit unsigned receipt and an actionable blocker."""
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", None)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    record = receipt_integrity.seal_execution_receipt(_record(), tmp_path)
    assert receipt_integrity.SIGNATURE_FIELD not in record
    assert receipt_integrity.PUBLIC_SIGNATURE_FIELD not in record
    assert receipt_integrity.DIGESTS_FIELD not in record

    diagnostic = receipt_integrity.receipt_signing_diagnostic()
    assert diagnostic is not None
    assert "no receipt-signing key is configured" in diagnostic
    assert "receipt-signing-key" in diagnostic
    assert "VIOLIN_RECEIPT_SIGNING_KEY" in diagnostic

    with pytest.raises(ValueError) as excinfo:
        receipt_integrity.verify_runtime_receipt(record, tmp_path)
    message = str(excinfo.value)
    assert "no receipt-signing key is configured" in message
    assert "VIOLIN_RECEIPT_SIGNING_KEY" in message


def test_diagnostic_is_none_when_signing_material_is_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", HMAC_KEY)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    assert receipt_integrity.receipt_signing_diagnostic() is None


def test_submit_finding_surfaces_stale_sealed_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Stale sealed files are named in the finding-verification result."""
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", HMAC_KEY)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    first = tmp_path / "evidence" / "recon" / "first.txt"
    second = tmp_path / "evidence" / "recon" / "second.txt"
    first.parent.mkdir(parents=True)
    first.write_text("first\n", encoding="utf-8")
    second.write_text("second\n", encoding="utf-8")
    receipt = receipt_integrity.seal_execution_receipt(
        {
            "execution_id": "stale-surface",
            "status": "completed",
            "exit_code": 0,
            "declared_evidence_outputs": [
                "evidence/recon/first.txt",
                "evidence/recon/second.txt",
            ],
        },
        tmp_path,
    )
    receipt_path = tmp_path / "evidence" / "executions" / "stale-surface.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    second.write_text("rewritten\n", encoding="utf-8")

    result = findings.submit_finding(
        tmp_path,
        title="Rests on the intact sibling",
        severity="High",
        summary="Validated against the file the receipt still authenticates.",
        receipt_paths=["evidence/executions/stale-surface.json"],
        evidence_paths=["evidence/recon/first.txt"],
    )
    assert result["stale_evidence"] == ["evidence/recon/second.txt"]


def test_submit_finding_handler_reports_stale_evidence_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from plugins.violin_guard.handlers import finding_handlers

    monkeypatch.setattr(
        finding_handlers.findings,
        "submit_finding",
        lambda *args, **kwargs: {
            "finding_id": "FIND-009",
            "status": "validated",
            "duplicate": False,
            "receipt_validation": "verified",
            "stale_evidence": ["evidence/recon/second.txt"],
            "warnings": [],
        },
    )

    response = json.loads(
        finding_handlers.handle_submit_finding(
            {
                "eng_dir": "/engagement",
                "title": "Example finding",
                "severity": "Low",
                "summary": "Stored with an authenticated receipt.",
                "receipt_paths": ["evidence/executions/example.json"],
            }
        )
    )

    assert response["stale_evidence"] == ["evidence/recon/second.txt"]
    assert response["stale_evidence_count"] == 1


def test_generate_closeout_surfaces_stale_sealed_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed = b"\x23" * 32
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", None)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", seed)

    first = tmp_path / "evidence" / "recon" / "first.txt"
    second = tmp_path / "evidence" / "recon" / "second.txt"
    first.parent.mkdir(parents=True, exist_ok=True)
    first.write_text("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nok\n", encoding="utf-8")
    second.write_text("original\n", encoding="utf-8")

    receipt = receipt_integrity.seal_execution_receipt(
        {
            "execution_id": "exec-closeout-stale",
            "status": "completed",
            "exit_code": 0,
            "declared_evidence_outputs": [
                "evidence/recon/first.txt",
                "evidence/recon/second.txt",
            ],
        },
        tmp_path,
    )
    receipt_path = tmp_path / "evidence" / "executions" / "closeout-stale.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    findings.submit_finding(
        tmp_path,
        title="Rests on intact sibling",
        severity="High",
        summary="Validated against intact evidence.",
        receipt_paths=["evidence/executions/closeout-stale.json"],
        evidence_paths=["evidence/recon/first.txt"],
    )
    second.write_text("tampered\n", encoding="utf-8")

    closeout = findings.generate_closeout(tmp_path, target="example.test", force=True)
    assert closeout.exit_code() == 0
    assert any(
        "stale_evidence_count=1" in item and "evidence/recon/second.txt" in item
        for item in closeout.infos
    )
