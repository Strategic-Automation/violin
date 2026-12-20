"""Confidence gate tests for negative, inconclusive, and failed scanner results."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.engagement import bootstrap, ptt, state
from plugins.violin_guard.core.engagement.disposition_policy import (
    EXPECTED_METHODOLOGY_GATES,
    disposition_entry_errors,
    evaluate_negative_confidence,
)
from plugins.violin_guard.core.evidence import history
from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler
from tests.guard.receipt_fixture import bind_active_task, record_started_command


def _tool(name: str):
    definition = next(item for item in TOOL_DEFINITIONS if item.name == name)
    return _validated_handler(definition)


def _init_audit_engagement(
    tmp_path: Path,
    *,
    obligations: list[str] | None = None,
    require_methodology_gates: bool = False,
) -> Path:
    eng = tmp_path / "engagement"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    scope_path = eng / "scope" / "scope.yaml"
    scope_data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    scope_data.setdefault("authorisation", {})["confirmed"] = True
    engagement_cfg: dict[str, object] = {
        "audit_mode": True,
        "require_methodology_gates": require_methodology_gates,
    }
    if obligations is not None:
        engagement_cfg["coverage_obligations"] = obligations
    scope_data["engagement"] = engagement_cfg
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    if obligations:
        bootstrap._seed_coverage_matrix(eng, scope_data)
    return eng


def _prepare_review_engagement(tmp_path: Path) -> Path:
    eng = _init_audit_engagement(tmp_path)
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace("| PT-010 | [ ] |", "| PT-010 | [~] |"),
        encoding="utf-8",
    )
    state.record_session_id(eng, "test-session")
    (eng / "state" / ".skill-loaded-test-session").write_text(
        "skill-loaded: pentest\n", encoding="utf-8"
    )
    bind_active_task(eng, "test-session")

    command = "nuclei -u http://10.10.10.10 -jsonl"
    (eng / "evidence" / "executions").mkdir(parents=True, exist_ok=True)
    manifest = eng / "evidence" / "executions" / "batch-command.json"
    stdout = eng / "evidence" / "executions" / "batch-command.stdout.txt"
    stdout.write_text("0 findings\n", encoding="utf-8")
    state.atomic_json(
        manifest,
        {
            "command": command,
            "phase": "RECON",
            "completed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "exit_code": 0,
            "evidence_paths": {
                "manifest": manifest.relative_to(eng).as_posix(),
                "stdout": stdout.relative_to(eng).as_posix(),
            },
        },
    )
    history.append_history(eng, command, "RECON", 0, manifest.relative_to(eng).as_posix())
    record_started_command(eng, command)
    recon_dir = eng / "evidence" / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)
    (recon_dir / "plan.md").write_text("# Recon plan\n", encoding="utf-8")
    (recon_dir / "nmap-ports.txt").write_text("80/tcp open http\n", encoding="utf-8")
    return eng


def test_negative_confidence_schema_exports_and_strict_validation() -> None:
    assert hasattr(schemas, "NegativeConfidenceModel")
    model = schemas.validate_args(
        schemas.NegativeConfidenceModel,
        {
            "target_reached": True,
            "checks_loaded": True,
            "meaningful_observations": True,
        },
    )
    assert model.corroboration == "not-required"
    assert model.broad_automated_scan is False
    assert model.warnings_present is False
    assert model.parser_ok is True
    assert model.timed_out_or_cancelled is False

    with pytest.raises(ValidationError):
        schemas.validate_args(
            schemas.NegativeConfidenceModel,
            {
                "target_reached": True,
                "checks_loaded": True,
                "meaningful_observations": True,
                "extra_field": True,
            },
        )

    disp = schemas.validate_args(
        schemas.DispositionEntryInputModel,
        {
            "key": "get /api/v1/health",
            "status": "tested",
            "evidence_or_reason": "evidence/vuln-research/health.txt",
            "result_disposition": "negative",
            "negative_confidence": {
                "target_reached": True,
                "checks_loaded": True,
                "meaningful_observations": True,
            },
        },
    )
    assert disp.result_disposition == "negative"
    assert disp.negative_confidence is not None

    review = schemas.validate_args(
        schemas.ReviewBatchArgsModel,
        {
            "eng_dir": "/tmp/eng",
            "id": "PT-010",
            "note": "Reviewed scan",
            "result_disposition": "inconclusive",
        },
    )
    assert review.result_disposition == "inconclusive"


def test_meaningful_negative_passes_confidence_gate_and_persists(tmp_path: Path) -> None:
    eng = _init_audit_engagement(tmp_path, obligations=["GET /api/v1/health"])
    dispositions_tool = _tool("violin_record_dispositions")

    neg_conf = {
        "target_reached": True,
        "checks_loaded": True,
        "meaningful_observations": True,
        "corroboration": "not-required",
        "broad_automated_scan": False,
        "warnings_present": False,
        "parser_ok": True,
        "timed_out_or_cancelled": False,
    }
    assert (
        evaluate_negative_confidence(
            "get /api/v1/health",
            result_disposition="negative",
            negative_confidence=schemas.NegativeConfidenceModel(**neg_conf),
        )
        == ()
    )

    resp = json.loads(
        dispositions_tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/v1/health",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/health.txt HTTP 200",
                        "result_disposition": "negative",
                        "negative_confidence": neg_conf,
                    }
                ],
            }
        )
    )
    assert resp["status"] == "ok"

    stored = yaml.safe_load((eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8"))
    cell = stored["coverage"]["get /api/v1/health"]
    assert cell["result_disposition"] == "negative"
    assert cell["negative_confidence"]["target_reached"] is True

    _validate_phase_exit(eng, "PT-030", "[x]")


@pytest.mark.parametrize(
    ("overrides", "expected_fragment"),
    [
        ({"target_reached": False}, "target_reached"),
        ({"checks_loaded": False}, "checks_loaded"),
        ({"meaningful_observations": False}, "meaningful_observations"),
        ({"timed_out_or_cancelled": True}, "timed_out_or_cancelled"),
        ({"parser_ok": False}, "parser_ok"),
        ({"warnings_present": True}, "warnings_present"),
    ],
)
def test_confidence_gate_blocks_unreliable_negative_modes(
    overrides: dict[str, bool], expected_fragment: str
) -> None:
    payload: dict[str, object] = {
        "target_reached": True,
        "checks_loaded": True,
        "meaningful_observations": True,
    }
    payload.update(overrides)
    errors = evaluate_negative_confidence(
        "get /api/v1/login",
        result_disposition="negative",
        negative_confidence=payload,
    )
    assert errors
    assert expected_fragment in errors[0]

    entry_errors = disposition_entry_errors(
        "get /api/v1/login",
        {
            "status": "tested",
            "evidence_or_reason": "evidence/vuln-research/login.txt",
            "result_disposition": "negative",
            "negative_confidence": payload,
        },
    )
    assert entry_errors
    assert expected_fragment in entry_errors[0]


def test_negative_disposition_without_confidence_payload_blocks() -> None:
    errors = evaluate_negative_confidence("get /api/v1/login", result_disposition="negative")
    assert errors
    assert "negative_confidence" in errors[0]


def test_broad_automated_scan_requires_proportionate_corroboration() -> None:
    base = {
        "target_reached": True,
        "checks_loaded": True,
        "meaningful_observations": True,
        "broad_automated_scan": True,
    }
    blocked = evaluate_negative_confidence(
        "api-testing",
        result_disposition="negative",
        negative_confidence={**base, "corroboration": "not-required"},
    )
    assert blocked
    assert "corroboration" in blocked[0]

    blocked_forced = evaluate_negative_confidence(
        "api-testing",
        result_disposition="negative",
        negative_confidence={
            "target_reached": True,
            "checks_loaded": True,
            "meaningful_observations": True,
            "broad_automated_scan": False,
            "corroboration": "not-required",
        },
        require_corroboration=True,
    )
    assert blocked_forced
    assert "corroboration" in blocked_forced[0]

    for method in ("second-technique", "manual-probe", "protocol-validation"):
        assert (
            evaluate_negative_confidence(
                "api-testing",
                result_disposition="negative",
                negative_confidence={**base, "corroboration": method},
            )
            == ()
        )


@pytest.mark.parametrize("bad_disposition", ["inconclusive", "failed"])
def test_inconclusive_and_failed_rejected_at_write_and_close_gate(
    tmp_path: Path, bad_disposition: str
) -> None:
    eng = _init_audit_engagement(
        tmp_path,
        obligations=["GET /api/v1/health"],
        require_methodology_gates=True,
    )
    dispositions_tool = _tool("violin_record_dispositions")
    matrix_path = eng / "state" / "coverage-matrix.yaml"
    before = matrix_path.read_bytes()

    write_resp = json.loads(
        dispositions_tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/v1/health",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/scan.txt",
                        "result_disposition": bad_disposition,
                    }
                ],
            }
        )
    )
    assert write_resp["status"] == "error"
    assert bad_disposition in write_resp["error"]
    assert matrix_path.read_bytes() == before

    # Even if written directly to disk, the close gate rejects coverage and methodology entries.
    matrix_path.write_text(
        yaml.safe_dump(
            {
                "coverage": {
                    "get /api/v1/health": {
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/scan.txt",
                        "result_disposition": bad_disposition,
                    }
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    gates_path = eng / "state" / "methodology-gates.yaml"
    gates_payload = {
        gate: {
            "status": "tested",
            "evidence_or_reason": f"evidence/vuln-research/{gate}.txt",
        }
        for gate in sorted(EXPECTED_METHODOLOGY_GATES)
    }
    gates_payload["api-testing"]["result_disposition"] = bad_disposition
    gates_path.write_text(
        yaml.safe_dump({"gates": gates_payload}, sort_keys=False), encoding="utf-8"
    )

    with pytest.raises(ValueError) as exc:
        _validate_phase_exit(eng, "PT-030", "[x]")
    message = str(exc.value)
    assert bad_disposition in message
    assert "api-testing" in message
    assert "get /api/v1/health" in message


def test_violin_review_batch_blocks_close_on_failed_confidence_but_allows_open_with_recovery(
    tmp_path: Path,
) -> None:
    review_tool = _tool("violin_review_batch")

    # 1) status="[x]" with failed confidence is blocked and keeps pending sync lock active.
    eng_block = _prepare_review_engagement(tmp_path / "blocked_case")
    blocked_resp = json.loads(
        review_tool(
            {
                "eng_dir": str(eng_block),
                "id": "PT-010",
                "status": "[x]",
                "note": "Nuclei produced zero findings",
                "result_disposition": "negative",
                "negative_confidence": {
                    "target_reached": True,
                    "checks_loaded": False,
                    "meaningful_observations": False,
                    "broad_automated_scan": True,
                    "corroboration": "not-required",
                },
            }
        )
    )
    assert blocked_resp["status"] == "blocked"
    assert blocked_resp["released"] is False
    assert "checks_loaded" in blocked_resp["error"]
    assert blocked_resp["recovery_action"]
    assert state.has_pending_sync(eng_block)
    task_after_block = next(
        item for item in ptt.parse_ptt(eng_block / "state" / "ptt.md") if item.id == "PT-010"
    )
    assert task_after_block.status == "[~]"

    # 2) status="[!]" and status="[~]" with inconclusive/failed confidence succeed with recovery_action.
    for open_status in ("[!]", "[~]"):
        eng_open = _prepare_review_engagement(tmp_path / f"open_{open_status.strip('[]')}")
        open_resp = json.loads(
            review_tool(
                {
                    "eng_dir": str(eng_open),
                    "id": "PT-010",
                    "status": open_status,
                    "note": "Scan returned warnings and requires manual follow-up",
                    "result_disposition": "inconclusive",
                    "negative_confidence": {
                        "target_reached": True,
                        "checks_loaded": True,
                        "meaningful_observations": True,
                        "warnings_present": True,
                    },
                }
            )
        )
        assert open_resp["status"] == "ok"
        assert open_resp["task_status"] == open_status
        assert open_resp["released"] is True
        assert open_resp["recovery_action"]
        assert open_resp["confidence_warnings"]
        assert not state.has_pending_sync(eng_open)

        semantic_file = json.loads(
            (eng_open / "state" / "semantic-progress.json").read_text(encoding="utf-8")
        )
        recorded_entry = next(iter(semantic_file["entries"].values()))
        assert recorded_entry["result_disposition"] == "inconclusive"

    # 3) status="[x]" with corroborated clean negative succeeds and records result_disposition.
    eng_clean = _prepare_review_engagement(tmp_path / "clean_negative")
    clean_resp = json.loads(
        review_tool(
            {
                "eng_dir": str(eng_clean),
                "id": "PT-010",
                "status": "[x]",
                "note": "Broad scan negative corroborated with manual probe",
                "result_disposition": "negative",
                "negative_confidence": {
                    "target_reached": True,
                    "checks_loaded": True,
                    "meaningful_observations": True,
                    "broad_automated_scan": True,
                    "corroboration": "manual-probe",
                },
            }
        )
    )
    assert clean_resp["status"] == "ok"
    assert clean_resp["task_status"] == "[x]"
    assert clean_resp["released"] is True
    assert "recovery_action" not in clean_resp
    semantic_clean = json.loads(
        (eng_clean / "state" / "semantic-progress.json").read_text(encoding="utf-8")
    )
    assert next(iter(semantic_clean["entries"].values()))["result_disposition"] == "negative"


def test_positive_finding_and_plain_tested_cells_unaffected(tmp_path: Path) -> None:
    eng = _init_audit_engagement(
        tmp_path / "dispositions",
        obligations=["GET /api/v1/plain", "POST /api/v1/positive"],
    )
    dispositions_tool = _tool("violin_record_dispositions")
    resp = json.loads(
        dispositions_tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/v1/plain",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/plain.txt HTTP 200",
                    },
                    {
                        "key": "post /api/v1/positive",
                        "status": "tested",
                        "evidence_or_reason": "FIND-001 confirmed auth bypass",
                        "result_disposition": "positive",
                    },
                ],
            }
        )
    )
    assert resp["status"] == "ok"
    stored = yaml.safe_load((eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8"))
    assert stored["coverage"]["get /api/v1/plain"] == {
        "status": "tested",
        "evidence_or_reason": "evidence/vuln-research/plain.txt HTTP 200",
    }
    assert stored["coverage"]["post /api/v1/positive"]["result_disposition"] == "positive"
    _validate_phase_exit(eng, "PT-030", "[x]")

    eng_review = _prepare_review_engagement(tmp_path / "review_positive")
    review_tool = _tool("violin_review_batch")
    rev_resp = json.loads(
        review_tool(
            {
                "eng_dir": str(eng_review),
                "id": "PT-010",
                "status": "[x]",
                "note": "Confirmed vulnerability with decisive proof",
                "result_disposition": "positive",
            }
        )
    )
    assert rev_resp["status"] == "ok"
    assert rev_resp["task_status"] == "[x]"
    semantic_pos = json.loads(
        (eng_review / "state" / "semantic-progress.json").read_text(encoding="utf-8")
    )
    assert next(iter(semantic_pos["entries"].values()))["result_disposition"] == "positive"
