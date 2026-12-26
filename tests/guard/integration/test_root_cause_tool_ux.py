"""Regression tests for the 5 structural tool-UX root-cause fixes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import bootstrap, dispositions, hypotheses, ptt
from plugins.violin_guard.core.evidence import findings
from plugins.violin_guard.core.schema_tasks import RecordPttArgsModel
from plugins.violin_guard.handlers import hypothesis_handlers, ptt_handlers, ptt_review


def test_close_readiness_reports_recon_and_vuln_research_gaps(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    recon_ready = ptt_review._build_close_readiness(str(eng), "RECON")
    assert recon_ready is not None and recon_ready["ready_to_close"] is False
    assert recon_ready["missing_recon"]

    recon_dir = eng / "evidence" / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)
    (recon_dir / "openapi.json").write_text(
        json.dumps({"paths": {"/api/v1/admin/users": {"get": {}}}}), encoding="utf-8"
    )
    vr_ready = ptt_review._build_close_readiness(str(eng), "VULN_RESEARCH")
    assert vr_ready is not None and vr_ready["ready_to_close"] is False
    assert vr_ready["untested_api_families"][0]["family"] == "admin"


def test_dispositions_error_includes_negative_confidence_template(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    with pytest.raises(ValueError, match="target_reached") as exc_info:
        dispositions.record_dispositions(
            eng,
            document="methodology",
            entries=[
                {
                    "key": "authorization",
                    "status": "tested",
                    "result_disposition": "negative",
                    "evidence_or_reason": "evidence/recon/auth.txt",
                }
            ],
        )
    message = str(exc_info.value)
    assert "checks_loaded" in message
    assert "meaningful_observations" in message
    assert "negative_evidence" not in message


def test_record_ptt_skill_optional_and_hypothesis_echoes_routed_skill(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    model = RecordPttArgsModel(
        eng_dir=str(eng),
        id="PT-102",
        status="[~]",
        note="start research",
        technique="idor",
        hypothesis_id="H-001",
    )
    assert model.skill == ""
    hres = json.loads(
        hypothesis_handlers.handle_record_hypothesis(
            {
                "eng_dir": str(eng),
                "id": "H-001",
                "title": "JWT alg none bypass",
                "status": "Candidate",
                "vuln_class": "jwt",
                "evidence": "evidence/recon/jwt.txt",
                "cheapest_test": "probe alg=none",
            }
        )
    )
    assert hres["status"] == "ok" and hres["routed_skill"] == "identity-auth"

    (eng / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-102 | [ ] | JWT test | identity-auth | q |\n",
        encoding="utf-8",
    )
    doc = ptt.parse_ptt(eng / "state" / "ptt.md")
    _task, _note, skill, _tech, phase, _hid, _vc, _cs = ptt_handlers._validate_record_ptt_inputs(
        model.model_dump(), doc, None
    )
    assert phase.value == "VULN_RESEARCH" and skill == "identity-auth"


def test_missing_hypothesis_id_lists_existing_and_allows_folding_same_phase_queued(
    tmp_path: Path,
) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    hypotheses.update_hypothesis(
        eng / "hypotheses.md",
        id="H-007",
        title="Sample",
        status="Candidate",
        vuln_class="sqli",
        evidence="evidence/recon/a.txt",
        cheapest_test="quote probe",
    )
    (eng / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-102 | [~] | Active | web-app | active |\n"
        "| PT-103 | [ ] | Sub | web-app | queued |\n",
        encoding="utf-8",
    )
    doc = ptt.parse_ptt(eng / "state" / "ptt.md")
    # A single open hypothesis is not a decision point: bind it instead of refusing.
    bound = ptt_handlers._validate_record_ptt_inputs(
        {
            "eng_dir": str(eng),
            "id": "PT-102",
            "status": "[~]",
            "note": "update",
            "technique": "sqli",
        },
        doc,
        None,
    )
    assert isinstance(bound, tuple) and bound
    # Ambiguity still refuses, and names the candidates to choose between.
    hypotheses.update_hypothesis(
        eng / "hypotheses.md",
        id="H-008",
        title="Second",
        status="Candidate",
        vuln_class="xss",
        evidence="evidence/recon/b.txt",
        cheapest_test="marker probe",
    )
    with pytest.raises(ValueError, match="H-007"):
        ptt_handlers._validate_record_ptt_inputs(
            {
                "eng_dir": str(eng),
                "id": "PT-102",
                "status": "[~]",
                "note": "update",
                "technique": "sqli",
            },
            doc,
            None,
        )
    folded = ptt_handlers._apply_ptt_task_transition(
        str(eng),
        doc,
        "PT-103",
        "[x]",
        "folded into PT-102",
        {},
        "Sub",
        "VULN_RESEARCH",
    )
    assert folded["task_closed"] is True


def test_bundling_warnings_keeps_multi_flaw_checks_and_allows_singular_titles() -> None:
    assert findings.bundling_warnings("Unsanitized search query parameter allows SQLi") == []
    assert findings.bundling_warnings("Missing auth on /api/v1/a and /api/v1/b")
    assert findings.bundling_warnings("GET / POST bypass on /api/v1/orders/")
