"""Regression tests for PTT close readiness alignment, OpenAPI split, and locking."""

from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path

import pytest

from plugins.violin_guard import orchestrator
from plugins.violin_guard.core.engagement import bootstrap, hypotheses, ptt
from plugins.violin_guard.core.evidence import finding_reports, history
from plugins.violin_guard.handlers import ptt_gates, ptt_review


def _init_vuln_research_engagement(tmp_path: Path) -> Path:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    (eng / "state" / "ptt.md").write_text(
        "# Pentesting Task Tree\n\n"
        "## Phase: TESTING\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-102 | [~] | Research | active |\n",
        encoding="utf-8",
    )
    return eng


def test_history_concurrent_append_and_load_never_deadlocks(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0

    def writer(idx: int) -> None:
        history.append_history(
            eng,
            command=f"echo probe-{idx}",
            phase="RECON",
            exit_code=0,
            execution_id=f"exec-{idx}",
        )
        # Idempotent duplicate append must not deadlock or duplicate.
        history.append_history(
            eng,
            command=f"echo probe-{idx}",
            phase="RECON",
            exit_code=0,
            execution_id=f"exec-{idx}",
        )

    def reader() -> int:
        total = 0
        for _ in range(10):
            total = len(history.load_history(eng))
        return total

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(writer, idx) for idx in range(20)]
        readers = [pool.submit(reader) for _ in range(3)]
        for fut in futs + readers:
            fut.result(timeout=10)

    entries = history.load_history(eng)
    assert len(entries) == 20
    assert {item.execution_id for item in entries} == {f"exec-{idx}" for idx in range(20)}


def test_close_readiness_agrees_with_phase_exit_on_researched_likely(
    tmp_path: Path,
) -> None:
    eng = _init_vuln_research_engagement(tmp_path)
    hyp_path = eng / "hypotheses.md"
    hypotheses.update_hypothesis(
        hyp_path,
        id="H-002",
        title="Researched likely finding",
        status="Likely",
        vuln_class="auth",
        evidence="evidence/recon/b.txt",
        cheapest_test="replay token",
        cve_research="checked CVEs",
        exploit_research="checked public exploits",
    )

    # Authoritative gate accepts researched Likely.
    ptt_gates._validate_phase_exit(eng, "PT-102", "[x]")
    vr_ready = ptt_review._build_close_readiness(str(eng), "TESTING")
    assert vr_ready is not None
    assert vr_ready["phase"] == "TESTING"
    assert vr_ready["unresolved_hypotheses"] == []
    assert vr_ready["ready_to_close"] is True

    # An unresearched Likely hypothesis must be flagged by both gate and readiness.
    hypotheses.update_hypothesis(
        hyp_path,
        id="H-003",
        title="Unresearched likely finding",
        status="Likely",
        vuln_class="ssrf",
        evidence="evidence/recon/c.txt",
        cheapest_test="metadata probe",
    )
    errors = ptt_gates.pending_close_errors(eng, "PT-102")
    assert errors and "H-003" in errors[0]
    vr_unready = ptt_review._build_close_readiness(str(eng), "TESTING")
    assert vr_unready is not None
    assert vr_unready["unresolved_hypotheses"] == ["H-003"]
    assert vr_unready["ready_to_close"] is False


def test_finding_reports_overwrite_atomically_with_force(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    records = [
        {
            "finding_id": "F-001",
            "title": "Demo finding",
            "severity": "High",
            "summary": "Confirmed issue.",
            "receipt_paths": ["evidence/executions/r1.json"],
            "evidence_paths": ["evidence/testing/r1.txt"],
        }
    ]
    yaml_path = finding_reports.generate_findings_yaml(eng, records)
    md_path = finding_reports.generate_report_md(eng, records, target="example.test")
    assert yaml_path.is_file() and "F-001" in yaml_path.read_text(encoding="utf-8")
    assert md_path.is_file() and "F-001" in md_path.read_text(encoding="utf-8")

    updated = [{**records[0], "title": "Updated demo finding"}]
    finding_reports.generate_findings_yaml(eng, updated, force=True)
    finding_reports.generate_report_md(eng, updated, target="example.test", force=True)
    assert "Updated demo finding" in yaml_path.read_text(encoding="utf-8")
    assert "Updated demo finding" in md_path.read_text(encoding="utf-8")


def test_orchestrator_facade_exposes_openapi_inventory_helpers(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    recon = eng / "evidence" / "recon"
    recon.mkdir(parents=True)
    (recon / "openapi.json").write_text(
        json.dumps({"paths": {"/api/v1/users": {"get": {}}}}),
        encoding="utf-8",
    )
    assert hasattr(orchestrator, "discover_schema_families")
    assert hasattr(orchestrator, "schema_family_lanes")
    assert hasattr(orchestrator, "route_skill_for_family")
    assert orchestrator._infer_http_method("curl -X POST https://t/api") == "post"
    assert orchestrator.discover_schema_families(eng)[0]["family"] == "users"


def test_ptt_concurrent_create_and_update_preserve_all_tasks(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    ptt_path = eng / "state" / "ptt.md"

    def create_one(idx: int) -> None:
        ptt.create_task(ptt_path, f"PT-{200 + idx}", f"Task {idx}", "RECON", f"note-{idx}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(create_one, idx) for idx in range(12)]
        for fut in futs:
            fut.result(timeout=10)

    ids = {task.id for task in ptt.parse_ptt(ptt_path)}
    for idx in range(12):
        assert f"PT-{200 + idx}" in ids


def test_ptt_gates_handles_corrupt_yaml_coverage_and_methodology_gates(tmp_path: Path) -> None:
    (tmp_path / "scope").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "scope" / "scope.yaml").write_text(
        "engagement:\n"
        "  audit_mode: true\n"
        "  require_methodology_gates: true\n"
        "authorized_parties: [owner]\n"
        "authorisation: {confirmed: true}\n"
        "rules_of_engagement: {allowed_actions: [testing]}\n"
        "targets: {domains: [target.example]}\n",
        encoding="utf-8",
    )
    (tmp_path / "state" / "coverage-matrix.yaml").write_text(":\n  - [unclosed\n", encoding="utf-8")
    (tmp_path / "state" / "methodology-gates.yaml").write_text(":\n  - [bad\n", encoding="utf-8")
    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-200 | [~] | Testing | active |\n",
        encoding="utf-8",
    )
    (tmp_path / "hypotheses.md").write_text("# Hypotheses\n", encoding="utf-8")

    with pytest.raises(ValueError, match="invalid state/coverage-matrix.yaml") as exc_info:
        ptt_gates._validate_phase_exit(tmp_path, "PT-200", "[x]")
    assert "invalid state/methodology-gates.yaml" in str(exc_info.value)
