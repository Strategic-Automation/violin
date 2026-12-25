"""Regression tests for the 5 benchmark Run A UX fixes and PTT-based recon planning."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import bootstrap, dispositions, state
from plugins.violin_guard.handlers import exec_handlers, ptt_gates
from plugins.violin_guard.handlers.target_handlers import handle_status


def _write_receipt(eng: Path, name: str, body: bytes) -> str:
    from plugins.violin_guard.core.evidence import receipt_integrity

    rel = f"evidence/executions/{name}.json"
    out_rel = f"evidence/{name}.txt"
    out_path = eng / out_rel
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(body)
    path = eng / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    rec = receipt_integrity.seal_execution_receipt(
        {
            "execution_id": name,
            "status": "completed",
            "command": f"curl -i https://example.test/{name}",
            "phase": "VULN_RESEARCH",
            "executed": True,
            "exit_code": 0,
            "declared_evidence_outputs": [out_rel],
            "evidence_paths": {"manifest": rel, "stdout": None, "stderr": None},
        },
        eng,
    )
    path.write_text(json.dumps(rec), encoding="utf-8")
    return rel


def test_recon_plan_satisfied_by_ptt_tasks_and_surfaced_in_status(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "scope" / "scope.yaml").write_text(
        "targets:\n  urls:\n    - https://example.test\n"
        "engagement:\n  assessment_depth: standard\n",
        encoding="utf-8",
    )
    (eng / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-101 | [~] | Recon seed | pentest | x |\n",
        encoding="utf-8",
    )
    status = json.loads(handle_status({"eng_dir": str(eng)}))
    assert any("recon plan in PTT" in item for item in status["recon_checklist_missing"])

    (eng / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-101 | [~] | DNS and host attribution | pentest | x |\n"
        "| PT-102 | [ ] | Port and TLS scan | pentest | x |\n",
        encoding="utf-8",
    )
    missing = ptt_gates.recon_exit_missing(eng, force=True)
    assert not any("recon plan in PTT" in item for item in missing)


def test_burst_syntax_error_preparsed_before_reserving_credit(tmp_path: Path, monkeypatch) -> None:
    if not shutil.which("bash"):
        pytest.skip("bash not available")
    from plugins.violin_guard.gates.command import CheckResult

    reserved = []
    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda _args: CheckResult())
    monkeypatch.setattr(
        exec_handlers.state, "reserve_sync_credit", lambda *a, **kw: reserved.append(a)
    )
    resp = json.loads(
        exec_handlers.handle_exec_burst(
            {
                "eng_dir": str(tmp_path),
                "phase": "recon",
                "commands": ["echo ok", "{ echo missing-brace"],
            }
        )
    )
    assert resp["status"] == "denied"
    assert resp["results"][0]["status"] == "syntax_error"
    assert resp["results"][0]["index"] == 2
    assert reserved == []


def test_stdout_only_evidence_output_warning() -> None:
    warns = exec_handlers._stdout_only_output_warnings(
        "curl -sS https://example.test/robots.txt",
        ["evidence/recon/robots.txt"],
    )
    assert warns == []
    warns = exec_handlers._stdout_only_output_warnings(
        "curl -sS https://example.test/robots.txt",
        ["evidence/recon/metafiles.txt"],
    )
    assert len(warns) == 1 and "metafiles.txt" in warns[0]


def test_record_dispositions_allow_partial_persists_valid_entries(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    ev = eng / "evidence" / "recon" / "h.txt"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text("HTTP/1.1 200 OK\n", encoding="utf-8")
    rejected: list[dict] = []
    updated = dispositions.record_dispositions(
        eng,
        document="methodology",
        entries=[
            {
                "key": "information-gathering",
                "status": "tested",
                "evidence_or_reason": "evidence/recon/h.txt checked headers",
            },
            {
                "key": "error-handling",
                "status": "negative",
                "evidence_or_reason": "evidence/recon/h.txt missing confidence",
            },
        ],
        allow_partial=True,
        rejected_out=rejected,
    )
    assert [u["key"] for u in updated] == ["information-gathering"]
    assert [r["key"] for r in rejected] == ["error-handling"]


def test_submit_finding_supersedes_replaces_legacy_record(tmp_path: Path, monkeypatch) -> None:
    from plugins.violin_guard.core.evidence import findings, receipt_integrity

    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"f" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)
    eng = tmp_path / "eng"
    state.ensure_dir(eng / "evidence")
    r1 = _write_receipt(eng, "r1", b"HTTP/1.1 200 OK\n\nold\n")
    r2 = _write_receipt(eng, "r2", b"HTTP/1.1 200 OK\n\nnew\n")
    with pytest.raises(ValueError, match="Bundled finding rejected"):
        findings.submit_finding(
            eng,
            title="SQL injection in GET /api/v1/items (color & sort params)",
            severity="Critical",
            summary="Bundled legacy finding.",
            receipt_paths=[r1],
        )
    # Seed a pre-existing legacy bundled record directly, then supersede it atomically.
    legacy = {
        "schema_version": 1,
        "finding_id": "FIND-001",
        "title": "SQL injection in GET /api/v1/items (color & sort params)",
        "severity": "Critical",
        "summary": "Bundled legacy finding.",
        "status": "validated",
        "receipt_paths": [r1],
        "evidence_paths": [],
        "execution_ids": ["r1"],
        "created_at": "2026-12-20T00:00:00+00:00",
        "engagement_id": eng.name,
        "fingerprint": "",
    }
    (eng / "evidence" / "findings.jsonl").write_text(json.dumps(legacy) + "\n", encoding="utf-8")
    second = findings.submit_finding(
        eng,
        title="SQL injection in GET /api/v1/items (sort parameter)",
        severity="Critical",
        summary="Atomic replacement finding.",
        receipt_paths=[r2],
        supersedes="FIND-001",
    )
    assert second["finding_id"] == "FIND-001"
    assert second["match_basis"] == "supersedes"
    assert second["receipt_paths"] == [r2]
    assert len(findings.load_findings(eng)) == 1


def test_registry_invalid_arguments_includes_readable_error_summary() -> None:
    from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler

    defn = next(t for t in TOOL_DEFINITIONS if t.name == "violin_record_ptt")
    resp = json.loads(_validated_handler(defn)({"bogus": 1}))
    assert resp["status"] == "invalid_arguments"
    assert (
        isinstance(resp["error"], str) and "bogus" in resp["error"] or "required" in resp["error"]
    )


def test_deferred_candidate_hypothesis_does_not_deadlock_vuln_research_close(
    tmp_path: Path,
) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-102 | [~] | Research | pentest | x |\n",
        encoding="utf-8",
    )
    (eng / "hypotheses.md").write_text(
        "## Active Theories\n\n### H-005: Stored XSS\n- **Status:** Candidate\n"
        "- **Cheapest test:** Load rendered DOM\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="H-005"):
        ptt_gates._validate_phase_exit(eng, "PT-102", "[x]")

    (eng / "state" / "deferred.json").write_text(
        json.dumps(
            {
                "version": 1,
                "deferred": [
                    {
                        "id": "DEF-001",
                        "hypothesis_id": "005",
                        "status": "waiting",
                        "reason": "No browser renderer available.",
                        "activate_when": {
                            "capability": "required_artifact_available",
                            "target": "rendered DOM",
                        },
                        "evidence": ["evidence/vuln-research/xss.txt"],
                        "origin_phase": "VULN_RESEARCH",
                        "created_at": "2026-12-20T00:00:00+00:00",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ptt_gates._validate_phase_exit(eng, "PT-102", "[x]")


def test_record_ptt_rejects_conflicting_phase_on_existing_task(tmp_path: Path) -> None:
    from plugins.violin_guard.handlers.ptt_handlers import handle_record_ptt

    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "state" / "ptt.md").write_text(
        "## Phase: EXPLOITATION\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-103 | [ ] | Exploit | pentest | x |\n",
        encoding="utf-8",
    )
    resp = json.loads(
        handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-103",
                "phase": "REPORTING",
                "status": "[ ]",
                "skill": "pentest",
                "technique": "reporting",
                "note": "Write report",
            }
        )
    )
    assert resp["status"] == "refused"
    assert "EXPLOITATION" in resp["error"] and "REPORTING" in resp["error"]


def test_status_surfaces_untested_openapi_operations_in_vuln_research(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-102 | [~] | Research | pentest | x |\n",
        encoding="utf-8",
    )
    spec_path = eng / "evidence" / "recon" / "openapi.json"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec_path.write_text(
        json.dumps(
            {
                "paths": {
                    "/api/v1/items": {"get": {}},
                    "/api/v1/admin/users/{id}": {"delete": {}},
                }
            }
        ),
        encoding="utf-8",
    )
    exec_path = eng / "evidence" / "executions" / "r1.json"
    exec_path.parent.mkdir(parents=True, exist_ok=True)
    exec_path.write_text(
        json.dumps({"command": "curl -isS https://example.test/api/v1/items"}),
        encoding="utf-8",
    )
    status = json.loads(handle_status({"eng_dir": str(eng)}))
    ops = status["untested_schema_operations"]
    assert ops["total"] == 2
    assert ops["untested_count"] == 1
    assert ops["sample"] == ["DELETE /api/v1/admin/users/{id}"]


def test_opaque_script_warning_flags_wrapper_scripts_only() -> None:
    assert exec_handlers._opaque_script_warning("sh evidence/vuln-research/probe-auth.sh")
    assert exec_handlers._opaque_script_warning("bash /tmp/req.sh GET /api/v1/users/")
    assert (
        exec_handlers._opaque_script_warning("curl -isS https://example.test/api/v1/users/") is None
    )
