"""Tests for explicit scenario handoffs and deterministic parent/child PTT return paths."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from plugins.violin_guard.core.engagement import bootstrap, ptt, state
from plugins.violin_guard.core.engagement.handoffs import (
    complete_task_handoff,
    handoff_status_summary,
    load_handoff_graph,
    open_child_handoff,
    validate_handoff_graph,
)
from plugins.violin_guard.core.evidence import history
from plugins.violin_guard.core.skills.skill_receipts import (
    SkillViewResult,
    advance_context_generation,
    binding_readiness,
)
from plugins.violin_guard.handlers import ptt_handlers, ptt_review, target_handlers
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler


class _ReadySkillAdapter:
    def view(self, skill: str, *_args, **_kwargs) -> SkillViewResult:
        return SkillViewResult(True, f"# {skill}\nLoaded {skill} instructions.")


def _init_minimal_engagement(tmp_path: Path, ptt_text: str) -> Path:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    (tmp_path / "state" / "ptt.md").write_text(ptt_text, encoding="utf-8")
    state.record_session_id(tmp_path, "sess-handoff")
    return tmp_path


def _record_ptt(payload: dict[str, object]) -> dict[str, object]:
    definition = next(tool for tool in TOOL_DEFINITIONS if tool.name == "violin_record_ptt")
    return json.loads(_validated_handler(definition)(payload))


def _record_ptt_two_step(payload: dict[str, object]) -> dict[str, object]:
    first = _record_ptt(payload)
    assert first["status"] == "skill_prepared", first
    assert first["transition_applied"] is False
    second = _record_ptt(payload)
    assert second["status"] == "ok", second
    return second


def _seed_hypothesis(
    eng: Path,
    hypothesis_id: str = "H-001",
    status: str = "Likely",
    vuln_class: str = "input-validation",
) -> None:
    definition = next(tool for tool in TOOL_DEFINITIONS if tool.name == "violin_record_hypothesis")
    response = json.loads(
        _validated_handler(definition)(
            {
                "eng_dir": str(eng),
                "id": hypothesis_id.removeprefix("H-"),
                "title": "Web input surface",
                "target": "10.10.10.10",
                "phase": "VULN_RESEARCH",
                "status": status,
                "vuln_class": vuln_class,
                "cve_research": "checked",
                "exploit_research": "checked",
            }
        )
    )
    assert response["status"] == "ok", response


def test_shipped_handoff_graph_validates_against_skills_and_policy() -> None:
    errors = validate_handoff_graph()
    assert errors == []

    graph = load_handoff_graph()
    expected_triggers = {
        "web-service-discovered",
        "api-schema-discovered",
        "network-service-discovered",
        "identity-surface-discovered",
        "business-logic-surface-discovered",
        "llm-surface-discovered",
        "misconfig-surface-discovered",
        "initial-access-obtained",
    }
    assert expected_triggers <= set(graph)
    assert graph["web-service-discovered"].to_skill == "web-app"
    assert graph["api-schema-discovered"].to_skill == "api-testing"
    assert graph["network-service-discovered"].to_skill == "network-services"
    assert graph["identity-surface-discovered"].to_skill == "identity-auth"
    assert graph["business-logic-surface-discovered"].to_skill == "business-logic"
    assert graph["llm-surface-discovered"].to_skill == "llm-security"
    assert graph["misconfig-surface-discovered"].to_skill == "misconfig"
    assert graph["initial-access-obtained"].to_skill == "pentest"


def test_validate_handoff_graph_rejects_invalid_skill_phase_and_empty_trigger(
    tmp_path: Path,
) -> None:
    bad_graph = tmp_path / "handoff-graph.yaml"
    bad_graph.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "handoffs": {
                    "   ": {
                        "from": ["pentest"],
                        "to": "nonexistent-skill",
                        "phase": "NOT_A_PHASE",
                        "description": "broken",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    errors = validate_handoff_graph(graph_path=bad_graph)
    assert errors


def test_validate_handoff_graph_rejects_skill_policy_mismatch(tmp_path: Path) -> None:
    bad_graph = tmp_path / "handoff-graph.yaml"
    bad_graph.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "handoffs": {
                    "bad-route": {
                        "from": ["pentest"],
                        "to": "api-testing",
                        "phase": "VULN_RESEARCH",
                        "vuln_class": "sqli",
                        "description": "sqli routes to web-app, not api-testing",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    errors = validate_handoff_graph(graph_path=bad_graph)
    assert any("conflicts with skill_policy route" in err for err in errors)


def test_nested_multi_level_handoffs_and_deterministic_return_paths(tmp_path: Path) -> None:
    eng = _init_minimal_engagement(
        tmp_path,
        "# PTT\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Evidence / Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Initial host recon | starting |\n",
    )

    first = open_child_handoff(
        eng,
        parent_task_id="PT-001",
        child_task_id="PT-010",
        trigger="network-service-discovered",
        evidence_or_hypothesis="evidence/recon/ports.txt port 80/443",
        child_title="Enumerate discovered services",
    )
    assert first["status"] == "active"
    assert first["specialist_skill"] == "network-services"
    assert first["return_task_id"] == "PT-001"

    tasks = ptt.parse_ptt(eng / "state" / "ptt.md")
    validation = ptt.validate_ptt(tasks)
    assert not validation.errors
    assert validation.active_task == "PT-010"
    assert next(t for t in tasks if t.id == "PT-001").status == "[ ]"

    second = open_child_handoff(
        eng,
        parent_task_id="PT-010",
        child_task_id="PT-020",
        trigger="web-service-discovered",
        evidence_or_hypothesis="H-001 HTTP application on 443",
        child_title="Assess web application",
    )
    assert second["status"] == "active"
    assert second["specialist_skill"] == "web-app"
    assert second["return_task_id"] == "PT-010"

    tasks = ptt.parse_ptt(eng / "state" / "ptt.md")
    validation = ptt.validate_ptt(tasks)
    assert not validation.errors
    assert validation.active_task == "PT-020"
    assert next(t for t in tasks if t.id == "PT-010").status == "[ ]"
    assert next(t for t in tasks if t.id == "PT-001").status == "[ ]"

    summary = handoff_status_summary(eng)
    assert [item["child_task_id"] for item in summary["active_chain"]] == ["PT-010", "PT-020"]
    assert summary["current_parent"] == "PT-010"
    assert summary["resume_path"]["resume_task_id"] == "PT-010"
    assert summary["resume_path"]["required_skill"] == "network-services"

    # Close deepest child PT-020 -> deterministic return path to PT-010
    ptt.update_task(eng / "state" / "ptt.md", "PT-020", "[x]", "Web checks complete")
    close_20 = complete_task_handoff(eng, "PT-020")
    assert close_20 is not None
    assert close_20["status"] == "completed"
    assert close_20["resume_path"]["resume_task_id"] == "PT-010"
    assert close_20["resume_path"]["resume_phase"] == "RECON"
    assert close_20["resume_path"]["required_skill"] == "network-services"
    assert "violin_record_ptt" in close_20["resume_path"]["instructions"]

    # Resume PT-010 then close it -> deterministic return path to PT-001
    ptt.update_task(eng / "state" / "ptt.md", "PT-010", "[~]", "Resumed PT-010")
    ptt.update_task(eng / "state" / "ptt.md", "PT-010", "[x]", "Service enum complete")
    close_10 = complete_task_handoff(eng, "PT-010")
    assert close_10 is not None
    assert close_10["resume_path"]["resume_task_id"] == "PT-001"
    assert close_10["resume_path"]["resume_phase"] == "RECON"
    assert close_10["resume_path"]["required_skill"] == "pentest"


def test_queued_sibling_tasks_run_before_parent_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ptt_handlers, "HermesSkillViewAdapter", _ReadySkillAdapter)
    eng = _init_minimal_engagement(
        tmp_path,
        "# PTT\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Evidence / Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Recon orchestrator | running |\n",
    )
    _seed_hypothesis(eng, "H-001", vuln_class="input-validation")
    _seed_hypothesis(eng, "H-002", vuln_class="api-security")

    open_child_handoff(
        eng,
        parent_task_id="PT-001",
        child_task_id="PT-010",
        trigger="web-service-discovered",
        evidence_or_hypothesis="H-001 web app on 8080",
    )
    queued = open_child_handoff(
        eng,
        parent_task_id="PT-001",
        child_task_id="PT-011",
        trigger="api-schema-discovered",
        evidence_or_hypothesis="evidence/recon/openapi.json",
    )
    assert queued["status"] == "queued"

    tasks = ptt.parse_ptt(eng / "state" / "ptt.md")
    validation = ptt.validate_ptt(tasks)
    assert not validation.errors
    assert validation.active_task == "PT-010"
    assert next(t for t in tasks if t.id == "PT-011").status == "[ ]"

    summary = handoff_status_summary(eng)
    assert [item["child_task_id"] for item in summary["queued_children"]] == ["PT-011"]
    assert summary["resume_path"] is None  # sibling queued first

    # Close PT-010 -> next_sibling PT-011 surfaced before returning to PT-001
    close_10 = _record_ptt_two_step(
        {
            "eng_dir": str(eng),
            "id": "PT-010",
            "status": "[x]",
            "note": "Web checks done",
            "skill": "web-app",
            "technique": "input-validation",
            "hypothesis_id": "H-001",
        }
    )
    assert close_10["handoff"]["next_sibling"]["task_id"] == "PT-011"
    assert close_10["handoff"]["next_sibling"]["required_skill"] == "api-testing"
    assert close_10["handoff"]["resume_path"] is None

    # Activate queued sibling PT-011 via receipt-backed violin_record_ptt
    start_11 = _record_ptt_two_step(
        {
            "eng_dir": str(eng),
            "id": "PT-011",
            "status": "[~]",
            "note": "Start queued API handoff",
            "skill": "api-testing",
            "technique": "openapi-fuzz",
            "hypothesis_id": "H-002",
        }
    )
    assert start_11["task_started"] is True
    active_summary = handoff_status_summary(eng)
    assert active_summary["queued_children"] == []
    assert [item["child_task_id"] for item in active_summary["active_chain"]] == ["PT-011"]

    # Close PT-011 -> now deterministic resume_path returns to PT-001 (skill already delivered)
    close_11 = _record_ptt(
        {
            "eng_dir": str(eng),
            "id": "PT-011",
            "status": "[x]",
            "note": "API checks done",
            "skill": "api-testing",
            "technique": "openapi-fuzz",
            "hypothesis_id": "H-002",
        }
    )
    assert close_11["status"] == "ok", close_11
    assert close_11["handoff"]["next_sibling"] is None
    assert close_11["handoff"]["resume_path"]["resume_task_id"] == "PT-001"
    assert close_11["handoff"]["resume_path"]["required_skill"] == "pentest"


def test_handoff_state_survives_restart_and_surfaces_in_violin_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ptt_handlers, "HermesSkillViewAdapter", _ReadySkillAdapter)
    eng = _init_minimal_engagement(
        tmp_path,
        "# PTT\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Evidence / Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Recon | active |\n",
    )

    _record_ptt_two_step(
        {
            "eng_dir": str(eng),
            "id": "PT-016",
            "status": "[~]",
            "note": "Enumerate unknown service",
            "skill": "network-services",
            "technique": "banner-grab",
            "parent_task_id": "PT-001",
            "handoff_trigger": "network-service-discovered",
            "handoff_evidence": "evidence/recon/nmap.txt port 9000",
        }
    )

    # Simulate context compression / restart
    advance_context_generation(eng, "sess-handoff")
    status_payload = json.loads(target_handlers.handle_status({"eng_dir": str(eng)}))
    handoff_info = status_payload["handoffs"]
    assert handoff_info["current_parent"] == "PT-001"
    assert [item["child_task_id"] for item in handoff_info["active_chain"]] == ["PT-016"]
    assert handoff_info["queued_children"] == []
    assert handoff_info["resume_path"]["resume_task_id"] == "PT-001"
    assert "network-service-discovered" in handoff_info["routing_basis"]
    assert status_payload["skill"]["route_candidates"] == ["network-services"]


def test_invalid_handoff_inputs_fail_closed_before_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _init_minimal_engagement(
        tmp_path,
        "# PTT\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Evidence / Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Recon | active |\n",
    )
    ptt_before = (eng / "state" / "ptt.md").read_bytes()

    with pytest.raises(ValueError, match="unknown handoff trigger"):
        open_child_handoff(
            eng,
            parent_task_id="PT-001",
            child_task_id="PT-010",
            trigger="bogus-trigger",
            evidence_or_hypothesis="evidence/recon/a.txt",
        )
    with pytest.raises(ValueError, match="non-empty"):
        open_child_handoff(
            eng,
            parent_task_id="PT-001",
            child_task_id="PT-010",
            trigger="network-service-discovered",
            evidence_or_hypothesis="   ",
        )
    with pytest.raises(ValueError, match="distinct"):
        open_child_handoff(
            eng,
            parent_task_id="PT-001",
            child_task_id="PT-001",
            trigger="network-service-discovered",
            evidence_or_hypothesis="evidence/recon/a.txt",
        )
    with pytest.raises(ValueError, match="not found"):
        open_child_handoff(
            eng,
            parent_task_id="PT-999",
            child_task_id="PT-010",
            trigger="network-service-discovered",
            evidence_or_hypothesis="evidence/recon/a.txt",
        )

    assert (eng / "state" / "ptt.md").read_bytes() == ptt_before
    assert not (eng / "state" / "handoffs.json").exists()

    # Wrong skill passed to violin_record_ptt must fail before reserving skill
    def unexpected(*_args, **_kwargs):
        pytest.fail("invalid handoff skill must not reserve a delivery")

    monkeypatch.setattr(ptt_handlers, "_prepare_record_ptt_delivery", unexpected)
    bad_resp = _record_ptt(
        {
            "eng_dir": str(eng),
            "id": "PT-016",
            "status": "[~]",
            "note": "Wrong skill",
            "skill": "pentest",
            "technique": "nmap",
            "parent_task_id": "PT-001",
            "handoff_trigger": "network-service-discovered",
            "handoff_evidence": "evidence/recon/nmap.txt",
        }
    )
    assert bad_resp["status"] == "refused"
    assert "not permitted" in bad_resp["error"]
    assert (eng / "state" / "ptt.md").read_bytes() == ptt_before


def test_completed_parent_does_not_emit_invalid_resume_path(tmp_path: Path) -> None:
    eng = _init_minimal_engagement(
        tmp_path,
        "# PTT\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Evidence / Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Recon | active |\n",
    )
    open_child_handoff(
        eng,
        parent_task_id="PT-001",
        child_task_id="PT-010",
        trigger="network-service-discovered",
        evidence_or_hypothesis="evidence/recon/ports.txt",
    )

    # Parent closed externally; closing child must not propose resuming [x] parent
    ptt.update_tasks(
        eng / "state" / "ptt.md",
        {"PT-001": ("[x]", "Closed externally"), "PT-010": ("[x]", "Child complete")},
    )
    completion = complete_task_handoff(eng, "PT-010")
    assert completion is not None
    assert completion["parent_already_closed"] is True
    assert completion["resume_path"] is None

    summary = handoff_status_summary(eng)
    assert summary["resume_path"] is None

    # Opening a new child under an already closed parent is rejected
    with pytest.raises(ValueError, match="already closed"):
        open_child_handoff(
            eng,
            parent_task_id="PT-001",
            child_task_id="PT-011",
            trigger="network-service-discovered",
            evidence_or_hypothesis="evidence/recon/ports.txt",
        )


def test_receipt_backed_rebind_and_batch_review_close_with_paused_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ptt_handlers, "HermesSkillViewAdapter", _ReadySkillAdapter)
    eng = _init_minimal_engagement(
        tmp_path,
        "# PTT\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Evidence / Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Recon | active |\n",
    )
    # Pause parent with [!] via handoff helper, verify resume works with receipt-backed delivery
    opened = open_child_handoff(
        eng,
        parent_task_id="PT-001",
        child_task_id="PT-016",
        trigger="network-service-discovered",
        evidence_or_hypothesis="evidence/recon/ports.txt",
        pause_status="[!]",
    )
    assert opened["parent_paused_status"] == "[!]"
    assert (
        next(t for t in ptt.parse_ptt(eng / "state" / "ptt.md") if t.id == "PT-001").status == "[!]"
    )

    # Rebind child PT-016 via violin_record_ptt, run batch review close [x]
    _record_ptt_two_step(
        {
            "eng_dir": str(eng),
            "id": "PT-016",
            "status": "[~]",
            "note": "Bound network-services",
            "skill": "network-services",
            "technique": "tls-audit",
        }
    )
    binding, reason = binding_readiness(eng, task_id="PT-016", session_id="sess-handoff")
    assert reason is None
    assert binding is not None and binding["skill"] == "network-services"

    state.commit_execution_start(eng, "nmap -sV 10.10.10.10", "RECON", "PT-016", "exec-1")
    history.append_history(
        eng,
        "nmap -sV 10.10.10.10",
        "RECON",
        0,
        receipt_path="evidence/executions/exec-1.json",
        execution_id="exec-1",
    )
    review_resp = json.loads(
        ptt_review.handle_review_batch(
            {
                "eng_dir": str(eng),
                "id": "PT-016",
                "status": "[x]",
                "note": "Enumerated port 443",
            }
        )
    )
    assert review_resp["status"] == "ok", review_resp
    assert review_resp["handoff"]["resume_path"]["resume_task_id"] == "PT-001"
    assert review_resp["handoff"]["resume_path"]["required_skill"] == "pentest"

    # Rebind back to [!]-paused parent PT-001 via receipt-backed violin_record_ptt
    resumed = _record_ptt_two_step(
        {
            "eng_dir": str(eng),
            "id": "PT-001",
            "status": "[~]",
            "note": "Resumed parent recon after PT-016",
            "skill": "pentest",
            "technique": "recon-synthesis",
        }
    )
    assert resumed["task_started"] is True
    tasks = ptt.parse_ptt(eng / "state" / "ptt.md")
    validation = ptt.validate_ptt(tasks)
    assert not validation.errors
    assert validation.active_task == "PT-001"
    parent_binding, parent_reason = binding_readiness(
        eng, task_id="PT-001", session_id="sess-handoff"
    )
    assert parent_reason is None
    assert parent_binding is not None and parent_binding["skill"] == "pentest"
