"""Capability-pivot specialist-skill routing, deduplication, and WinRM channel tests."""

from __future__ import annotations

import json
from pathlib import Path

from plugins.violin_guard import handlers
from plugins.violin_guard.core.engagement import bootstrap, ptt, state
from plugins.violin_guard.core.skills.skill_policy import compute_routing_advisory
from plugins.violin_guard.core.skills.skill_receipts import (
    SkillViewResult,
    bind_task,
    get_binding,
)
from plugins.violin_guard.core.skills.tool_registry import validate_tool_registry
from plugins.violin_guard.handlers import ptt_handlers
from tests.guard.receipt_fixture import bind_active_task


class _ReadySkillAdapter:
    def view(self, *_args, **_kwargs) -> SkillViewResult:
        return SkillViewResult(True, "skill-content")


def _setup_engagement(tmp_path: Path, *, session_id: str = "session-pivot") -> Path:
    eng = tmp_path / "engagement"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    state.record_session_id(eng, session_id)
    return eng


def test_unchanged_route_returns_none() -> None:
    assert (
        compute_routing_advisory(
            phase="RECON",
            active_skill="pentest",
            technique="nmap service scan",
        )
        is None
    )
    assert (
        compute_routing_advisory(
            phase="VULN_RESEARCH",
            active_skill="web-app",
            vuln_class="sqli",
            technique="paired boolean probe",
        )
        is None
    )
    assert (
        compute_routing_advisory(
            phase="EXPLOITATION",
            active_skill="network-services",
            candidate_source="smb",
            technique="nxc winrm",
            execution_channel="non-interactive",
        )
        is None
    )
    assert compute_routing_advisory(phase="RECON", active_skill="") is None


def test_advisory_pivot_for_specialist_techniques_and_winrm_channel() -> None:
    sqli_advisory = compute_routing_advisory(
        phase="VULN_RESEARCH",
        active_skill="pentest",
        technique="sqlmap union probe",
    )
    assert sqli_advisory is not None
    assert sqli_advisory["rebind_required"] is False
    assert sqli_advisory["current_binding"] == "pentest"
    assert sqli_advisory["recommended_skill"] == "web-app"
    assert "technique" in sqli_advisory["routing_basis"]
    assert "web-app" in sqli_advisory["advisory"]

    winrm_advisory = compute_routing_advisory(
        phase="EXPLOITATION",
        active_skill="pentest",
        technique="evil-winrm",
        execution_channel="non-interactive",
    )
    assert winrm_advisory is not None
    assert winrm_advisory["rebind_required"] is False
    assert winrm_advisory["recommended_skill"] == "network-services"
    assert "evil-winrm" in winrm_advisory["advisory"]
    assert "nxc winrm" in winrm_advisory["advisory"]

    channel_only = compute_routing_advisory(
        phase="EXPLOITATION",
        active_skill="network-services",
        candidate_source="service-enumeration",
        technique="evil-winrm",
        execution_channel="non-interactive",
    )
    assert channel_only is not None
    assert channel_only["rebind_required"] is False
    assert channel_only["recommended_skill"] == "network-services"
    assert "nxc winrm" in channel_only["advisory"]

    interactive_ok = compute_routing_advisory(
        phase="EXPLOITATION",
        active_skill="network-services",
        candidate_source="service-enumeration",
        technique="evil-winrm",
        execution_channel="interactive",
    )
    assert interactive_ok is None


def test_mandatory_rebind_required_when_policy_disallows_active_binding() -> None:
    advisory = compute_routing_advisory(
        phase="VULN_RESEARCH",
        active_skill="pentest",
        vuln_class="sqli",
    )
    assert advisory is not None
    assert advisory["rebind_required"] is True
    assert advisory["current_binding"] == "pentest"
    assert advisory["recommended_skill"] == "web-app"
    assert "vulnerability_class" in advisory["routing_basis"]

    cross_specialist = compute_routing_advisory(
        phase="VULN_RESEARCH",
        active_skill="web-app",
        vuln_class="jwt",
    )
    assert cross_specialist is not None
    assert cross_specialist["rebind_required"] is True
    assert cross_specialist["recommended_skill"] == "identity-auth"


def test_candidate_source_routing() -> None:
    routable = compute_routing_advisory(
        phase="RECON",
        active_skill="pentest",
        candidate_source="smb",
    )
    assert routable is not None
    assert routable["rebind_required"] is True
    assert routable["recommended_skill"] == "network-services"
    assert "candidate_source" in routable["routing_basis"]

    api_source = compute_routing_advisory(
        phase="RECON",
        active_skill="pentest",
        candidate_source="api-enumeration",
    )
    assert api_source is not None
    assert api_source["rebind_required"] is True
    assert api_source["recommended_skill"] == "api-testing"

    free_text = compute_routing_advisory(
        phase="RECON",
        active_skill="pentest",
        candidate_source="graphql endpoint",
    )
    assert free_text is not None
    assert free_text["rebind_required"] is False
    assert free_text["recommended_skill"] == "api-testing"


def test_deduplication_emits_once_in_state_and_violin_status(tmp_path: Path) -> None:
    eng = _setup_engagement(tmp_path)

    first = state.record_routing_advisory_once(
        eng,
        task_id="PT-010",
        current_binding="pentest",
        recommended_skill="web-app",
        routing_basis="technique 'sqlmap'",
    )
    second = state.record_routing_advisory_once(
        eng,
        task_id="PT-010",
        current_binding="pentest",
        recommended_skill="web-app",
        routing_basis="technique 'sqlmap'",
    )
    changed = state.record_routing_advisory_once(
        eng,
        task_id="PT-010",
        current_binding="pentest",
        recommended_skill="identity-auth",
        routing_basis="technique 'jwt'",
    )
    assert first is not None
    assert second is None
    assert changed is not None

    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace("| PT-010 | [ ] |", "| PT-010 | [~] |"),
        encoding="utf-8",
    )
    bind_active_task(eng, "session-pivot", skill="pentest")
    existing_binding = get_binding(eng, "PT-010")
    assert existing_binding is not None
    bind_task(
        eng,
        task_id="PT-010",
        delivery_id=existing_binding["delivery_id"],
        technique="evil-winrm",
    )

    status_first = json.loads(handlers.handle_status({"eng_dir": str(eng)}))
    skill_first = status_first["skill"]
    assert skill_first["current_binding"] == "pentest"
    assert skill_first["recommended_skill"] == "network-services"
    assert "evil-winrm" in skill_first["routing_basis"]
    assert skill_first["routing_advisory"] is not None
    assert skill_first["routing_advisory"]["rebind_required"] is False

    status_second = json.loads(handlers.handle_status({"eng_dir": str(eng)}))
    skill_second = status_second["skill"]
    assert skill_second["current_binding"] == "pentest"
    assert skill_second["recommended_skill"] == "network-services"
    assert skill_second["routing_advisory"] is None


def test_record_ptt_advisory_and_receipt_backed_rebind_compatibility(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(ptt_handlers, "HermesSkillViewAdapter", _ReadySkillAdapter)
    eng = _setup_engagement(tmp_path)

    prep = json.loads(
        handlers.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-010",
                "status": "[~]",
                "note": "Probe WinRM service",
                "skill": "pentest",
                "technique": "evil-winrm",
            }
        )
    )
    assert prep["status"] == "skill_prepared"

    started = json.loads(
        handlers.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-010",
                "status": "[~]",
                "note": "Probe WinRM service",
                "skill": "pentest",
                "technique": "evil-winrm",
            }
        )
    )
    assert started["status"] == "ok"
    assert started["task_started"] is True
    assert started["routing_advisory"]["recommended_skill"] == "network-services"
    assert started["routing_advisory"]["rebind_required"] is False
    assert "nxc winrm" in started["routing_advisory"]["advisory"]

    # Subsequent status read must not repeat the already-emitted advisory.
    status_after = json.loads(handlers.handle_status({"eng_dir": str(eng)}))
    assert status_after["skill"]["routing_advisory"] is None

    # Close PT-010, move to PT-030 bound to pentest, then update H-001 to sqli.
    closed = json.loads(
        handlers.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-010",
                "status": "[x]",
                "note": "Recon done",
                "skill": "pentest",
                "technique": "nxc winrm",
            }
        )
    )
    assert closed["status"] == "ok"

    (eng / "hypotheses.md").write_text(
        "# Hypotheses\n\n## Active Theories\n\n"
        "### H-001: Search query\n- Status: Candidate\n- Phase: VULN_RESEARCH\n- Target: 10.10.10.10\n",
        encoding="utf-8",
    )
    pt30 = json.loads(
        handlers.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-030",
                "status": "[~]",
                "note": "Start research",
                "skill": "pentest",
                "technique": "baseline",
                "hypothesis_id": "H-001",
            }
        )
    )
    assert pt30["status"] == "ok"

    # Hypothesis acquires a formal vuln_class -> violin_status flags mandatory rebind once.
    (eng / "hypotheses.md").write_text(
        "# Hypotheses\n\n## Active Theories\n\n"
        "### H-001: Search query\n- Status: Candidate\n- Phase: VULN_RESEARCH\n"
        "- Target: 10.10.10.10\n- Vuln Class: sqli\n",
        encoding="utf-8",
    )
    rebind_status = json.loads(handlers.handle_status({"eng_dir": str(eng)}))
    assert rebind_status["skill"]["current_binding"] == "pentest"
    assert rebind_status["skill"]["recommended_skill"] == "web-app"
    assert rebind_status["skill"]["routing_advisory"]["rebind_required"] is True

    # Rebinding through receipt-backed delivery flow succeeds cleanly and clears advisory.
    rebind_prep = json.loads(
        handlers.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-030",
                "status": "[~]",
                "note": "Switch to web-app for SQLi",
                "skill": "web-app",
                "technique": "sqli",
                "hypothesis_id": "H-001",
            }
        )
    )
    assert rebind_prep["status"] == "skill_prepared"

    rebind_done = json.loads(
        handlers.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-030",
                "status": "[~]",
                "note": "Switch to web-app for SQLi",
                "skill": "web-app",
                "technique": "sqli",
                "hypothesis_id": "H-001",
            }
        )
    )
    assert rebind_done["status"] == "ok"
    assert rebind_done["task_refreshed"] is True
    assert "routing_advisory" not in rebind_done

    final_status = json.loads(handlers.handle_status({"eng_dir": str(eng)}))
    assert final_status["skill"]["current_binding"] == "web-app"
    assert final_status["skill"]["recommended_skill"] == "web-app"
    assert final_status["skill"]["routing_advisory"] is None
    assert ptt.find_active_task(ptt.parse_ptt(eng / "state" / "ptt.md")).id == "PT-030"


def test_docs_document_capability_pivots_and_winrm_interactive_vs_noninteractive() -> None:
    root = Path(__file__).resolve().parents[3]
    skill_md = (root / "skills" / "pentest" / "SKILL.md").read_text(encoding="utf-8")
    catalog_md = (root / "skills" / "pentest" / "references" / "tool-catalog.md").read_text(
        encoding="utf-8"
    )

    assert "Capability-Pivot Advisory Routing" in skill_md
    assert "routing_advisory" in skill_md
    assert "rebind_required" in skill_md
    assert "evil-winrm" in skill_md
    assert "nxc winrm" in skill_md

    assert "Interactive vs. Non-Interactive WinRM Tools" in catalog_md
    assert "evil-winrm" in catalog_md
    assert "interactive TTY" in catalog_md
    assert "nxc winrm" in catalog_md
    assert "netexec winrm" in catalog_md
    assert "Impacket" in catalog_md
    assert validate_tool_registry() == ()
