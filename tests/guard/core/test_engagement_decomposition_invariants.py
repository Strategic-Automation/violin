"""Regression tests for Slice A6 engagement decomposition, DAG layering, and Hypothesis.to_markdown parity."""

from __future__ import annotations

import ast
from pathlib import Path

from plugins.violin_guard.core.engagement import (
    deferred,
    depth_profiles,
    disposition_policy,
    handoff_graph,
    handoffs,
    hypotheses,
    hypothesis_policy,
    hypothesis_record,
    scope_validation,
    service_inventory,
)
from plugins.violin_guard.gates import scope_gate


def test_hypothesis_to_markdown_preserves_exact_mixed_case_order() -> None:
    record = hypothesis_record.Hypothesis(
        id="007",
        title="Stored XSS in comment",
        status="Candidate",
        confidence="0.8",
        timebox="10m",
        cheapest_test="POST comment and fetch page",
        phase="VULN_RESEARCH",
        service="http",
        port="8080",
        target="target.example",
        vuln_class="stored-xss",
        rationale="user input rendered",
        evidence="evidence/recon/form.txt",
        cve_research="checked",
        exploit_research="checked",
        test_command="curl -isS https://target.example/",
        test_response="HTTP/1.1 200 OK",
        verification_status="pending",
        kill_criteria="escaped in HTML",
        rejection_reason="n/a",
        next_step="check rendered sink",
        candidate_source="recon",
        entry_point="/comments",
        data_flow="POST -> DB -> GET",
        source_evidence="src/views.py:12",
        runtime_evidence="evidence/vuln-research/render.txt",
        updated="2026-01-01 00:00",
    )
    expected = (
        "### H-007: Stored XSS in comment\n"
        "- **Status:** Candidate\n"
        "- **Confidence:** 0.8\n"
        "- **Timebox:** 10m\n"
        "- **Cheapest test:** POST comment and fetch page\n"
        "- **Phase:** VULN_RESEARCH\n"
        "- **Service:** http\n"
        "- **Port:** 8080\n"
        "- **Target:** target.example\n"
        "- **Vuln Class:** stored-xss\n"
        "- **Rationale:** user input rendered\n"
        "- **Evidence:** evidence/recon/form.txt\n"
        "- **CVE Research:** checked\n"
        "- **Exploit Research:** checked\n"
        "- **Test Command:** curl -isS https://target.example/\n"
        "- **Test Response:** HTTP/1.1 200 OK\n"
        "- **Verification Status:** pending\n"
        "- **Kill criteria:** escaped in HTML\n"
        "- **Rejection Reason:** n/a\n"
        "- **Next step:** check rendered sink\n"
        "- **Candidate Source:** recon\n"
        "- **Entry Point:** /comments\n"
        "- **Data Flow:** POST -> DB -> GET\n"
        "- **Source Evidence:** src/views.py:12\n"
        "- **Runtime Evidence:** evidence/vuln-research/render.txt\n"
        "- **Updated:** 2026-01-01 00:00\n"
    )
    assert record.to_markdown() == expected


def test_core_engagement_has_no_upward_gates_import() -> None:
    eng_dir = Path(deferred.__file__).resolve().parent
    offenders: list[str] = []
    for py_file in sorted(eng_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if "gates" in mod.split("."):
                    offenders.append(f"{py_file.name}:{node.lineno}: from {mod}")
    assert offenders == [], f"core/engagement must not import gates/: {offenders}"


def test_decomposition_reexports_match_canonical_modules() -> None:
    assert scope_gate.validate_scope is scope_validation.validate_scope
    assert scope_gate.check_scope_authorization is scope_validation.check_scope_authorization
    assert handoffs.load_handoff_graph is handoff_graph.load_handoff_graph
    assert handoffs.validate_handoff_graph is handoff_graph.validate_handoff_graph
    assert hypotheses.stored_xss_rejection_errors is hypothesis_policy.stored_xss_rejection_errors
    assert (
        disposition_policy.EXPECTED_METHODOLOGY_GATES is depth_profiles.EXPECTED_METHODOLOGY_GATES
    )
    assert callable(service_inventory.credential_obligations)
    assert callable(service_inventory.discover_business_logic_work_items)
