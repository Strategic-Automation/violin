"""Skill catalog integrity and selection policy tests."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement.phases import Phase
from plugins.violin_guard.core.skills.skill_catalog import (
    CATALOG,
    SkillSpec,
    catalog_snapshot,
    validate_catalog,
)
from plugins.violin_guard.core.skills.skill_policy import (
    resolve_skill_route,
    validate_skill_selection,
)


@pytest.mark.parametrize("phase", list(Phase))
def test_every_phase_has_one_deterministic_default_route(phase: Phase) -> None:
    decision = resolve_skill_route(phase.value)

    assert decision.selected
    assert decision.allowed == (decision.selected,)
    assert not decision.mismatch_reasons


@pytest.mark.parametrize(
    ("vulnerability_class", "expected"),
    [
        ("SQLi", "web-app"),
        ("xss", "web-app"),
        ("ssrf", "web-app"),
        ("command injection", "web-app"),
        ("path traversal", "web-app"),
        ("LDAP injection", "web-app"),
        ("XPath injection", "web-app"),
        ("prototype pollution", "web-app"),
        ("deserialization", "web-app"),
        ("JWT", "identity-auth"),
        ("IDOR", "identity-auth"),
        ("auth bypass", "identity-auth"),
        ("CSRF", "identity-auth"),
        ("broken access control", "identity-auth"),
        ("broken object level authorization", "identity-auth"),
        ("server side request forgery", "web-app"),
        ("cross site scripting", "web-app"),
        ("API security", "api-testing"),
        ("GraphQL", "api-testing"),
        ("MCP", "llm-security"),
        ("JSON-RPC", "llm-security"),
        ("prompt injection", "llm-security"),
        ("business logic", "business-logic"),
        ("security misconfiguration", "misconfig"),
        ("security through obscurity", "misconfig"),
        ("observability failures", "misconfig"),
        ("source analysis", "audit-context-building"),
        ("static analysis", "semgrep"),
        ("sarif", "sarif-parsing"),
        ("false positive", "fp-check"),
        ("Mass assignment", "api-testing"),
        ("Missing authentication", "identity-auth"),
    ],
)
def test_vulnerability_class_routes_are_deterministic(
    vulnerability_class: str, expected: str
) -> None:
    decision = resolve_skill_route("vuln-research", vulnerability_class)

    assert decision.selected == expected
    assert decision.allowed == (expected,)


@pytest.mark.parametrize(
    ("candidate_source", "expected"),
    [
        ("domain", "domain-intel"),
        ("osint", "osint-investigation"),
        ("username", "sherlock"),
        ("repository", "oss-forensics"),
        ("codebase", "audit-context-building"),
        ("codeql", "codeql"),
    ],
)
def test_candidate_source_routes_are_deterministic(candidate_source: str, expected: str) -> None:
    decision = resolve_skill_route("recon", candidate_source=candidate_source)

    assert decision.selected == expected
    assert decision.allowed == (expected,)


def test_unknown_policy_input_fails_closed() -> None:
    decision = resolve_skill_route("vuln-research", "template-language-injection")

    assert decision.selected == "pentest"
    assert not decision.allowed
    assert any(
        "unknown vulnerability class: 'template-language-injection'. Valid classes are:" in r
        for r in decision.mismatch_reasons
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("mass-assignmnt", "mass-assignment"),
        ("missing-auth", "missing-authentication"),
        ("ssti-injection", "ssti"),
        ("authentication-bypass", "auth-bypass"),
        ("authn-bypass", "auth-bypass"),
        ("authz-bypass", "auth-bypass"),
        ("business-logic-flaw-logic", "business-logic-flaw"),
        ("buiness-logic", "business-logic"),
        ("blind-sqli", "sqli"),
        ("missing/authentication", "missing-authentication"),
        ("mcp-ap-testing", "mcp-api-testing"),
        ("mcp-ai-testing", "mcp-api-testing"),
        ("sql-injection-bypass", "sql-injection"),
        ("jwt-attacks-bypass", "jwt-attacks"),
        ("xss-bypass", "xss"),
    ],
)
def test_unknown_vulnerability_class_suggests_a_near_match(value: str, expected: str) -> None:
    decision = resolve_skill_route("vuln-research", value)

    message = "\n".join(decision.mismatch_reasons)
    assert not decision.allowed
    assert f"Did you mean '{expected}'?" in message
    assert message.index("Did you mean") < message.index("Valid classes are")


@pytest.mark.parametrize(
    "value",
    ("bogus-injection", "bogus-bypass", "path-injection", "abuse-access", "abuse-bypass"),
)
def test_ambiguous_vulnerability_suffix_gets_no_misleading_suggestion(value: str) -> None:
    decision = resolve_skill_route("vuln-research", value)

    message = "\n".join(decision.mismatch_reasons)
    assert not decision.allowed
    assert "Did you mean" not in message
    assert "Valid classes are" in message


def test_skill_name_as_vulnerability_class_explains_the_distinction() -> None:
    decision = resolve_skill_route("vuln-research", "web-app")

    assert not decision.allowed
    message = "\n".join(decision.mismatch_reasons)
    assert "'web-app' is a skill name, not a vulnerability class" in message
    assert "Set skill='web-app'" in message
    assert "Set vuln_class" in message


def test_unknown_candidate_source_falls_back_to_the_phase_route() -> None:
    decision = resolve_skill_route("recon", candidate_source="internet-search")

    assert decision.allowed == (decision.selected,)
    assert decision.mismatch_reasons == ()


def test_known_candidate_source_still_routes() -> None:
    decision = resolve_skill_route("recon", candidate_source="api-enumeration")

    assert decision.selected == "api-testing"
    assert decision.mismatch_reasons == ()


def test_candidate_source_label_selects_api_testing_route() -> None:
    decision = validate_skill_selection("api-testing", "recon", candidate_source="API enumeration")

    assert decision.allowed
    assert decision.selected == "api-testing"


@pytest.mark.parametrize("selected", ["godmode", "web-pentest", "yayalingo", "hack-skills"])
def test_unapproved_or_competing_skills_are_rejected(selected: str) -> None:
    decision = validate_skill_selection(selected, "recon")

    assert not decision.allowed
    assert any("unknown or unapproved" in reason for reason in decision.mismatch_reasons)


def test_selection_must_match_the_vulnerability_route() -> None:
    decision = validate_skill_selection("pentest", "vuln-research", "sqli")

    assert not decision.allowed
    assert decision.selected == "web-app"
    assert "not permitted" in decision.mismatch_reasons[-1]


def test_skill_mismatch_explains_the_route_basis_and_exact_fix() -> None:
    decision = validate_skill_selection("pentest", "vuln-research", "jwt")

    message = decision.mismatch_reasons[-1]
    assert "expected 'identity-auth'" in message
    assert "vulnerability_class 'jwt'" in message
    assert "Set skill='identity-auth'" in message


@pytest.mark.parametrize(
    "replacement, expected",
    [
        (replace(CATALOG[0], name="web-app"), "duplicate skill name"),
        (replace(CATALOG[0], local_name="web-app"), "local-name collision"),
        (replace(CATALOG[0], source=""), "has no source"),
        (replace(CATALOG[0], source="official/security/godmode"), "uses excluded source"),
    ],
)
def test_catalog_integrity_fails_closed(replacement: SkillSpec, expected: str) -> None:
    catalog = (replacement, *CATALOG[1:])

    assert any(expected in error for error in validate_catalog(catalog))


def test_snapshot_is_hermes_compatible_and_has_required_audit_metadata() -> None:
    root = Path(__file__).resolve().parents[3]
    checked_in = json.loads((root / "skills.snapshot.json").read_text(encoding="utf-8"))
    generated = catalog_snapshot(root)

    assert checked_in["hermes_version"] == generated["hermes_version"]
    assert [entry["identifier"] for entry in checked_in["skills"]] == [
        entry["identifier"] for entry in generated["skills"]
    ]
    assert len(checked_in["skills"]) == len(CATALOG)
    for entry in checked_in["skills"]:
        assert {
            "identifier",
            "category",
            "name",
            "trust",
            "install_hint",
            "digest_required_on_install",
        } <= entry.keys()
        assert entry["category"] == "security"


def test_every_shipped_vulnerability_playbook_stem_is_routable() -> None:
    root = Path(__file__).resolve().parents[3]
    phase_playbooks = {
        "scoping",
        "recon",
        "vuln-research",
        "exploitation",
        "post-exploitation",
        "reporting",
        "tools",
    }
    for playbook in sorted(root.glob("skills/*/playbooks/*.md")):
        skill_name = playbook.parents[1].name
        stem = playbook.stem
        if skill_name == "pentest" and stem in phase_playbooks:
            continue
        decision = resolve_skill_route("vuln-research", stem)
        assert decision.selected == skill_name, (
            f"{stem} routed to {decision.selected}, expected {skill_name}"
        )
        assert decision.allowed == (skill_name,), f"{stem} was not allowed for {skill_name}"
        assert not decision.mismatch_reasons, f"{stem}: {decision.mismatch_reasons}"


@pytest.mark.parametrize("vuln_class", ["rate-limit", "rate-limiting", "anti-automation"])
def test_rate_limit_and_anti_automation_route_to_pentest(vuln_class: str) -> None:
    decision = resolve_skill_route("vuln-research", vuln_class)
    assert decision.selected == "pentest"
    assert decision.allowed == ("pentest",)
    assert not decision.mismatch_reasons
