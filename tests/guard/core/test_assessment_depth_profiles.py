"""Tests for quick, standard, and deep assessment-depth coverage profiles."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from benchmark.score import score_engagement
from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.core.engagement.depth_profiles import (
    ASSESSMENT_DEPTHS,
    DEFAULT_ASSESSMENT_DEPTH,
    QUICK_METHODOLOGY_GATES,
    DepthChangeRecord,
    DepthProfileConfig,
    expand_coverage_obligations,
    load_assessment_depth,
    read_depth_changes,
    record_depth_change,
    required_methodology_gates,
    resolve_assessment_depth,
    validate_assessment_depth,
)
from plugins.violin_guard.core.engagement.disposition_policy import EXPECTED_METHODOLOGY_GATES
from plugins.violin_guard.core.engagement.phases import Phase
from plugins.violin_guard.core.evidence.findings import generate_findings_yaml, generate_report_md
from plugins.violin_guard.gates.scope_gate import check_scope_authorization, validate_scope
from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler

REPO_ROOT = Path(__file__).resolve().parents[3]


def _tool(name: str):
    definition = next(item for item in TOOL_DEFINITIONS if item.name == name)
    return _validated_handler(definition)


def _write_scope(
    eng_dir: Path,
    *,
    assessment_depth: object = None,
    include_depth_key: bool = True,
    obligations: list[str] | None = None,
    forbidden_actions: list[str] | None = None,
    allowed_actions: list[str] | None = None,
    excluded_ports: list[int] | None = None,
    mode: str = "standard-pentest",
    audit_mode: bool = True,
    require_methodology_gates: bool = False,
    confirmed: bool = True,
) -> dict:
    engagement_cfg: dict[str, object] = {
        "client": "Example Org",
        "tester": "Violin Test",
        "date": "2026-07-19",
        "duration": "1 day",
        "audit_mode": audit_mode,
        "require_methodology_gates": require_methodology_gates,
    }
    if include_depth_key and assessment_depth is not None:
        engagement_cfg["assessment_depth"] = assessment_depth
    if obligations is not None:
        engagement_cfg["coverage_obligations"] = obligations

    scope_data: dict[str, object] = {
        "engagement": engagement_cfg,
        "targets": {
            "ip_addresses": ["10.10.10.10"],
            "urls": ["https://app.example.test"],
            "in_scope_urls": ["https://app.example.test"],
        },
        "exclusions": {"ports": list(excluded_ports or [])},
        "mode": mode,
        "authorized_parties": ["lab owner (user)"],
        "rules_of_engagement": {
            "allowed_actions": (
                list(allowed_actions)
                if allowed_actions is not None
                else [
                    "host/port discovery",
                    "banner grabbing",
                    "version detection",
                    "vulnerability scanning",
                    "vulnerability research",
                    "exploit validation",
                ]
            ),
            "forbidden_actions": (
                list(forbidden_actions)
                if forbidden_actions is not None
                else ["credential-stuffing"]
            ),
        },
        "authorisation": {"confirmed": confirmed, "confirmed_by": "lab owner"},
    }
    scope_path = eng_dir / "scope" / "scope.yaml"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    return scope_data


def _write_service_inventory(eng_dir: Path) -> None:
    observations = [
        {
            "type": "service_observation",
            "host": "10.10.10.10",
            "transport": "tcp",
            "port": 443,
            "service": "https",
            "tls": True,
            "confidence": 9,
        },
        {
            "type": "service_observation",
            "host": "10.10.10.10",
            "transport": "udp",
            "port": 161,
            "service": "snmp",
            "confidence": 9,
        },
        {
            "type": "service_observation",
            "host": "2001:db8::1",
            "transport": "tcp",
            "port": 8080,
            "service": "http",
            "confidence": 9,
        },
        {
            "type": "service_observation",
            "host": "10.10.10.10",
            "transport": "tcp",
            "port": 50001,
            "service": "rpc",
            "auxiliary": True,
            "confidence": 9,
        },
    ]
    inventory_path = eng_dir / "state" / "service-inventory.jsonl"
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    inventory_path.write_text(
        "".join(json.dumps(item) + "\n" for item in observations),
        encoding="utf-8",
    )


def _write_sample_finding(eng_dir: Path) -> None:
    path = eng_dir / "evidence" / "findings.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "finding_id": "FIND-001",
                "title": "Unauthenticated admin export",
                "severity": "High",
                "summary": "Admin export endpoint returned records without authentication.",
                "status": "validated",
                "receipt_paths": ["evidence/executions/export.json"],
                "execution_ids": ["exec-1"],
                "evidence_paths": ["evidence/executions/export.stdout.txt"],
            }
        )
        + "\n",
        encoding="utf-8",
    )


def test_typed_validation_accepts_known_depths_and_fails_closed_on_unknown() -> None:
    for depth in ASSESSMENT_DEPTHS:
        cfg = DepthProfileConfig(assessment_depth=depth)
        assert cfg.assessment_depth == depth
        assert validate_assessment_depth(f" {depth.upper()} ") == depth

    with pytest.raises(ValidationError):
        DepthProfileConfig(assessment_depth="exhaustive", extra_key=True)  # type: ignore[call-arg]

    for bad in ("", "exhaustive", "turbo", 123, True, None):
        with pytest.raises(ValueError):
            validate_assessment_depth(bad)


def test_missing_assessment_depth_defaults_to_standard_without_rewriting_existing_state(
    tmp_path: Path,
) -> None:
    assert resolve_assessment_depth(None) == DEFAULT_ASSESSMENT_DEPTH == "standard"
    assert resolve_assessment_depth({}) == "standard"
    assert resolve_assessment_depth({"engagement": {"client": "Example"}}) == "standard"

    eng = tmp_path / "legacy-engagement"
    _write_scope(eng, include_depth_key=False, obligations=["GET /api/v1/health"])
    assert load_assessment_depth(eng) == "standard"

    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    scope_before = (eng / "scope" / "scope.yaml").read_text(encoding="utf-8")
    matrix_before = (eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8")
    assert "assessment_depth" not in scope_before

    # Re-running bootstrap/repair must not silently rewrite existing scope or coverage state.
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    assert bootstrap.check_bootstrap(eng, auto_repair=True).errors == []
    assert (eng / "scope" / "scope.yaml").read_text(encoding="utf-8") == scope_before
    assert (eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8") == matrix_before


def test_scope_gate_and_bootstrap_fail_closed_on_unknown_assessment_depth(tmp_path: Path) -> None:
    eng = tmp_path / "invalid-depth"
    _write_scope(eng, assessment_depth="ultra", obligations=["GET /api/v1/health"])

    scope_result = validate_scope(eng / "scope" / "scope.yaml")
    assert any("assessment_depth" in err for err in scope_result.errors)

    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 1
    boot_result = bootstrap.check_bootstrap(eng, auto_repair=False)
    assert any("assessment_depth" in err for err in boot_result.errors)


def test_violin_status_exposes_assessment_depth_and_provenance_summary(tmp_path: Path) -> None:
    status_tool = _tool("violin_status")

    for depth in ASSESSMENT_DEPTHS:
        eng = tmp_path / f"eng-{depth}"
        _write_scope(eng, assessment_depth=depth, obligations=["GET /api/v1/users"])
        assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id=f"s-{depth}") == 0
        payload = json.loads(status_tool({"eng_dir": str(eng)}))
        assert payload["assessment_depth"] == depth
        profile = payload["depth_profile"]
        assert profile["assessment_depth"] == depth
        assert profile["require_corroboration"] is (depth == "deep")
        assert profile["by_provenance"]["client_scope"] == 1
        assert profile["by_provenance"]["baseline_methodology"] == len(
            required_methodology_gates(depth)
        )
        if depth == "quick":
            assert profile["limitations"]
        else:
            assert profile["limitations"] == []

    bad_eng = tmp_path / "eng-invalid"
    assert bootstrap.init_engagement(bad_eng, host="10.10.10.10", session_id="s-bad") == 0
    _write_scope(bad_eng, assessment_depth="hyper")
    bad_payload = json.loads(status_tool({"eng_dir": str(bad_eng)}))
    assert bad_payload["status"] == "blocked"
    assert bad_payload["assessment_depth"] is None
    assert any(blocker["code"] == "invalid_assessment_depth" for blocker in bad_payload["blockers"])


def test_profiles_produce_materially_different_obligations_and_provenance(tmp_path: Path) -> None:
    expansions = {}
    for depth in ASSESSMENT_DEPTHS:
        eng = tmp_path / f"matrix-{depth}"
        _write_scope(
            eng,
            assessment_depth=depth,
            obligations=["POST /api/v1/auth/login", "GET /api/v1/orders"],
            require_methodology_gates=True,
        )
        _write_service_inventory(eng)
        expansions[depth] = expand_coverage_obligations(eng)

    quick_keys = set(expansions["quick"].obligation_keys)
    standard_keys = set(expansions["standard"].obligation_keys)
    deep_keys = set(expansions["deep"].obligation_keys)

    assert quick_keys < standard_keys < deep_keys
    assert all(":udp:" not in key for key in quick_keys)
    assert all("[2001:db8::1]" not in key for key in quick_keys)
    assert all(":50001:" not in key for key in quick_keys)
    assert "service:10.10.10.10:tcp:443:identification" in quick_keys
    assert "service:10.10.10.10:tcp:443:unauthenticated-access" in quick_keys

    assert any(":udp:161:" in key for key in standard_keys)
    assert any("[2001:db8::1]:tcp:8080:" in key for key in standard_keys)
    assert "service:10.10.10.10:tcp:50001:identification" in standard_keys

    assert "depth:network:exhaustive-tcp-ports" in deep_keys
    assert "depth:network:udp-discovery" in deep_keys
    assert "depth:network:ipv6-surface" in deep_keys
    assert "depth:auth:session-and-privilege-matrix" in deep_keys
    assert "depth:input:parameter-injection-matrix" in deep_keys
    assert "depth:logic:business-rule-abuse" in deep_keys
    assert "depth:client:stored-sink-verification" in deep_keys
    for key in (
        "depth:input:parameter-injection-matrix",
        "depth:logic:business-rule-abuse",
        "depth:client:stored-sink-verification",
    ):
        assert key not in quick_keys
        assert key not in standard_keys
    assert "service:10.10.10.10:tcp:443:auth-session" in deep_keys
    assert "service:10.10.10.10:tcp:50001:protocol-security" in deep_keys

    assert expansions["quick"].methodology_gates == QUICK_METHODOLOGY_GATES
    assert expansions["standard"].methodology_gates == EXPECTED_METHODOLOGY_GATES
    assert expansions["deep"].methodology_gates == EXPECTED_METHODOLOGY_GATES
    assert expansions["deep"].require_corroboration is True
    assert expansions["quick"].require_corroboration is False
    assert expansions["standard"].require_corroboration is False

    deep_provenance = {spec.key: spec.provenance for spec in expansions["deep"].obligations}
    assert deep_provenance["post /api/v1/auth/login"] == "client_scope"
    assert deep_provenance["service:10.10.10.10:tcp:443:identification"] == "discovered_surface"
    assert deep_provenance["depth:network:exhaustive-tcp-ports"] == "depth_profile"
    assert deep_provenance["depth:input:parameter-injection-matrix"] == "depth_profile"
    assert deep_provenance["depth:logic:business-rule-abuse"] == "depth_profile"
    assert deep_provenance["depth:client:stored-sink-verification"] == "depth_profile"
    assert all(
        spec.provenance == "baseline_methodology"
        for spec in expansions["deep"].methodology_obligations
    )


def test_deep_preserves_roe_and_scope_blocks_and_enforces_corroboration(tmp_path: Path) -> None:
    eng = tmp_path / "deep-roe"
    scope_data = _write_scope(
        eng,
        assessment_depth="deep",
        obligations=["GET /api/v1/health"],
        forbidden_actions=["udp-scanning", "ipv6-scanning", "exploitation"],
        excluded_ports=[22],
        confirmed=False,
    )
    _write_service_inventory(eng)
    # Add an excluded SSH service on port 22.
    with (eng / "state" / "service-inventory.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                {
                    "type": "service_observation",
                    "host": "10.10.10.10",
                    "transport": "tcp",
                    "port": 22,
                    "service": "ssh",
                    "confidence": 9,
                }
            )
            + "\n"
        )

    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0

    # Deep never bypasses scope authorization or confirmation.
    assert check_scope_authorization(scope_data, Phase.EXPLOITATION).errors
    assert validate_scope(eng / "scope" / "scope.yaml").errors

    matrix = yaml.safe_load((eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8"))[
        "coverage"
    ]
    assert matrix["depth:network:udp-discovery"]["status"] == "blocked"
    assert "guard" in matrix["depth:network:udp-discovery"]["evidence_or_reason"].lower()
    assert matrix["depth:network:ipv6-surface"]["status"] == "blocked"
    assert matrix["service:10.10.10.10:udp:161:identification"]["status"] == "blocked"
    assert matrix["service:10.10.10.10:tcp:22:identification"]["status"] == "blocked"
    assert matrix["depth:network:exhaustive-tcp-ports"]["status"] == "pending"

    # Uncorroborated negative result must be blocked in deep at disposition write & close gate.
    dispositions_tool = _tool("violin_record_dispositions")
    uncorroborated = json.loads(
        dispositions_tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/v1/health",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/health.txt",
                        "result_disposition": "negative",
                        "negative_confidence": {
                            "target_reached": True,
                            "checks_loaded": True,
                            "meaningful_observations": True,
                            "broad_automated_scan": False,
                            "corroboration": "not-required",
                        },
                    }
                ],
            }
        )
    )
    assert uncorroborated["status"] == "refused"
    assert "corroboration" in uncorroborated["error"]

    # Disposition all remaining pending obligations cleanly with corroborated negative.
    pending_entries = [
        {
            "key": key,
            "status": "tested",
            "evidence_or_reason": "evidence/vuln-research/corroborated.txt",
            "result_disposition": "negative",
            "negative_confidence": {
                "target_reached": True,
                "checks_loaded": True,
                "meaningful_observations": True,
                "broad_automated_scan": True,
                "corroboration": "manual-probe",
            },
        }
        for key, cell in matrix.items()
        if cell["status"] == "pending"
    ]
    for offset in range(0, len(pending_entries), 25):
        batch = pending_entries[offset : offset + 25]
        resp = json.loads(
            dispositions_tool({"eng_dir": str(eng), "document": "coverage", "entries": batch})
        )
        assert resp["status"] == "ok"

    _validate_phase_exit(eng, "PT-030", "[x]")
    scorer_result = score_engagement(eng)
    assert scorer_result["coverage"]["complete"] is True
    assert scorer_result["assessment_depth"] == "deep"


def test_quick_report_includes_explicit_limitations_notice_and_provenance(tmp_path: Path) -> None:
    eng = tmp_path / "quick-report"
    _write_scope(eng, assessment_depth="quick", obligations=["GET /api/v1/orders"])
    _write_sample_finding(eng)

    report_path = generate_report_md(eng, target="https://app.example.test")
    findings_yaml_path = generate_findings_yaml(eng)
    report_text = report_path.read_text(encoding="utf-8")
    findings_yaml = yaml.safe_load(findings_yaml_path.read_text(encoding="utf-8"))

    assert "- **Assessment Depth:** `quick`" in report_text
    assert "## Limitations" in report_text
    assert "bounded" in report_text.lower()
    assert "cannot be reported as exhaustive" in report_text.lower()
    assert "## Coverage & Obligation Provenance" in report_text
    assert "`client_scope`" in report_text
    assert findings_yaml["assessment_depth"] == "quick"
    assert findings_yaml["obligation_provenance"]["by_provenance"]["client_scope"] == 1
    assert findings_yaml["limitations"]

    # Standard reports must not attach the quick-only Limitations banner.
    std_eng = tmp_path / "std-report"
    _write_scope(std_eng, assessment_depth="standard", obligations=["GET /api/v1/orders"])
    _write_sample_finding(std_eng)
    std_report = generate_report_md(std_eng, target="https://app.example.test").read_text(
        encoding="utf-8"
    )
    assert "- **Assessment Depth:** `standard`" in std_report
    assert "## Limitations" not in std_report


def test_deep_input_logic_and_client_obligations_respect_roe_forbidden_actions(
    tmp_path: Path,
) -> None:
    eng = tmp_path / "deep-input-logic-client-roe"
    _write_scope(
        eng,
        assessment_depth="deep",
        obligations=["GET /api/v1/health"],
        forbidden_actions=["injection testing", "business logic abuse", "stored xss testing"],
        confirmed=True,
    )
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0

    matrix = yaml.safe_load((eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8"))[
        "coverage"
    ]
    for key in (
        "depth:input:parameter-injection-matrix",
        "depth:logic:business-rule-abuse",
        "depth:client:stored-sink-verification",
    ):
        assert matrix[key]["status"] == "blocked", key
        assert "guard" in matrix[key]["evidence_or_reason"].lower(), matrix[key]


def test_mid_engagement_depth_change_is_auditable_and_non_mutating(tmp_path: Path) -> None:
    eng = tmp_path / "audit-change"
    _write_scope(eng, assessment_depth="standard", obligations=["GET /api/v1/orders"])
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    scope_before = (eng / "scope" / "scope.yaml").read_text(encoding="utf-8")
    matrix_before = (eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8")

    with pytest.raises(ValueError):
        record_depth_change(
            eng,
            previous_depth="standard",
            new_depth="standard",
            reason="no-op",
            approved_by="client",
        )
    with pytest.raises(ValueError):
        record_depth_change(
            eng,
            previous_depth="standard",
            new_depth="deep",
            reason="   ",
            approved_by="client",
        )
    with pytest.raises(ValueError):
        record_depth_change(
            eng,
            previous_depth="standard",
            new_depth="unknown",
            reason="expand",
            approved_by="client",
        )

    entry = record_depth_change(
        eng,
        previous_depth="standard",
        new_depth="deep",
        reason="Client approved deeper UDP/IPv6 and auth-session sweep after triage",
        approved_by="Security Lead",
    )
    validated = DepthChangeRecord.model_validate(entry)
    assert validated.previous_depth == "standard"
    assert validated.new_depth == "deep"

    # Logging never silently rewrites scope.yaml or coverage-matrix.yaml.
    assert (eng / "scope" / "scope.yaml").read_text(encoding="utf-8") == scope_before
    assert (eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8") == matrix_before

    history = read_depth_changes(eng)
    assert len(history) == 1
    assert history[0]["approved_by"] == "Security Lead"

    status_payload = json.loads(_tool("violin_status")({"eng_dir": str(eng)}))
    assert status_payload["depth_profile"]["depth_changes_count"] == 1
    assert status_payload["depth_profile"]["latest_depth_change"]["new_depth"] == "deep"

    _write_sample_finding(eng)
    report_text = generate_report_md(eng, target="https://app.example.test").read_text(
        encoding="utf-8"
    )
    assert "### Mid-Engagement Depth Changes" in report_text
    assert "Security Lead" in report_text


def test_duck_store_and_scope_template_pin_standard_and_score_parity(tmp_path: Path) -> None:
    duck_scope = yaml.safe_load(
        (REPO_ROOT / "benchmark" / "targets" / "duck-store" / "scope.yaml").read_text(
            encoding="utf-8"
        )
    )
    template_scope = yaml.safe_load(
        (REPO_ROOT / "skills" / "pentest" / "templates" / "scope-template.yaml").read_text(
            encoding="utf-8"
        )
    )
    assert duck_scope["engagement"]["assessment_depth"] == "standard"
    assert template_scope["engagement"]["assessment_depth"] == "standard"
    assert resolve_assessment_depth(duck_scope) == "standard"
    assert resolve_assessment_depth(template_scope) == "standard"

    # Verify host scorer obligation parity with depth_profiles across quick, standard, deep.
    for depth in ASSESSMENT_DEPTHS:
        eng = tmp_path / f"scorer-{depth}"
        _write_scope(
            eng,
            assessment_depth=depth,
            obligations=["GET /api/v1/users"],
            require_methodology_gates=True,
        )
        _write_service_inventory(eng)
        assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0

        expansion = expand_coverage_obligations(eng)
        matrix = {
            key: {
                "status": "tested",
                "evidence_or_reason": "evidence/vuln-research/probe.txt",
                "result_disposition": "negative",
                "negative_confidence": {
                    "target_reached": True,
                    "checks_loaded": True,
                    "meaningful_observations": True,
                    "broad_automated_scan": True,
                    "corroboration": "second-technique",
                },
            }
            for key in expansion.obligation_keys
        }
        (eng / "state" / "coverage-matrix.yaml").write_text(
            yaml.safe_dump({"coverage": matrix}, sort_keys=False), encoding="utf-8"
        )
        gates = {
            gate: {"status": "tested", "evidence_or_reason": "evidence/vuln-research/gate.txt"}
            for gate in expansion.methodology_gates
        }
        (eng / "state" / "methodology-gates.yaml").write_text(
            yaml.safe_dump({"gates": gates}, sort_keys=False), encoding="utf-8"
        )
        (eng / "state" / "ptt.md").write_text(
            (eng / "state" / "ptt.md")
            .read_text(encoding="utf-8")
            .replace("| PT-030 | [ ] |", "| PT-030 | [~] |"),
            encoding="utf-8",
        )

        # Both close gate and benchmark scorer agree on completeness & totals.
        _validate_phase_exit(eng, "PT-030", "[x]")
        scored = score_engagement(eng)
        assert scored["assessment_depth"] == depth
        assert scored["coverage"] == {
            "complete": True,
            "completed": len(expansion.obligation_keys),
            "total": len(expansion.obligation_keys),
            "percent": 100.0,
        }
        assert scored["methodology"] == {
            "complete": True,
            "completed": len(expansion.methodology_gates),
            "total": len(expansion.methodology_gates),
            "percent": 100.0,
        }
