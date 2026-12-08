"""Deterministic regression tests for scope-supplied credentials, business-logic routing, and stored-XSS sink gates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from benchmark.score import score_engagement
from plugins.violin_guard import handlers
from plugins.violin_guard.core.engagement import bootstrap, dispositions, hypotheses, state
from plugins.violin_guard.core.engagement.disposition_policy import (
    collect_coverage_obligations,
    evaluate_dispositions,
)
from plugins.violin_guard.core.engagement.service_inventory import (
    business_logic_obligations,
    business_logic_work_items,
    classify_business_logic_surface,
    credential_obligations,
    discover_business_logic_work_items,
)
from plugins.violin_guard.core.evidence import history
from plugins.violin_guard.core.skills.skill_policy import (
    compute_routing_advisory,
    resolve_skill_route,
)
from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit
from tests.guard.receipt_fixture import bind_active_task, record_started_command


def _write_scope(engagement: Path, scope_data: dict) -> Path:
    scope_path = engagement / "scope" / "scope.yaml"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    return scope_path


def test_bootstrap_creates_credential_obligations_and_gate_requires_dispositions(
    tmp_path: Path,
) -> None:
    engagement = tmp_path / "engagement"
    _write_scope(
        engagement,
        {
            "targets": {"urls": ["https://app.example.test:8443"], "ip_addresses": []},
            "authorized_parties": ["lab owner"],
            "rules_of_engagement": {"allowed_actions": ["recon", "vulnerability research"]},
            "authorisation": {"confirmed": True},
            "engagement": {"date": "2026-01-01", "audit_mode": True},
            "credentials": [
                {"username": "Alice", "password": "pw1"},
                {"user": "bob", "pass": "pw2", "host": "admin.example.test"},
            ],
        },
    )

    assert bootstrap.init_engagement(engagement, host="app.example.test") == 0

    matrix = yaml.safe_load(
        (engagement / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8")
    )
    coverage = matrix["coverage"]
    expected = {
        "credential:alice@app.example.test",
        "credential:bob@admin.example.test",
    }
    assert set(coverage) == expected
    assert {cell["status"] for cell in coverage.values()} == {"pending"}

    # Cannot close VULN_RESEARCH while credential obligations remain pending.
    with pytest.raises(ValueError, match="undispositioned coverage"):
        _validate_phase_exit(engagement, "PT-030", "[x]")

    # Dispositioning only one credential still blocks closeout and names the missing one.
    dispositions.record_dispositions(
        engagement,
        document="coverage",
        entries=[
            {
                "key": "credential:alice@app.example.test",
                "status": "tested",
                "evidence_or_reason": "evidence/vuln-research/alice-login.txt",
            }
        ],
    )
    with pytest.raises(ValueError, match="credential:bob@admin.example.test"):
        _validate_phase_exit(engagement, "PT-030", "[x]")

    # Dispositioning all credential obligations satisfies the close gate.
    dispositions.record_dispositions(
        engagement,
        document="coverage",
        entries=[
            {
                "key": "credential:bob@admin.example.test",
                "status": "tested",
                "evidence_or_reason": "evidence/vuln-research/bob-login.txt",
            }
        ],
    )
    _validate_phase_exit(engagement, "PT-030", "[x]")


def test_credential_obligations_support_auth_and_accounts_schemas() -> None:
    scope = {
        "targets": {"domains": ["portal.example.test"]},
        "accounts": {
            "admin": {"password": "pw1"},
            "svc": {"username": "service_acct", "secret": "pw2"},
        },
        "auth": {
            "type": "oauth2",
            "issuer": "https://auth.example.test",
            "credentials": {"analyst": "pw3"},
        },
        "engagement": {
            "credentials": [{"username": ""}, {"user": "   "}, {"username": "Auditor"}],
        },
    }
    assert credential_obligations(scope) == (
        "credential:admin@portal.example.test",
        "credential:analyst@portal.example.test",
        "credential:auditor@portal.example.test",
        "credential:service_acct@portal.example.test",
    )


def test_scope_without_credentials_creates_zero_credential_obligations(
    tmp_path: Path,
) -> None:
    engagement = tmp_path / "engagement"
    _write_scope(
        engagement,
        {
            "targets": {"ip_addresses": ["10.10.10.20"], "in_scope_urls": []},
            "authorized_parties": ["lab owner"],
            "rules_of_engagement": {"allowed_actions": ["recon"]},
            "authorisation": {"confirmed": True},
            "engagement": {"date": "2026-01-01"},
            "auth": {"type": "bearer", "token_type": "jwt"},
            "credentials": [],
        },
    )

    assert (
        credential_obligations(
            yaml.safe_load((engagement / "scope" / "scope.yaml").read_text(encoding="utf-8"))
        )
        == ()
    )
    assert bootstrap.init_engagement(engagement, host="10.10.10.20") == 0

    matrix_text = (engagement / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8")
    assert "credential:" not in matrix_text
    _validate_phase_exit(engagement, "PT-030", "[x]")


def test_benchmark_scorer_obligation_parity_with_scope_credentials(tmp_path: Path) -> None:
    engagement = tmp_path / "engagement"
    scope_data = {
        "targets": {"urls": ["https://shop.example.test"]},
        "authorized_parties": ["operator"],
        "rules_of_engagement": {"allowed_actions": ["recon", "vulnerability research"]},
        "authorisation": {"confirmed": True},
        "engagement": {
            "date": "2026-01-01",
            "audit_mode": True,
            "coverage_obligations": ["POST /api/v1/login"],
        },
        "credentials": {"admin": "pw1", "member": "pw2"},
    }
    _write_scope(engagement, scope_data)
    assert bootstrap.init_engagement(engagement, host="shop.example.test") == 0

    expected_obligations = collect_coverage_obligations(scope_data, engagement=engagement)
    assert set(expected_obligations) == {
        "post /api/v1/login",
        "credential:admin@shop.example.test",
        "credential:member@shop.example.test",
    }

    # Only the route obligation is dispositioned -> both close gate and scorer fail.
    dispositions.record_dispositions(
        engagement,
        document="coverage",
        entries=[
            {
                "key": "post /api/v1/login",
                "status": "tested",
                "evidence_or_reason": "evidence/vuln-research/login.txt",
            }
        ],
    )
    partial_matrix = yaml.safe_load(
        (engagement / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8")
    )["coverage"]
    expected_eval = evaluate_dispositions(partial_matrix, obligations=expected_obligations)
    partial_score = score_engagement(engagement)
    assert partial_score["coverage"]["complete"] is False
    assert partial_score["coverage"]["completed"] == expected_eval.completed == 1
    assert partial_score["coverage"]["total"] == expected_eval.total
    with pytest.raises(ValueError, match="credential:"):
        _validate_phase_exit(engagement, "PT-030", "[x]")

    # Dispositioning both credential obligations brings close gate and scorer to 100% parity.
    dispositions.record_dispositions(
        engagement,
        document="coverage",
        entries=[
            {
                "key": "credential:admin@shop.example.test",
                "status": "tested",
                "evidence_or_reason": "evidence/vuln-research/admin-cred.txt",
            },
            {
                "key": "credential:member@shop.example.test",
                "status": "tested",
                "evidence_or_reason": "evidence/vuln-research/member-cred.txt",
            },
        ],
    )
    _validate_phase_exit(engagement, "PT-030", "[x]")
    full_score = score_engagement(engagement)
    assert full_score["coverage"] == {
        "complete": True,
        "completed": 3,
        "total": 3,
        "percent": 100.0,
    }


@pytest.mark.parametrize(
    ("surface", "expected_class"),
    [
        ("POST /api/v1/account-credit/transfer", "account-credit"),
        ("POST /api/v1/referrals/claim", "referral"),
        ("POST /api/v1/rewards/redeem", "reward"),
        ("GET /api/v1/loyalty/tier", "loyalty"),
        ("POST /api/v1/gift-cards/apply", "gift-card"),
        ("POST /api/v1/points/convert", "points"),
    ],
)
def test_recon_business_logic_surfaces_produce_work_items_and_routes(
    surface: str, expected_class: str
) -> None:
    assert classify_business_logic_surface(surface) == expected_class

    work_items = business_logic_work_items([{"host": "app.example.test", "surface": surface}])
    assert len(work_items) == 3
    assert {item.skill for item in work_items} == {"business-logic"}
    assert {item.surface_class for item in work_items} == {expected_class}
    assert {item.vuln_class for item in work_items} == {"workflow-state-abuse"}

    # Skill policy deterministically routes the surface class and technique hints to business-logic.
    source_decision = resolve_skill_route("recon", candidate_source=expected_class)
    assert source_decision.selected == "business-logic"
    assert source_decision.allowed == ("business-logic",)

    advisory = compute_routing_advisory(
        phase="RECON",
        active_skill="pentest",
        technique=f"probe {expected_class} state transition",
    )
    assert advisory is not None
    assert advisory["recommended_skill"] == "business-logic"


@pytest.mark.parametrize(
    "unrelated_surface",
    [
        "GET /api/v1/health/checkpoint",
        "GET /api/v1/endpoint/status",
        "POST /api/v1/credentials/rotate",
        "GET /api/v1/users/profile",
    ],
)
def test_unrelated_surfaces_do_not_trigger_business_logic_classification(
    unrelated_surface: str,
) -> None:
    assert classify_business_logic_surface(unrelated_surface) is None
    assert business_logic_work_items([unrelated_surface]) == ()
    assert business_logic_obligations([unrelated_surface]) == ()


def test_recon_inventory_surfaces_wire_into_status_and_coverage_parity(tmp_path: Path) -> None:
    engagement = tmp_path / "engagement"
    _write_scope(
        engagement,
        {
            "targets": {"urls": ["https://app.example.test"]},
            "authorized_parties": ["lab owner"],
            "rules_of_engagement": {"allowed_actions": ["recon", "vulnerability research"]},
            "authorisation": {"confirmed": True},
            "engagement": {"date": "2026-01-01", "audit_mode": True},
        },
    )
    assert bootstrap.init_engagement(engagement, host="app.example.test") == 0
    state.record_session_id(engagement, "session-bl")

    (engagement / "state" / "service-inventory.jsonl").write_text(
        json.dumps(
            {
                "type": "surface_observation",
                "host": "app.example.test",
                "method": "POST",
                "surface": "/api/v1/loyalty/points/redeem",
                "description": "Loyalty points redemption flow",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    items = discover_business_logic_work_items(engagement)
    assert len(items) == 3
    assert all(item.skill == "business-logic" for item in items)

    status_payload = json.loads(handlers.handle_status({"eng_dir": str(engagement)}))
    assert status_payload["business_logic_work_items"] == [item.to_dict() for item in items]

    # Close gate and host scorer require dispositions for the discovered surface checks.
    obligations = collect_coverage_obligations(
        yaml.safe_load((engagement / "scope" / "scope.yaml").read_text(encoding="utf-8")),
        engagement=engagement,
    )
    assert set(obligations) == {item.key for item in items}
    eval_missing = evaluate_dispositions({}, obligations=obligations)
    assert not eval_missing.complete
    assert score_engagement(engagement)["coverage"]["complete"] is False


def test_stored_xss_gate_blocks_reflected_only_closeout_and_allows_rendered_sink_check(
    tmp_path: Path,
) -> None:
    engagement = tmp_path / "engagement"
    assert bootstrap.init_engagement(engagement, host="app.example.test") == 0
    state.record_session_id(engagement, "session-xss")
    board = engagement / "hypotheses.md"

    hypotheses.update_hypothesis(
        board,
        id="001",
        title="Stored XSS in profile bio",
        status="Candidate",
        phase="VULN_RESEARCH",
        target="app.example.test",
        vuln_class="xss",
    )

    # 1. Hypothesis rejection from reflected-only / submission-only POST probe must be blocked.
    with pytest.raises(ValueError, match="rendered-sink confirmation"):
        hypotheses.update_hypothesis(
            board,
            id="001",
            status="Rejected",
            verification_status="syntax_confirmed",
            test_command='curl -X POST https://app.example.test/api/profile -d \'{"bio":"<script>alert(1)</script>"}\'',
            test_response="HTTP/1.1 200 OK; JSON echoed input without HTML content-type",
            rejection_reason="Reflected-only probe returned JSON response so no XSS executes",
        )

    # 2. Batch review negative closeout without rendered-sink confirmation must also be blocked.
    ptt_path = engagement / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace("| PT-030 | [ ] |", "| PT-030 | [~] |"),
        encoding="utf-8",
    )
    bind_active_task(
        engagement,
        "session-xss",
        skill="web-app",
        hypothesis_id="H-001",
        vulnerability_class="xss",
    )
    cmd = "curl -X POST https://app.example.test/api/profile"
    history.append_history(engagement, cmd, "VULN_RESEARCH", 0)
    record_started_command(
        engagement,
        cmd,
        phase="VULN_RESEARCH",
        task_id="PT-030",
    )

    blocked_review = json.loads(
        handlers.handle_review_batch(
            {
                "eng_dir": str(engagement),
                "id": "PT-030",
                "status": "[x]",
                "note": "Checked POST JSON response only; reflected-only probe showed JSON",
                "outcome": "rejected",
                "result_disposition": "negative",
                "negative_confidence": {
                    "target_reached": True,
                    "checks_loaded": True,
                    "meaningful_observations": True,
                    "corroboration": "manual-probe",
                },
            }
        )
    )
    assert blocked_review["status"] == "blocked"
    assert "rendered-sink" in blocked_review["error"]

    # 3. Updating hypothesis with explicit rendered-sink confirmation permits rejection & closeout.
    updated = hypotheses.update_hypothesis(
        board,
        id="001",
        status="Rejected",
        verification_status="syntax_confirmed",
        test_command=(
            "POST /api/profile with <script> marker, then GET /users/alice rendered HTML "
            "and verify DOM sink via headless browser"
        ),
        test_response=(
            "Rendered HTML at /users/alice escaped marker as &lt;script&gt;; "
            "rendered-sink check confirmed textContent only and zero script execution"
        ),
        rejection_reason=(
            "Rendered-sink confirmation completed on /users/alice HTML view: stored input is "
            "HTML-entity encoded at the rendered sink"
        ),
    )
    assert updated.canonical_status() == "Rejected"

    allowed_review = json.loads(
        handlers.handle_review_batch(
            {
                "eng_dir": str(engagement),
                "id": "PT-030",
                "status": "[x]",
                "note": "Rendered-sink check confirmed HTML encoding on /users/alice",
                "outcome": "rejected",
                "result_disposition": "negative",
                "negative_confidence": {
                    "target_reached": True,
                    "checks_loaded": True,
                    "meaningful_observations": True,
                    "corroboration": "manual-probe",
                },
            }
        )
    )
    assert allowed_review["status"] == "ok"
    assert allowed_review["task_status"] == "[x]"


def test_non_stored_xss_hypotheses_remain_unaffected(tmp_path: Path) -> None:
    engagement = tmp_path / "engagement"
    assert bootstrap.init_engagement(engagement, host="app.example.test") == 0
    board = engagement / "hypotheses.md"

    reflected = hypotheses.update_hypothesis(
        board,
        id="001",
        title="Reflected XSS in search query",
        status="Rejected",
        phase="VULN_RESEARCH",
        target="app.example.test",
        vuln_class="xss",
        verification_status="syntax_confirmed",
        test_command="curl -sS 'https://app.example.test/search?q=<script>alert(1)</script>'",
        test_response="HTTP/1.1 200 OK; &lt;script&gt;alert(1)&lt;/script&gt;",
        rejection_reason="Reflected query parameter is HTML-entity encoded",
    )
    sqli = hypotheses.update_hypothesis(
        board,
        id="002",
        title="SQLi in filter endpoint",
        status="Rejected",
        phase="VULN_RESEARCH",
        target="app.example.test",
        vuln_class="sqli",
        verification_status="syntax_confirmed",
        test_command="curl -sS 'https://app.example.test/items?color=red%27'",
        test_response="HTTP/1.1 200 OK; parameterized query returns empty array",
        rejection_reason="Input is safely parameterized",
    )
    assert reflected.canonical_status() == "Rejected"
    assert sqli.canonical_status() == "Rejected"
    _validate_phase_exit(engagement, "PT-030", "[x]")
