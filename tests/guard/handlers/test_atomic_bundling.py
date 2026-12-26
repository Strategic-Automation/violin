"""Regression tests for generic finding-bundling warnings and unreported hypothesis count gate."""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard.core.evidence.findings import bundling_warnings


def test_bundling_warnings_flag_common_multi_flaw_titles() -> None:
    assert bundling_warnings("Unauth product tamper via POST/PUT /api/v1/products")
    assert bundling_warnings("Unauth PII exposure via GET /api/v1/users/ and /api/v1/users/{uuid}")
    assert bundling_warnings(
        "Server-Side Request Forgery via /api/v1/uploads/fetch-url and import-from-url"
    )
    assert bundling_warnings("SQL injection in GET /api/v1/items (color and sort parameters)")
    assert bundling_warnings("SQL injection in GET /api/v1/items (color/sort)")
    assert bundling_warnings("Checkout business-logic abuse (price/quantity/coupon tamper)")
    assert bundling_warnings("Accepts internal, expired, exhausted and reusable coupons")


def test_bundling_warnings_allow_atomic_single_flaw_titles() -> None:
    assert (
        bundling_warnings(
            "SQL injection in `color` parameter of GET /api/v1/products/filter/by-color"
        )
        == []
    )
    assert bundling_warnings("SSRF via GET /api/v1/uploads/fetch-url") == []
    assert bundling_warnings("IDOR/BOLA on GET /api/v1/users/{uuid}") == []
    assert (
        bundling_warnings(
            "Privilege escalation via mass assignment of `role` on PUT /api/v1/users/me/profile"
        )
        == []
    )


def test_recon_exit_requires_exhaustive_web_artifacts(tmp_path: Path) -> None:
    import pytest

    from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit

    (tmp_path / "scope").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "evidence" / "recon").mkdir(parents=True)
    (tmp_path / "scope" / "scope.yaml").write_text(
        "targets:\n  urls:\n    - https://example.test\nengagement:\n  assessment_depth: standard\n",
        encoding="utf-8",
    )
    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n| PT-101 | [~] | Recon | pentest | x |\n",
        encoding="utf-8",
    )
    (tmp_path / "hypotheses.md").write_text("# Hypotheses\n", encoding="utf-8")
    (tmp_path / "evidence" / "recon" / "openapi.json").write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="RECON cannot close yet"):
        _validate_phase_exit(tmp_path, "PT-101", "[x]")

    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-101 | [~] | Recon | pentest | x |\n"
        "| PT-102 | [ ] | Port and TLS scan | pentest | x |\n",
        encoding="utf-8",
    )
    (tmp_path / "evidence" / "recon" / "dns-enum.txt").write_text("A 1.2.3.4", encoding="utf-8")
    (tmp_path / "evidence" / "recon" / "app.bundle.js").write_text("// js", encoding="utf-8")
    (tmp_path / "evidence" / "recon" / "options-methods.txt").write_text("ALLOW:", encoding="utf-8")
    (tmp_path / "evidence" / "recon" / "nmap-tls.txt").write_text("443/tcp", encoding="utf-8")
    (tmp_path / "evidence" / "recon" / "mcp-probe.txt").write_text("absent", encoding="utf-8")
    (tmp_path / "state" / "component-inventory.jsonl").write_text(
        '{"layer": "api", "name": "rest-api", "entrypoint": "/api/v1"}\n', encoding="utf-8"
    )
    _validate_phase_exit(tmp_path, "PT-101", "[x]")


def test_recon_exit_network_scope_skips_web_only_checks(tmp_path: Path) -> None:
    import pytest

    from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit

    (tmp_path / "scope").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "evidence" / "recon").mkdir(parents=True)
    (tmp_path / "evidence" / "executions").mkdir(parents=True)
    (tmp_path / "evidence" / "executions" / "001.json").write_text("{}", encoding="utf-8")
    (tmp_path / "scope" / "scope.yaml").write_text(
        "targets:\n  ip_addresses:\n    - 10.10.10.10\nengagement:\n  assessment_depth: standard\n",
        encoding="utf-8",
    )
    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n| PT-101 | [~] | Recon | pentest | x |\n",
        encoding="utf-8",
    )
    (tmp_path / "hypotheses.md").write_text("# Hypotheses\n", encoding="utf-8")

    with pytest.raises(ValueError, match="RECON cannot close yet"):
        _validate_phase_exit(tmp_path, "PT-101", "[x]")

    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-101 | [~] | Recon | pentest | x |\n"
        "| PT-102 | [ ] | Port scan | pentest | x |\n",
        encoding="utf-8",
    )
    (tmp_path / "evidence" / "recon" / "nmap-ports.txt").write_text("22/tcp", encoding="utf-8")
    _validate_phase_exit(tmp_path, "PT-101", "[x]")
