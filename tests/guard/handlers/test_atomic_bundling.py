"""Regression tests for generic finding-bundling warnings and unreported hypothesis count gate."""

from __future__ import annotations

from plugins.violin_guard.core.evidence.findings import bundling_warnings


def test_bundling_warnings_flag_common_multi_flaw_titles() -> None:
    assert bundling_warnings("Unauth product tamper via POST/PUT /api/v1/products")
    assert bundling_warnings("Unauth PII exposure via GET /api/v1/users/ and /api/v1/users/{uuid}")
    assert bundling_warnings("SQL injection in GET /api/v1/items (color and sort parameters)")
    assert bundling_warnings("Accepts internal, expired, exhausted and reusable coupons")


def test_bundling_warnings_allow_atomic_single_flaw_titles() -> None:
    assert (
        bundling_warnings(
            "SQL injection in `color` parameter of GET /api/v1/products/filter/by-color"
        )
        == []
    )
    assert bundling_warnings("SSRF via GET /api/v1/uploads/fetch-url") == []
    assert (
        bundling_warnings(
            "Privilege escalation via mass assignment of `role` on PUT /api/v1/users/me/profile"
        )
        == []
    )
