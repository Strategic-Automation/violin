"""Tests for deterministic finding fingerprinting and untrusted-output framing."""

from __future__ import annotations

from plugins.violin_guard.core.evidence.finding_fingerprint import compute_finding_fingerprint


def test_fingerprint_collapses_reworded_duplicate_with_same_class_host_endpoint_param() -> None:
    fp_a = compute_finding_fingerprint(
        title="SQL injection in color filter",
        summary="GET https://app.example/api/products?color=red&sort=asc returned SQL error",
    )
    fp_b = compute_finding_fingerprint(
        title="Blind SQLi (CWE-89) on product search",
        summary="Affected URL: https://APP.EXAMPLE/api/products/?sort=desc&color=blue",
    )
    assert fp_a.startswith("fp:") and len(fp_a) == 35
    assert fp_a == fp_b


def test_fingerprint_distinguishes_different_endpoints_hosts_or_classes() -> None:
    base = compute_finding_fingerprint(
        title="SQLi on products",
        summary="GET https://app.example/api/products?color=red",
    )
    diff_path = compute_finding_fingerprint(
        title="SQLi on orders",
        summary="GET https://app.example/api/orders?color=red",
    )
    diff_host = compute_finding_fingerprint(
        title="SQLi on products",
        summary="GET https://other.example/api/products?color=red",
    )
    diff_class = compute_finding_fingerprint(
        title="XSS on products",
        summary="GET https://app.example/api/products?color=red",
    )
    assert len({base, diff_path, diff_host, diff_class}) == 4


def test_fingerprint_returns_empty_when_any_axis_is_ambiguous() -> None:
    assert compute_finding_fingerprint(title="Interesting bug", summary="No URL here") == ""
    assert compute_finding_fingerprint(title="SQLi", summary="No URL or host") == ""
    assert compute_finding_fingerprint(title="SQLi", summary="Seen on https://app.example/") == ""
