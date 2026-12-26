"""Regression tests for route_diagnostics split, IPv6 canonicalization, and cached scope reads."""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.violin_guard.core.commands import route_diagnostics, targets
from plugins.violin_guard.core.engagement import state
from plugins.violin_guard.gates.command import CheckCommandArgs, check_command


def test_route_diagnostics_reexported_and_ipv6_canonicalization() -> None:
    assert targets.lookup_local_route is route_diagnostics.lookup_local_route
    assert targets.diagnose_callback_route is route_diagnostics.diagnose_callback_route
    assert targets.RouteProvider is route_diagnostics.RouteProvider
    assert route_diagnostics._canonical_host("[::1]") == "::1"

    diag = route_diagnostics.diagnose_callback_route(
        {
            "targets": {"ip_addresses": ["2001:db8::1"]},
            "assessment_hosts": {"callback_hosts": ["2001:0db8::2"]},
            "exclusions": {"ip_addresses": ["2001:db8::2"]},
        },
        route_provider=lambda _dest: {"source_ip": "2001:db8::2", "interface": "tun0"},
    )
    assert diag["authorized"] is False
    assert diag["matched"] is False
    assert any("exclusions win" in w for w in diag["warnings"])


def test_read_scope_yaml_cache_invalidates_on_content_change(tmp_path: Path) -> None:
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text("engagement:\n  name: one\n", encoding="utf-8")
    data1, err1 = targets.read_scope_yaml(scope_path)
    assert err1 is None and data1 == {"engagement": {"name": "one"}}

    scope_path.write_text("engagement:\n  name: two-longer\n", encoding="utf-8")
    data2, err2 = targets.read_scope_yaml(scope_path)
    assert err2 is None and data2 == {"engagement": {"name": "two-longer"}}


def test_check_command_validates_scope_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "scope").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "scope" / "scope.yaml").write_text(
        "engagement:\n"
        "  name: cache-test\n"
        "authorized_parties:\n"
        "  - op\n"
        "authorisation:\n"
        "  confirmed: true\n"
        "  operator: op\n"
        "  ticket: T-1\n"
        "rules_of_engagement:\n"
        "  allowed_actions:\n"
        "    - active_recon\n"
        "targets:\n"
        "  domains:\n"
        "    - target.example\n",
        encoding="utf-8",
    )
    state.record_session_id(tmp_path, "sess-1")
    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: RECON\n- [~] PT-001: Test\n", encoding="utf-8"
    )

    calls = 0
    real_safe_load = targets.yaml.safe_load

    def counted_safe_load(stream):
        nonlocal calls
        calls += 1
        return real_safe_load(stream)

    targets._clear_scope_cache()
    monkeypatch.setattr(targets.yaml, "safe_load", counted_safe_load)
    check_command(
        CheckCommandArgs(
            command="curl -isS https://target.example/",
            phase="RECON",
            eng_dir=str(tmp_path),
            target="https://target.example/",
        )
    )
    assert calls == 1
