"""Wave 2 regression tests for CIDR callback diagnostics and skill policy routes."""

from __future__ import annotations

import subprocess

import pytest

from plugins.violin_guard.core.commands import route_diagnostics
from plugins.violin_guard.core.skills import skill_policy


def test_diagnose_callback_route_preserves_cidr_and_matches_member_ip() -> None:
    scope = {
        "targets": {"ip_addresses": ["10.20.30.40"]},
        "assessment_hosts": {"callback_hosts": ["10.10.14.0/24"]},
    }
    report = route_diagnostics.diagnose_callback_route(
        scope,
        target_host="10.20.30.40",
        route_provider=lambda _dest: {
            "available": True,
            "source_ip": "10.10.14.5",
            "interface": "tun0",
        },
    )
    assert report["authorized_callback_hosts"] == ["10.10.14.0/24"]
    assert report["authorized"] is True
    assert report["matched"] is True

    # Bracketed IPv6 CIDR preserves prefix length.
    assert route_diagnostics._canonical_callback_entry("[2001:db8::]/32") == "2001:db8::/32"

    # Proposed CIDR requires source IP inside THAT specific proposed CIDR.
    cidr_report = route_diagnostics.diagnose_callback_route(
        {
            "targets": {"ip_addresses": ["10.20.30.40"]},
            "assessment_hosts": {"callback_hosts": ["10.10.14.0/24", "10.10.15.0/24"]},
        },
        target_host="10.20.30.40",
        proposed_callback="10.10.15.0/24",
        route_provider=lambda _dest: {
            "available": True,
            "source_ip": "10.10.14.5",
            "interface": "tun0",
        },
    )
    assert cidr_report["authorized"] is True
    assert cidr_report["matched"] is False


def test_windows_route_lookup_surfaces_powershell_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _which(name: str) -> str | None:
        if name == "pwsh":
            return "pwsh"
        return None

    def _run(*_args, **_kwargs):
        return subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="Find-NetRoute access denied"
        )

    monkeypatch.setattr(route_diagnostics.shutil, "which", _which)
    monkeypatch.setattr(route_diagnostics.subprocess, "run", _run)
    res = route_diagnostics._lookup_windows_route("10.20.30.40", "10.20.30.40")
    assert res["available"] is False
    assert "Find-NetRoute access denied" in (res["reason"] or "")


def test_skill_policy_supply_chain_prefers_specialist_over_pentest() -> None:
    skill, matched_key = skill_policy._infer_skill_from_text("supply-chain")
    assert (skill, matched_key) == ("oss-forensics", "supply-chain")


def test_compute_routing_advisory_reports_dynamic_interactive_tool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(
        skill_policy._NON_INTERACTIVE_TOOL_ADVISORIES,
        "custom-tty-tool",
        "Use non-interactive alternative.",
    )
    advisory = skill_policy.compute_routing_advisory(
        phase="EXPLOITATION",
        active_skill="pentest",
        technique="custom-tty-tool",
        execution_channel="non-interactive",
    )
    assert advisory is not None
    assert advisory["rebind_required"] is False
    assert "custom-tty-tool" in advisory["routing_basis"]
    assert "evil-winrm" not in advisory["routing_basis"]
