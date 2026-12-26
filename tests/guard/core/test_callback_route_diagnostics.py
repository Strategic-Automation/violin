"""Tests for route-aware callback diagnostics on target and status tools."""

from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from plugins.violin_guard import handlers
from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.commands.targets import (
    diagnose_callback_route,
    lookup_local_route,
)


def _forbid_network_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure local routing diagnostics never open sockets or send packets."""

    def _boom(*args, **kwargs):  # pragma: no cover - must never be called
        raise AssertionError("callback route diagnostics must not open network sockets")

    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)


def _base_scope(*, callback_hosts: list[str] | None = None, ipv6: bool = False) -> dict:
    scope: dict = {
        "targets": {
            "ip_addresses": ["2001:db8::10"] if ipv6 else ["10.10.10.10"],
        },
        "authorized_parties": ["lab owner"],
        "authorisation": {"confirmed": True},
        "rules_of_engagement": {"allowed_actions": ["exploit validation"]},
        "engagement": {"date": "2026-12-08"},
    }
    if callback_hosts is not None:
        scope["assessment_hosts"] = {"callback_hosts": callback_hosts}
    return scope


def test_vpn_tun0_route_matches_authorized_ipv4_callback(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_network_sockets(monkeypatch)
    scope = _base_scope(callback_hosts=["10.10.14.5"])

    result = diagnose_callback_route(
        scope,
        target_host="10.10.10.10",
        proposed_callback="10.10.14.5",
        route_provider=lambda dest: {
            "source_ip": "10.10.14.5",
            "interface": "tun0",
            "gateway": "10.10.14.1",
        },
    )

    assert result["target_host"] == "10.10.10.10"
    assert result["selected_source_ip"] == "10.10.14.5"
    assert result["interface"] == "tun0"
    assert result["address_family"] == "ipv4"
    assert result["authorized_callback_hosts"] == ["10.10.14.5"]
    assert result["proposed_callback"] == "10.10.14.5"
    assert result["route_available"] is True
    assert result["authorized"] is True
    assert result["matched"] is True
    assert result["warnings"] == []


def test_non_vpn_eth0_route_mismatch_emits_actionable_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network_sockets(monkeypatch)
    scope = _base_scope(callback_hosts=["10.10.14.5"])

    diag_with_proposed = diagnose_callback_route(
        scope,
        target_host="10.10.10.10",
        proposed_callback="10.10.14.5",
        route_provider=lambda dest: {
            "source_ip": "192.168.1.50",
            "interface": "eth0",
            "gateway": "192.168.1.1",
        },
    )
    assert diag_with_proposed["selected_source_ip"] == "192.168.1.50"
    assert diag_with_proposed["interface"] == "eth0"
    assert diag_with_proposed["address_family"] == "ipv4"
    assert diag_with_proposed["route_available"] is True
    assert diag_with_proposed["authorized"] is True
    assert diag_with_proposed["matched"] is False
    assert any(
        "192.168.1.50" in warning and "eth0" in warning and "10.10.14.5" in warning
        for warning in diag_with_proposed["warnings"]
    )

    diag_without_proposed = diagnose_callback_route(
        scope,
        target_host="10.10.10.10",
        route_provider=lambda dest: {"source_ip": "192.168.1.50", "interface": "eth0"},
    )
    assert diag_without_proposed["authorized"] is False
    assert diag_without_proposed["matched"] is False
    assert any(
        "192.168.1.50" in warning and "eth0" in warning and "10.10.14.5" in warning
        for warning in diag_without_proposed["warnings"]
    )


def test_unauthorized_proposed_callback_stays_fail_closed_even_when_route_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network_sockets(monkeypatch)
    scope = _base_scope(callback_hosts=["10.10.14.5"])

    result = diagnose_callback_route(
        scope,
        target_host="10.10.10.10",
        proposed_callback="192.168.1.50",
        route_provider=lambda dest: {"source_ip": "192.168.1.50", "interface": "eth0"},
    )

    assert result["route_available"] is True
    assert result["authorized"] is False
    assert result["matched"] is False
    assert any(
        "192.168.1.50" in warning and "10.10.14.5" in warning for warning in result["warnings"]
    )


@pytest.mark.parametrize("callback_hosts", [None, []])
def test_missing_or_empty_callback_hosts_stays_strictly_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    callback_hosts: list[str] | None,
) -> None:
    _forbid_network_sockets(monkeypatch)
    scope = _base_scope(callback_hosts=callback_hosts)

    result = diagnose_callback_route(
        scope,
        target_host="10.10.10.10",
        proposed_callback="10.10.14.5",
        route_provider=lambda dest: {"source_ip": "10.10.14.5", "interface": "tun0"},
    )

    assert result["authorized_callback_hosts"] == []
    assert result["route_available"] is True
    assert result["selected_source_ip"] == "10.10.14.5"
    assert result["authorized"] is False
    assert result["matched"] is False
    assert any("fail-closed" in warning.lower() for warning in result["warnings"])


def test_unavailable_route_data_degrades_safely_with_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network_sockets(monkeypatch)
    scope = _base_scope(callback_hosts=["10.10.14.5"])

    result = diagnose_callback_route(
        scope,
        target_host="10.10.10.10",
        proposed_callback="10.10.14.5",
        route_provider=lambda dest: None,
    )

    assert result["route_available"] is False
    assert result["selected_source_ip"] is None
    assert result["interface"] is None
    assert result["address_family"] is None
    assert result["authorized"] is True
    assert result["matched"] is False
    assert any("unavailable" in warning.lower() for warning in result["warnings"])


def test_ipv6_route_and_canonicalization_supported(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_network_sockets(monkeypatch)
    scope = _base_scope(callback_hosts=["2001:0db8:0001::5"], ipv6=True)

    result = diagnose_callback_route(
        scope,
        target_host="[2001:db8::10]:8443",
        proposed_callback="2001:db8:1::5",
        route_provider=lambda dest: {
            "source_ip": "2001:0db8:0001::5",
            "interface": "tun0",
        },
    )

    assert result["target_host"] == "2001:db8::10"
    assert result["selected_source_ip"] == "2001:db8:1::5"
    assert result["interface"] == "tun0"
    assert result["address_family"] == "ipv6"
    assert result["authorized_callback_hosts"] == ["2001:db8:1::5"]
    assert result["authorized"] is True
    assert result["matched"] is True
    assert result["warnings"] == []


def test_posix_ip_route_json_and_text_fallback_with_zero_sockets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network_sockets(monkeypatch)
    monkeypatch.setattr("plugins.violin_guard.core.commands.route_diagnostics.os.name", "posix")
    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.shutil.which",
        lambda exe: "/sbin/ip" if exe == "ip" else None,
    )

    commands_seen: list[list[str]] = []

    def _fake_json_run(cmd, **kwargs):
        commands_seen.append(cmd)
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "dst": "2001:db8::10",
                        "gateway": "fe80::1",
                        "dev": "tun0",
                        "prefsrc": "2001:db8:1::5",
                    }
                ]
            ),
            stderr="",
        )

    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.subprocess.run", _fake_json_run
    )
    ipv6_route = lookup_local_route("https://[2001:db8::10]:443/api")
    assert commands_seen[-1] == ["/sbin/ip", "-j", "route", "get", "2001:db8::10"]
    assert ipv6_route["available"] is True
    assert ipv6_route["source_ip"] == "2001:db8:1::5"
    assert ipv6_route["interface"] == "tun0"
    assert ipv6_route["address_family"] == "ipv6"

    def _fake_text_fallback_run(cmd, **kwargs):
        commands_seen.append(cmd)
        if "-j" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="Option -j unsupported")
        return SimpleNamespace(
            returncode=0,
            stdout="10.10.10.10 via 10.10.14.1 dev tun0 src 10.10.14.5 uid 1000\n",
            stderr="",
        )

    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.subprocess.run",
        _fake_text_fallback_run,
    )
    ipv4_route = lookup_local_route("10.10.10.10")
    assert ipv4_route["available"] is True
    assert ipv4_route["source_ip"] == "10.10.14.5"
    assert ipv4_route["interface"] == "tun0"
    assert ipv4_route["address_family"] == "ipv4"


def test_windows_netroute_and_route_print_fallback_with_zero_sockets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network_sockets(monkeypatch)
    monkeypatch.setattr("plugins.violin_guard.core.commands.route_diagnostics.os.name", "nt")
    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.shutil.which",
        lambda exe: f"C:\\Windows\\System32\\{exe}.exe" if exe in {"powershell", "route"} else None,
    )

    def _fake_win_netroute(cmd, **kwargs):
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "IPAddress": "10.10.14.5",
                        "InterfaceAlias": "OpenVPN Data Channel Offload",
                        "NextHop": None,
                        "DestinationPrefix": None,
                    },
                    {
                        "IPAddress": None,
                        "InterfaceAlias": "OpenVPN Data Channel Offload",
                        "NextHop": "10.10.14.1",
                        "DestinationPrefix": "10.10.10.0/24",
                    },
                ]
            ),
            stderr="",
        )

    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.subprocess.run", _fake_win_netroute
    )
    ps_route = lookup_local_route("10.10.10.10")
    assert ps_route["available"] is True
    assert ps_route["source_ip"] == "10.10.14.5"
    assert ps_route["interface"] == "OpenVPN Data Channel Offload"
    assert ps_route["address_family"] == "ipv4"

    def _fake_route_print_fallback(cmd, **kwargs):
        if "powershell" in cmd[0].lower():
            raise subprocess.SubprocessError("PowerShell unavailable")
        return SimpleNamespace(
            returncode=0,
            stdout=(
                "IPv4 Route Table\n"
                "Active Routes:\n"
                "Network Destination        Netmask          Gateway       Interface  Metric\n"
                "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.50     25\n"
                "       10.10.10.0    255.255.255.0       10.10.14.1       10.10.14.5     10\n"
            ),
            stderr="",
        )

    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.subprocess.run",
        _fake_route_print_fallback,
    )
    fallback_route = lookup_local_route("10.10.10.10")
    assert fallback_route["available"] is True
    assert fallback_route["source_ip"] == "10.10.14.5"
    assert fallback_route["address_family"] == "ipv4"


def test_hostname_lookup_skips_subprocess_to_avoid_dns_traffic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network_sockets(monkeypatch)

    def _no_subprocess(*args, **kwargs):  # pragma: no cover - must never be called
        raise AssertionError("OS route command must not run on non-IP hostnames")

    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.subprocess.run", _no_subprocess
    )
    result = lookup_local_route("target.internal.example")
    assert result["available"] is False
    assert result["address_family"] is None
    assert "avoid network/dns traffic" in (result["reason"] or "").lower()


def test_target_args_model_and_handlers_expose_callback_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network_sockets(monkeypatch)
    eng = tmp_path / "eng"
    (eng / "scope").mkdir(parents=True)
    (eng / "state").mkdir(parents=True)

    validated = schemas.validate_args(
        schemas.TargetArgsModel,
        {"eng_dir": str(eng), "callback_host": "10.10.14.5"},
    )
    assert validated.callback_host == "10.10.14.5"
    with pytest.raises(ValidationError):
        schemas.validate_args(
            schemas.TargetArgsModel,
            {"eng_dir": str(eng), "unexpected_field": "nope"},
        )

    monkeypatch.setattr(
        "plugins.violin_guard.core.commands.route_diagnostics.lookup_local_route",
        lambda dest, **kwargs: {
            "available": True,
            "destination": dest,
            "source_ip": "192.168.1.50",
            "interface": "eth0",
            "address_family": "ipv4",
            "gateway": "192.168.1.1",
            "reason": None,
        },
    )

    # Without callback_hosts configured and without callback_host arg: no callback_diagnostics key
    scope_file = eng / "scope" / "scope.yaml"
    scope_file.write_text(
        """targets:
  ip_addresses: [10.10.10.10]
authorized_parties: [lab owner]
authorisation:
  confirmed: true
rules_of_engagement:
  allowed_actions: [exploit validation]
engagement:
  date: "2026-12-08"
""",
        encoding="utf-8",
    )
    plain_target = json.loads(handlers.handle_target({"eng_dir": str(eng)}))
    assert plain_target["status"] == "ok"
    assert plain_target["value"] == "10.10.10.10"
    assert "callback_diagnostics" not in plain_target

    # With callback_host supplied while scope.yaml lacks callback_hosts -> fail-closed diagnostics
    fail_closed_target = json.loads(
        handlers.handle_target({"eng_dir": str(eng), "callback_host": "10.10.14.5"})
    )
    assert fail_closed_target["status"] == "ok"
    assert fail_closed_target["callback_diagnostics"]["authorized"] is False
    assert fail_closed_target["callback_diagnostics"]["matched"] is False

    # With callback_hosts configured -> both handle_target and handle_status include route diagnostics
    scope_file.write_text(
        """targets:
  ip_addresses: [10.10.10.10]
assessment_hosts:
  callback_hosts: [10.10.14.5]
authorized_parties: [lab owner]
authorisation:
  confirmed: true
rules_of_engagement:
  allowed_actions: [exploit validation]
engagement:
  date: "2026-12-08"
""",
        encoding="utf-8",
    )
    mismatch_target = json.loads(handlers.handle_target({"eng_dir": str(eng)}))
    assert mismatch_target["status"] == "ok"
    assert mismatch_target["callback_diagnostics"]["interface"] == "eth0"
    assert mismatch_target["callback_diagnostics"]["matched"] is False
    assert mismatch_target["callback_diagnostics"]["warnings"]

    status_resp = json.loads(handlers.handle_status({"eng_dir": str(eng)}))
    assert "callback_route" in status_resp
    assert status_resp["callback_route"]["selected_source_ip"] == "192.168.1.50"
    assert status_resp["callback_route"]["interface"] == "eth0"
    assert status_resp["callback_route"]["authorized_callback_hosts"] == ["10.10.14.5"]
    assert status_resp["callback_route"]["matched"] is False
