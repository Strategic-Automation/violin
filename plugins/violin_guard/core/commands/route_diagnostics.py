"""Local OS routing-table inspection and callback-route diagnostics.

Read-only diagnostic helpers extracted from ``targets.py`` so command-time
target/scope parsing remains pure and free of subprocess execution.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from typing import Any

RouteProvider = Callable[[str], dict[str, Any] | None]

__all__ = [
    "RouteProvider",
    "diagnose_callback_route",
    "lookup_local_route",
]


def _canonical_host(value: str) -> str:
    """Return a normalized lowercase hostname or unbracketed canonical IP string."""
    from .targets import normalize_target

    normalized = normalize_target(value)
    candidate = (
        normalized[1:-1] if normalized.startswith("[") and normalized.endswith("]") else normalized
    )
    with contextlib.suppress(ValueError):
        return str(ipaddress.ip_address(candidate)).lower()
    return candidate


def _infer_address_family(value: str | None) -> str | None:
    """Return ``ipv4`` or ``ipv6`` when ``value`` is a valid IP address."""
    if not value:
        return None
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    with contextlib.suppress(ValueError):
        parsed = ipaddress.ip_address(candidate)
        return "ipv6" if parsed.version == 6 else "ipv4"
    return None


def _canonical_callback_entry(value: str) -> str:
    """Normalize a callback host, IP, or CIDR while preserving CIDR prefix lengths."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "/" in raw and "://" not in raw and not raw.startswith("//"):
        addr_part, _, prefix = raw.partition("/")
        addr_clean = (
            addr_part[1:-1] if addr_part.startswith("[") and addr_part.endswith("]") else addr_part
        )
        with contextlib.suppress(ValueError):
            return str(ipaddress.ip_network(f"{addr_clean}/{prefix}", strict=False)).lower()
    return _canonical_host(raw)


def _run_route_probe(argv: list[str]) -> tuple[subprocess.CompletedProcess[str] | None, str | None]:
    """Run one read-only local route probe command with bounded timeout and UTF-8 decoding."""
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
            check=False,
        )
        return proc, None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)


def _extract_route_destination(destination: str) -> str:
    """Normalize a destination URL/host/IP/CIDR into a safe routing query target."""
    raw = str(destination or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    if "/" in raw and "://" not in raw and not raw.startswith("//"):
        unbracketed = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
        with contextlib.suppress(ValueError):
            return str(ipaddress.ip_network(unbracketed, strict=False)).lower()
    host = _canonical_host(raw)
    if not host or host.startswith("-") or any(ch.isspace() for ch in host):
        return ""
    return host


def _unavailable_route(destination: str | None, *, reason: str) -> dict[str, Any]:
    return {
        "available": False,
        "destination": destination,
        "source_ip": None,
        "interface": None,
        "address_family": None,
        "gateway": None,
        "reason": reason,
    }


def _normalize_route_record(raw_route: dict[str, Any] | None, destination: str) -> dict[str, Any]:
    """Normalize a route lookup dict from an OS command or injected provider."""
    if not isinstance(raw_route, dict):
        return _unavailable_route(destination, reason="no route data returned")
    if raw_route.get("available") is False:
        return _unavailable_route(
            destination,
            reason=str(raw_route.get("reason") or "route unavailable"),
        )

    raw_src = (
        raw_route.get("source_ip")
        or raw_route.get("selected_source_ip")
        or raw_route.get("prefsrc")
        or raw_route.get("src")
        or raw_route.get("IPAddress")
    )
    source_ip: str | None = None
    if isinstance(raw_src, str) and raw_src.strip():
        cand = raw_src.strip()
        with contextlib.suppress(ValueError):
            cand = str(ipaddress.ip_address(cand)).lower()
        source_ip = cand

    raw_iface = (
        raw_route.get("interface") or raw_route.get("dev") or raw_route.get("InterfaceAlias")
    )
    interface = str(raw_iface).strip() if isinstance(raw_iface, str) and raw_iface.strip() else None

    raw_gw = raw_route.get("gateway") or raw_route.get("via") or raw_route.get("NextHop")
    gateway: str | None = None
    if isinstance(raw_gw, str) and raw_gw.strip():
        gw_clean = raw_gw.strip()
        if gw_clean.lower() not in {"on-link", "0.0.0.0", "::"}:
            gateway = gw_clean

    raw_family = raw_route.get("address_family")
    address_family = (
        raw_family
        if raw_family in {"ipv4", "ipv6"}
        else (_infer_address_family(source_ip) or _infer_address_family(destination))
    )

    available = bool(source_ip or interface)
    return {
        "available": available,
        "destination": destination,
        "source_ip": source_ip,
        "interface": interface,
        "address_family": address_family,
        "gateway": gateway,
        "reason": None
        if available
        else str(raw_route.get("reason") or "route missing source IP and interface"),
    }


def _parse_posix_ip_json(output: str, destination: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(output)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
        return None
    return _normalize_route_record(parsed[0], destination)


def _parse_posix_ip_text(output: str, destination: str) -> dict[str, Any] | None:
    dev_match = re.search(r"\bdev\s+(\S+)", output)
    src_match = re.search(r"\bsrc\s+(\S+)", output)
    via_match = re.search(r"\bvia\s+(\S+)", output)
    if not dev_match and not src_match:
        return None
    return _normalize_route_record(
        {
            "interface": dev_match.group(1) if dev_match else None,
            "source_ip": src_match.group(1) if src_match else None,
            "gateway": via_match.group(1) if via_match else None,
        },
        destination,
    )


def _is_ip_address(value: str | None) -> bool:
    return _infer_address_family(value) is not None


def _lookup_posix_route(dest_ip: str, original_dest: str) -> dict[str, Any]:
    ip_exe = shutil.which("ip")
    if not ip_exe:
        return _unavailable_route(original_dest, reason="ip command not available")

    json_proc, json_err = _run_route_probe([ip_exe, "-j", "route", "get", dest_ip])
    if json_err is not None:
        return _unavailable_route(original_dest, reason=f"ip route lookup failed: {json_err}")
    if json_proc is not None and json_proc.returncode == 0 and json_proc.stdout.strip():
        parsed = _parse_posix_ip_json(json_proc.stdout, original_dest)
        if parsed is not None and parsed["available"]:
            return parsed

    text_proc, text_err = _run_route_probe([ip_exe, "route", "get", dest_ip])
    if text_err is not None:
        return _unavailable_route(original_dest, reason=f"ip route lookup failed: {text_err}")
    if text_proc is not None and text_proc.returncode == 0 and text_proc.stdout.strip():
        parsed = _parse_posix_ip_text(text_proc.stdout, original_dest)
        if parsed is not None and parsed["available"]:
            return parsed

    detail = (
        (text_proc.stderr if text_proc is not None else "")
        or (json_proc.stderr if json_proc is not None else "")
        or ""
    ).strip() or "no matching route"
    return _unavailable_route(original_dest, reason=detail)


def _parse_windows_netroute_json(output: str, destination: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(output)
    except json.JSONDecodeError:
        return None
    items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    if not items:
        return None

    source_ip: str | None = None
    interface: str | None = None
    gateway: str | None = None
    for item in items:
        if not isinstance(item, dict):
            continue
        if (
            not interface
            and isinstance(item.get("InterfaceAlias"), str)
            and item["InterfaceAlias"].strip()
        ):
            interface = item["InterfaceAlias"].strip()
        if not source_ip and isinstance(item.get("IPAddress"), str) and item["IPAddress"].strip():
            source_ip = item["IPAddress"].strip()
            if isinstance(item.get("InterfaceAlias"), str) and item["InterfaceAlias"].strip():
                interface = item["InterfaceAlias"].strip()
        if not gateway and isinstance(item.get("NextHop"), str) and item["NextHop"].strip():
            hop = item["NextHop"].strip()
            if hop not in {"0.0.0.0", "::"}:
                gateway = hop

    if not source_ip and not interface:
        return None
    return _normalize_route_record(
        {"source_ip": source_ip, "interface": interface, "gateway": gateway},
        destination,
    )


def _parse_windows_route_print_v4(
    output: str, dest_ip: str, original_dest: str
) -> dict[str, Any] | None:
    try:
        target_addr = ipaddress.IPv4Address(dest_ip)
    except ValueError:
        return None

    best_key: tuple[int, int] | None = None
    best_record: dict[str, Any] | None = None
    for line in output.splitlines():
        parts = line.split()
        if len(parts) != 5:
            continue
        net_dest, netmask, gateway, iface_ip, metric_raw = parts
        try:
            network = ipaddress.IPv4Network(f"{net_dest}/{netmask}", strict=False)
            ipaddress.IPv4Address(iface_ip)
            metric = int(metric_raw)
        except ValueError:
            continue
        if target_addr not in network:
            continue
        rank = (network.prefixlen, -metric)
        if best_key is None or rank > best_key:
            best_key = rank
            best_record = {
                "source_ip": iface_ip,
                "interface": None,
                "gateway": None if gateway.lower() == "on-link" else gateway,
                "address_family": "ipv4",
            }
    if best_record is None:
        return None
    return _normalize_route_record(best_record, original_dest)


def _lookup_windows_route(dest_ip: str, original_dest: str) -> dict[str, Any]:
    errors: list[str] = []
    ps_exe = shutil.which("pwsh") or shutil.which("powershell")
    if ps_exe:
        ps_cmd = (
            f"Find-NetRoute -RemoteIPAddress '{dest_ip}' "
            "| Select-Object IPAddress,InterfaceAlias,NextHop,DestinationPrefix "
            "| ConvertTo-Json -Compress"
        )
        proc, ps_err = _run_route_probe(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd]
        )
        if ps_err is not None:
            errors.append(f"PowerShell Find-NetRoute failed: {ps_err}")
        elif proc is not None and proc.returncode == 0 and proc.stdout.strip():
            parsed = _parse_windows_netroute_json(proc.stdout, original_dest)
            if parsed is not None and parsed["available"]:
                return parsed
        elif proc is not None and proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            if detail:
                errors.append(f"PowerShell Find-NetRoute error: {detail}")

    if _infer_address_family(dest_ip) == "ipv4":
        route_exe = shutil.which("route")
        if route_exe:
            proc, route_err = _run_route_probe([route_exe, "print", "-4"])
            if route_err is not None:
                return _unavailable_route(original_dest, reason=f"route print failed: {route_err}")
            if proc is not None and proc.returncode == 0 and proc.stdout.strip():
                parsed = _parse_windows_route_print_v4(proc.stdout, dest_ip, original_dest)
                if parsed is not None and parsed["available"]:
                    return parsed

    reason = "; ".join(errors) if errors else "Windows local routing table lookup returned no route"
    return _unavailable_route(original_dest, reason=reason)


def lookup_local_route(
    destination: str,
    *,
    route_provider: RouteProvider | None = None,
) -> dict[str, Any]:
    """Read only the local OS routing table for ``destination`` without sending target traffic."""
    dest = _extract_route_destination(destination)
    if not dest:
        return _unavailable_route(None, reason="invalid or empty destination")

    if route_provider is not None:
        try:
            provided = route_provider(dest)
        except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
            return _unavailable_route(dest, reason=f"route provider failed: {exc}")
        return _normalize_route_record(provided, dest)

    dest_ip: str | None = None
    if _is_ip_address(dest):
        dest_ip = dest
    elif "/" in dest:
        with contextlib.suppress(ValueError):
            dest_ip = str(ipaddress.ip_network(dest, strict=False).network_address).lower()

    if not dest_ip:
        return _unavailable_route(
            dest,
            reason="local route lookup requires an IP address or CIDR (skipping hostname to avoid network/DNS traffic)",
        )

    if os.name == "nt":
        return _lookup_windows_route(dest_ip, dest)
    return _lookup_posix_route(dest_ip, dest)


def _default_route_target(scope_data: dict[str, Any]) -> str | None:
    from .targets import _values, host_is_excluded

    targets_sec = scope_data.get("targets", {}) or {}
    if not isinstance(targets_sec, dict):
        return None
    for key in (
        "ip_addresses",
        "cidrs",
        "ranges",
        "urls",
        "in_scope_urls",
        "roles",
        "domains",
        "hostnames",
    ):
        for raw in _values(targets_sec.get(key, [])):
            value = raw.strip()
            if not value:
                continue
            if key == "ranges" and "-" in value and not value.startswith("-"):
                value = value.split("-", 1)[0].strip()
            candidate = _extract_route_destination(value)
            if candidate and not host_is_excluded(scope_data, candidate):
                return candidate
    return None


def _is_authorized_callback_candidate(
    candidate: str,
    authorized_set: set[str],
    scope_data: dict[str, Any],
) -> bool:
    from .targets import host_is_excluded, matches_host

    if not candidate or not authorized_set or host_is_excluded(scope_data, candidate):
        return False
    if matches_host(candidate, authorized_set):
        return True
    if _is_ip_address(candidate):
        addr = ipaddress.ip_address(candidate)
        for entry in authorized_set:
            if "/" in entry:
                with contextlib.suppress(ValueError):
                    if addr in ipaddress.ip_network(entry, strict=False):
                        return True
    return False


def diagnose_callback_route(
    scope_data: dict[str, Any],
    *,
    target_host: str | None = None,
    proposed_callback: str | None = None,
    route_provider: RouteProvider | None = None,
) -> dict[str, Any]:
    """Compare local OS route selection against authorized ``assessment_hosts.callback_hosts``."""
    from .targets import _values, host_is_excluded

    scope = scope_data if isinstance(scope_data, dict) else {}
    assessment_hosts = scope.get("assessment_hosts", {}) or {}
    raw_callbacks = (
        list(_values(assessment_hosts.get("callback_hosts", [])))
        if isinstance(assessment_hosts, dict)
        else []
    )
    authorized_callback_hosts = list(
        dict.fromkeys(
            canonical
            for value in raw_callbacks
            if value.strip()
            for canonical in (_canonical_callback_entry(value),)
            if canonical
        )
    )
    excluded_callbacks = [
        host for host in authorized_callback_hosts if host_is_excluded(scope, host)
    ]
    authorized_set = {
        host for host in authorized_callback_hosts if not host_is_excluded(scope, host)
    }

    proposed = (
        _canonical_callback_entry(proposed_callback)
        if isinstance(proposed_callback, str) and proposed_callback.strip()
        else None
    )
    effective_target = (
        _extract_route_destination(target_host)
        if isinstance(target_host, str) and target_host.strip()
        else _default_route_target(scope)
    )

    if effective_target:
        route = lookup_local_route(effective_target, route_provider=route_provider)
    else:
        route = _unavailable_route(None, reason="no target destination in scope for route lookup")

    route_available = bool(route.get("available"))
    selected_source_ip = route.get("source_ip")
    interface = route.get("interface")
    address_family = route.get("address_family")

    warnings: list[str] = []
    if excluded_callbacks:
        warnings.append(
            "excluded callback_hosts entries remain blocked (exclusions win): "
            + ", ".join(excluded_callbacks)
        )

    authorized = False
    matched = False
    if not authorized_set:
        if proposed is not None:
            warnings.append(
                f"proposed callback '{proposed}' is not authorized because scope.yaml "
                "assessment_hosts.callback_hosts is missing or empty (fail-closed; a local route "
                "check never grants callback scope)"
            )
        else:
            warnings.append(
                "no assessment_hosts.callback_hosts configured in scope.yaml (fail-closed; a "
                "local route check never grants callback scope)"
            )
        if not route_available:
            warnings.append(
                f"local route data unavailable for target '{effective_target or 'unknown'}': "
                f"{route.get('reason') or 'routing table returned no route'}"
            )
    else:
        proposed_ok = (
            _is_authorized_callback_candidate(proposed, authorized_set, scope)
            if proposed is not None
            else None
        )
        if proposed is not None and not proposed_ok:
            warnings.append(
                f"proposed callback '{proposed}' is not in authorized "
                f"assessment_hosts.callback_hosts ({', '.join(authorized_callback_hosts)})"
            )

        route_ok = False
        if not route_available or not selected_source_ip:
            warnings.append(
                f"local route data unavailable for target '{effective_target or 'unknown'}': "
                f"{route.get('reason') or 'unable to determine local source IP from routing table'}"
            )
            source_in_scope = False
        else:
            source_in_scope = _is_authorized_callback_candidate(
                selected_source_ip, authorized_set, scope
            )
            iface_note = f" on interface '{interface}'" if interface else ""
            if proposed is not None and _is_ip_address(proposed):
                route_ok = selected_source_ip == proposed
                if not route_ok:
                    warnings.append(
                        f"local route to '{effective_target}' selects source IP "
                        f"'{selected_source_ip}'{iface_note}, which does not match proposed "
                        f"callback '{proposed}' (check VPN/tunnel interface vs default route)"
                    )
            elif proposed is not None and "/" in proposed:
                try:
                    proposed_net = ipaddress.ip_network(proposed, strict=False)
                    route_ok = ipaddress.ip_address(selected_source_ip) in proposed_net
                except ValueError:
                    route_ok = False
                if not route_ok:
                    warnings.append(
                        f"local route to '{effective_target}' selects source IP "
                        f"'{selected_source_ip}'{iface_note}, which is outside proposed "
                        f"callback CIDR '{proposed}' (check VPN/tunnel interface vs default route)"
                    )
            else:
                route_ok = source_in_scope
                if not source_in_scope:
                    suffix = f" for proposed callback '{proposed}'" if proposed is not None else ""
                    label = (
                        f"callback_hosts ({', '.join(authorized_callback_hosts)})"
                        if proposed is not None
                        else f"assessment_hosts.callback_hosts ({', '.join(authorized_callback_hosts)}) "
                        "(check VPN/tunnel interface vs default route)"
                    )
                    warnings.append(
                        f"local route to '{effective_target}' selects source IP "
                        f"'{selected_source_ip}'{iface_note}, which does not match authorized "
                        f"{label}{suffix}"
                    )

        authorized = bool(proposed_ok) if proposed is not None else source_in_scope
        matched = authorized and route_ok

    return {
        "target_host": effective_target,
        "selected_source_ip": selected_source_ip,
        "interface": interface,
        "address_family": address_family,
        "authorized_callback_hosts": authorized_callback_hosts,
        "proposed_callback": proposed,
        "route_available": route_available,
        "authorized": authorized,
        "matched": matched,
        "warnings": warnings,
    }
