"""Canonical scope phase-action mappings and ROE action normalization."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from typing import Any

from .phases import Phase

__all__ = [
    "ACTION_PHASES",
    "PHASE_ACTIONS",
    "action_key",
    "extract_scope_target_lists",
    "has_declared_targets",
    "normalize_action",
    "roe_action_sets",
]

PHASE_ACTIONS: dict[Phase, frozenset[str]] = {
    Phase.SCOPING: frozenset({"scope", "scoping"}),
    Phase.RECON: frozenset(
        {
            "recon",
            "discovery",
            "host port discovery",
            "host-port-discovery",
            "banner grabbing",
            "banner-grabbing",
            "version detection",
            "version-detection",
            "scanning",
            "enumeration",
        }
    ),
    Phase.VULN_RESEARCH: frozenset(
        {
            "vulnerability research",
            "vulnerability-research",
            "vuln-research",
            "research",
            "cve-research",
            "exploitdb",
        }
    ),
    Phase.EXPLOITATION: frozenset(
        {
            "exploitation",
            "exploit validation",
            "exploit-validation",
            "poc",
            "poc validation",
            "poc-validation",
        }
    ),
    Phase.POST_EXPLOITATION: frozenset({"post-exploitation", "post exploitation"}),
    Phase.PRIVESC: frozenset({"privilege escalation", "privilege-escalation", "privesc"}),
    Phase.FLAGS: frozenset({"flags", "flag capture", "flag-capture"}),
    Phase.REPORTING: frozenset({"report", "reporting"}),
    Phase.RETROSPECTIVE: frozenset({"retrospective"}),
}


def normalize_action(value: object) -> str:
    """Normalize an ROE action string for case- and punctuation-insensitive matching."""
    return " ".join(
        str(value).strip().lower().replace("_", " ").replace("/", " ").replace("-", " ").split()
    )


def action_key(value: object) -> str:
    """Normalize one exact action alias while stripping trailing parenthetical qualifiers."""
    raw = str(value).strip()
    while re.search(r"\s*\([^()]*\)\s*$", raw):
        raw = re.sub(r"\s*\([^()]*\)\s*$", "", raw).strip()
    return normalize_action(raw)


ACTION_PHASES: dict[str, Phase] = {
    action_key(alias): phase for phase, aliases in PHASE_ACTIONS.items() for alias in aliases
}


def has_declared_targets(scope_data: Mapping[str, Any]) -> bool:
    """Return True when ``scope_data['targets']`` declares at least one target entry."""
    targets = scope_data.get("targets")
    if not isinstance(targets, Mapping):
        return False
    target_fields = ("ip_addresses", "cidrs", "domains", "hostnames", "urls", "in_scope_urls")
    if any(
        isinstance(targets.get(field), list)
        and any(str(item).strip() for item in targets.get(field, ()))
        for field in target_fields
    ):
        return True
    roles = targets.get("roles")
    return isinstance(roles, Mapping) and any(
        (isinstance(value, list) and any(str(item).strip() for item in value))
        or (isinstance(value, str) and value.strip())
        for value in roles.values()
    )


def roe_action_sets(scope_data: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    """Return normalized ``(allowed_action_keys, forbidden_action_keys)`` from scope ROE."""
    roe = scope_data.get("rules_of_engagement")
    roe_map = roe if isinstance(roe, Mapping) else {}
    allowed = {
        action_key(item)
        for item in (roe_map.get("allowed_actions") or [])
        if str(item).strip() and action_key(item)
    }
    forbidden = {
        action_key(item)
        for item in (roe_map.get("forbidden_actions") or [])
        if str(item).strip() and action_key(item)
    }
    return allowed, forbidden


def _flatten_scope_values(raw: Any) -> list[str]:
    if isinstance(raw, str):
        return [raw] if raw.strip() else []
    if isinstance(raw, list):
        return [str(item) for item in raw if str(item).strip()]
    if isinstance(raw, Mapping):
        out: list[str] = []
        for nested in raw.values():
            out.extend(_flatten_scope_values(nested))
        return out
    return []


def _is_ip_or_cidr(value: str) -> bool:
    candidate = value.strip()
    if "/" in candidate:
        addr_part, _, prefix = candidate.partition("/")
        addr_clean = (
            addr_part[1:-1] if addr_part.startswith("[") and addr_part.endswith("]") else addr_part
        )
        try:
            ipaddress.ip_network(f"{addr_clean}/{prefix}", strict=False)
            return True
        except ValueError:
            return False
    addr_clean = (
        candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate
    )
    try:
        ipaddress.ip_address(addr_clean)
        return True
    except ValueError:
        return False


def extract_scope_target_lists(
    scope_data: Mapping[str, Any],
) -> tuple[list[str], list[str], list[str]]:
    """Extract ``(raw_urls, raw_domains, raw_ips)`` across canonical and legacy target keys."""
    targets_cfg = scope_data.get("targets")
    if not isinstance(targets_cfg, Mapping):
        return [], [], []
    raw_urls: list[str] = []
    raw_domains: list[str] = []
    raw_ips: list[str] = []
    for key in ("urls", "in_scope_urls", "include"):
        raw_urls.extend(_flatten_scope_values(targets_cfg.get(key)))
    for key in ("domains", "hosts", "hostnames"):
        raw_domains.extend(_flatten_scope_values(targets_cfg.get(key)))
    for key in ("ips", "ip_addresses", "cidrs", "networks", "ranges"):
        raw_ips.extend(_flatten_scope_values(targets_cfg.get(key)))
    for role_val in _flatten_scope_values(targets_cfg.get("roles")):
        stripped = role_val.strip()
        if stripped.lower().startswith(("http://", "https://")):
            raw_urls.append(role_val)
        elif _is_ip_or_cidr(stripped) or not any(ch.isalpha() for ch in stripped):
            raw_ips.append(role_val)
        else:
            raw_domains.append(role_val)
    return raw_urls, raw_domains, raw_ips
