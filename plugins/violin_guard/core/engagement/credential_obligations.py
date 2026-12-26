"""Scope-supplied credential obligation generation (split from ``service_inventory``)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "_default_scope_host",
    "_extract_host_token",
    "credential_obligations",
]

_CREDENTIAL_USER_KEYS = ("username", "user", "login", "email", "account")
_CREDENTIAL_PRIMARY_USER_KEYS = frozenset({"username", "login", "email"})
_CREDENTIAL_SECRET_OR_META_KEYS = frozenset(
    {
        "password",
        "pass",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "key",
        "role",
        "roles",
        "host",
        "target",
        "url",
        "domain",
        "ip",
        "port",
        "service",
        "note",
        "notes",
        "description",
    }
)
_CREDENTIAL_CONTAINER_KEYS = (
    "credentials",
    "accounts",
    "users",
    "entries",
    "items",
    "principals",
    "logins",
)
_NON_USER_CONFIG_KEYS = frozenset(
    {
        "type",
        "method",
        "scheme",
        "mode",
        "enabled",
        "required",
        "register",
        "register_account",
        "endpoint",
        "login_url",
        "register_url",
        "token_type",
        "header",
        "issuer",
        "audience",
        *_CREDENTIAL_SECRET_OR_META_KEYS,
    }
)
_SCOPE_TARGET_HOST_KEYS = (
    "in_scope_urls",
    "urls",
    "domains",
    "hostnames",
    "ip_addresses",
    "roles",
)


def _canonical_host_bracketed(raw_host: str) -> str:
    from .service_inventory import canonical_host

    return canonical_host(raw_host)


def _extract_host_token(raw_value: Any) -> str:
    """Normalize a host, IP, CIDR-free address, or URL into a canonical host token."""
    text = str(raw_value or "").strip()
    if not text:
        return ""
    text = re.split(r"\s+\(", text, maxsplit=1)[0].strip()
    if "://" in text or "/" in text:
        candidate = text if "://" in text else f"//{text}"
        try:
            parsed = urlsplit(candidate)
            if parsed.hostname:
                return _canonical_host_bracketed(parsed.hostname)
        except ValueError:
            pass
    if ":" in text and not text.startswith("["):
        try:
            ipaddress.ip_address(text)
        except ValueError:
            host_part, _, maybe_port = text.rpartition(":")
            if host_part and maybe_port.isdigit():
                return _canonical_host_bracketed(host_part)
    return _canonical_host_bracketed(text)


def _iter_scalar_values(value: Any) -> Iterable[str]:
    """Yield non-empty scalar string values from strings, lists, or role dicts."""
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            yield stripped
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_scalar_values(item)
    elif isinstance(value, Mapping):
        for nested in value.values():
            yield from _iter_scalar_values(nested)


def _default_scope_host(scope_data: Mapping[str, Any] | None) -> str:
    """Resolve the primary canonical host from ``scope.targets`` (empty if none)."""
    if not isinstance(scope_data, Mapping):
        return ""
    targets = scope_data.get("targets")
    if not isinstance(targets, Mapping):
        return ""
    for field in _SCOPE_TARGET_HOST_KEYS:
        for raw_item in _iter_scalar_values(targets.get(field)):
            host = _extract_host_token(raw_item)
            if host:
                return host
    return ""


def _scalar_str(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (str, int, float)):
        return str(value).strip()
    return ""


def _entry_host(entry: Mapping[str, Any], default_host: str) -> str:
    for key in ("host", "target", "url", "domain", "ip"):
        for actual_key, val in entry.items():
            if str(actual_key).strip().lower() == key:
                host = _extract_host_token(val)
                if host:
                    return host
    return default_host


def _looks_like_single_credential_dict(node: Mapping[str, Any]) -> bool:
    lowered = {str(k).strip().lower(): v for k, v in node.items()}
    if any(isinstance(v, (Mapping, list, tuple)) for v in lowered.values()):
        return False
    if any(k in lowered for k in _CREDENTIAL_PRIMARY_USER_KEYS):
        return True
    has_user_alias = any(k in lowered for k in ("user", "account"))
    if not has_user_alias:
        return False
    allowed_fields = frozenset(_CREDENTIAL_USER_KEYS) | _CREDENTIAL_SECRET_OR_META_KEYS
    return len(lowered) == 1 or set(lowered) <= allowed_fields


def _extract_credential_pairs(
    node: Any,
    default_host: str,
    *,
    strict_auth_container: bool = False,
) -> list[tuple[str, str]]:
    """Recursively extract ``(username, host)`` pairs from scope credential nodes."""
    if node is None or isinstance(node, bool):
        return []
    if isinstance(node, str):
        text = node.strip()
        if not text:
            return []
        if ":" in text and "://" not in text:
            username = text.split(":", 1)[0].strip()
        elif "/" in text:
            username = text.split("/", 1)[0].strip()
        else:
            username = text
        return [(username, default_host)] if username else []
    if isinstance(node, (list, tuple)):
        pairs: list[tuple[str, str]] = []
        for item in node:
            pairs.extend(_extract_credential_pairs(item, default_host))
        return pairs
    if not isinstance(node, Mapping):
        return []

    lowered_map = {str(k).strip().lower(): (str(k).strip(), v) for k, v in node.items()}
    if _looks_like_single_credential_dict(node):
        host = _entry_host(node, default_host)
        for key in _CREDENTIAL_USER_KEYS:
            if key in lowered_map:
                username = _scalar_str(lowered_map[key][1])
                if username:
                    return [(username, host)]
        return []

    pairs = []
    consumed_containers: set[str] = set()
    for container_key in _CREDENTIAL_CONTAINER_KEYS:
        if container_key in lowered_map:
            consumed_containers.add(container_key)
            pairs.extend(_extract_credential_pairs(lowered_map[container_key][1], default_host))

    if strict_auth_container:
        for norm_key, (raw_key, val) in lowered_map.items():
            if norm_key in consumed_containers:
                continue
            if isinstance(val, Mapping) and (
                _looks_like_single_credential_dict(val)
                or {str(k).strip().lower() for k in val} & _CREDENTIAL_SECRET_OR_META_KEYS
            ):
                nested = _extract_credential_pairs(val, default_host)
                if nested:
                    pairs.extend(nested)
                elif raw_key and norm_key not in _NON_USER_CONFIG_KEYS:
                    pairs.append((raw_key, _entry_host(val, default_host)))
        return pairs

    for norm_key, (raw_key, val) in lowered_map.items():
        if norm_key in consumed_containers or norm_key in _NON_USER_CONFIG_KEYS:
            continue
        if isinstance(val, Mapping):
            val_keys = {str(k).strip().lower() for k in val}
            if _looks_like_single_credential_dict(val) or any(
                c_key in val_keys for c_key in _CREDENTIAL_CONTAINER_KEYS
            ):
                pairs.extend(_extract_credential_pairs(val, default_host))
            elif val_keys & _CREDENTIAL_SECRET_OR_META_KEYS:
                if raw_key:
                    pairs.append((raw_key, _entry_host(val, default_host)))
            else:
                pairs.extend(_extract_credential_pairs(val, default_host))
        elif isinstance(val, (list, tuple)):
            pairs.extend(_extract_credential_pairs(val, default_host))
        elif raw_key and not isinstance(val, bool) and val is not None:
            pairs.append((raw_key, default_host))
    return pairs


def credential_obligations(scope_data: Mapping[str, Any] | None) -> tuple[str, ...]:
    """Generate ``credential:<username>@<host>`` obligations from scope-supplied credentials.

    Returns an empty tuple when ``scope_data`` supplies no credentials.
    """
    if not isinstance(scope_data, Mapping):
        return ()

    default_host = _default_scope_host(scope_data) or "target"
    sections: list[Mapping[str, Any]] = [scope_data]
    for section_key in ("engagement", "targets"):
        nested = scope_data.get(section_key)
        if isinstance(nested, Mapping):
            sections.append(nested)

    pairs: list[tuple[str, str]] = []
    for section in sections:
        for key in ("credentials", "accounts", "users"):
            if key in section:
                pairs.extend(_extract_credential_pairs(section.get(key), default_host))
        if "auth" in section:
            pairs.extend(
                _extract_credential_pairs(
                    section.get("auth"), default_host, strict_auth_container=True
                )
            )

    obligations = {
        f"credential:{username.strip().lower()}@{host.strip().lower()}"
        for username, host in pairs
        if username.strip() and host.strip()
    }
    return tuple(sorted(obligations))
