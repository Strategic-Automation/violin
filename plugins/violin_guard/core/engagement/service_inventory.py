"""Discovered per-service coverage obligations (dynamic coverage).

Reconnaissance must not end when a port is labelled. Every unique discovered
service instance becomes a deterministic set of coverage obligations keyed
``service:<host>:<transport>:<port>:<check>`` so the existing coverage gate
(the VULN_RESEARCH close) requires an evidence-backed disposition for each
applicable check instead of a single "port scan complete" observation.

The model follows NIST SP 800-115 (network discovery, service identification
and vulnerability analysis are complementary technical activities) and Nmap
service/version detection, which works across TCP and UDP, supports IPv6 and
exposes product/version/confidence metadata. None of the logic here is
target-specific: it is a generic obligation generator over a discovered service
inventory that the operator records under ``state/service-inventory.jsonl``.

Design notes
------------
* IPv6 hosts are canonicalized through :mod:`ipaddress` and wrapped in brackets
  so the ``:`` separators in the obligation key stay unambiguous. No string
  splitting is used to recover host/port/transport.
* ``transport`` is constrained to ``tcp``/``udp``.
* Duplicate observations of one ``(host, transport, port)`` instance collapse to
  a single obligation set. Dynamic/auxiliary listeners (RPC and other ephemeral
  ports) are additionally collapsed per host so a large ephemeral range cannot
  explode into a full duplicate matrix — while host-specific checks are retained
  because the obligation key always names the host.
* ``unknown``/``tcpwrapped``/low-confidence identifications produce a single
  bounded ``unknown-identification`` obligation that stays unresolved until the
  fallback completes or a blocker is recorded.
* Authentication is always an obligation so it can be explicitly blocked when
  the rules of engagement do not authorize credential testing, rather than
  being silently skipped.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

__all__ = [
    "AUTHENTICATION",
    "BUSINESS_LOGIC_SKILL",
    "IDENTIFICATION",
    "LOW_CONFIDENCE",
    "PROTOCOL_SECURITY",
    "TLS_CONFIGURATION",
    "TRANSPORT_TCP",
    "TRANSPORT_UDP",
    "UNAUTHENTICATED_ACCESS",
    "UNKNOWN_IDENTIFICATION",
    "UNKNOWN_SERVICE_NAMES",
    "VERSION_RESEARCH",
    "BusinessLogicWorkItem",
    "ServiceInstance",
    "SurfaceObservation",
    "business_logic_checks",
    "business_logic_obligations",
    "business_logic_work_items",
    "canonical_host",
    "classify_business_logic_surface",
    "credential_obligations",
    "dedupe_instances",
    "discover_business_logic_obligations",
    "discover_business_logic_work_items",
    "discover_service_obligations",
    "obligation_key",
    "parse_service_observations",
    "parse_surface_observations",
    "read_service_inventory",
    "read_surface_inventory",
    "service_checks",
    "service_obligations",
]

TRANSPORT_TCP = "tcp"
TRANSPORT_UDP = "udp"
_TRANSPORTS = frozenset({TRANSPORT_TCP, TRANSPORT_UDP})

# One obligation per applicable check. The three core cells mirror the issue's
# illustration; version research, TLS configuration and authentication extend it.
IDENTIFICATION = "identification"
UNKNOWN_IDENTIFICATION = "unknown-identification"
UNAUTHENTICATED_ACCESS = "unauthenticated-access"
VERSION_RESEARCH = "version-research"
PROTOCOL_SECURITY = "protocol-security"
TLS_CONFIGURATION = "tls-configuration"
AUTHENTICATION = "authentication"

# Service names (Nmap ``service`` field) that never establish identity.
UNKNOWN_SERVICE_NAMES = frozenset({"", "-", "unknown", "tcpwrapped", "tcp-wrapped"})

# Nmap confidence is 0-10; anything below this is treated as an unidentified
# service requiring the bounded fallback rather than the full matrix.
LOW_CONFIDENCE = 5

# Ports that conventionally carry TLS even when the observation omits the flag.
_TLS_PORTS = frozenset(
    {
        443,
        465,
        636,
        989,
        990,
        992,
        993,
        994,
        995,
        2376,
        3269,
        5061,
        5671,
        5986,
        6443,
        8443,
        8883,
        9443,
        11214,
    }
)

_CORE_CHECKS = (
    IDENTIFICATION,
    UNAUTHENTICATED_ACCESS,
    VERSION_RESEARCH,
    PROTOCOL_SECURITY,
    AUTHENTICATION,
)

INVENTORY_RELATIVE_PATH = Path("state") / "service-inventory.jsonl"


@dataclass(frozen=True)
class ServiceInstance:
    """One discovered network service instance from reconnaissance."""

    host: str
    transport: str
    port: int
    service: str = ""
    product: str = ""
    version: str = ""
    confidence: int = 10
    tls: bool = False
    auxiliary: bool = False
    source: str = ""

    @property
    def is_unknown(self) -> bool:
        """Return whether this instance lacks a trustworthy identification."""

        return (
            self.service.strip().lower() in UNKNOWN_SERVICE_NAMES
            or self.confidence < LOW_CONFIDENCE
        )

    @property
    def is_tls(self) -> bool:
        """Return whether a TLS/transport-configuration check is applicable."""

        return self.tls or self.port in _TLS_PORTS


def canonical_host(host: str) -> str:
    """Return a canonical host token, bracket-wrapping IPv6 addresses.

    Uses :mod:`ipaddress` rather than string parsing so ``2001:db8::1``,
    ``2001:0db8::1`` and ``[2001:db8::1]`` share one identity; hostnames are
    lowercased and passed through unchanged.
    """

    text = str(host or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if not text:
        return ""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text.lower()
    if address.version == 6:
        return f"[{address.compressed}]"
    return address.compressed


def _normalize_transport(value: object) -> str | None:
    text = str(value or "").strip().lower()
    return text if text in _TRANSPORTS else None


def _instance_from_mapping(value: dict) -> ServiceInstance | None:
    host = canonical_host(value.get("host", ""))
    transport = _normalize_transport(value.get("transport"))
    if not host or transport is None:
        return None
    raw_port = value.get("port")
    if raw_port is None:
        return None
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    try:
        confidence = int(value.get("confidence", 10))
    except (TypeError, ValueError):
        confidence = 10
    confidence = max(0, min(10, confidence))
    return ServiceInstance(
        host=host,
        transport=transport,
        port=port,
        service=str(value.get("service") or "").strip(),
        product=str(value.get("product") or "").strip(),
        version=str(value.get("version") or "").strip(),
        confidence=confidence,
        tls=bool(value.get("tls", False)),
        auxiliary=bool(value.get("auxiliary", False)),
        source=str(value.get("source") or "").strip(),
    )


def parse_service_observations(text: str) -> tuple[ServiceInstance, ...]:
    """Parse only explicitly structured JSONL service observations.

    Malformed lines and non-service records are ignored; the schema is a strict
    opt-in (``"type": "service_observation"``) so unrelated JSONL is never
    mistaken for discovered services.
    """

    instances: list[ServiceInstance] = []
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(value, dict) or value.get("type") != "service_observation":
            continue
        instance = _instance_from_mapping(value)
        if instance is not None:
            instances.append(instance)
    return tuple(instances)


@lru_cache(maxsize=64)
def _read_inventory_cached(resolved_path: str, mtime_ns: int, size: int) -> str:
    """Read one inventory snapshot; any mtime/size change invalidates."""
    return Path(resolved_path).read_text(encoding="utf-8")


def _inventory_text(path: str | Path) -> str | None:
    """Read the inventory file once per mtime+size snapshot (``None`` when absent).

    Shared by the service and surface readers so a discovery pass that consults
    both parses ``state/service-inventory.jsonl`` from a single disk read.
    """
    target = Path(path)
    try:
        st = target.stat()
        return _read_inventory_cached(str(target.resolve()), st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def read_service_inventory(path: str | Path) -> tuple[ServiceInstance, ...]:
    """Read discovered services from an inventory file (empty when absent)."""

    text = _inventory_text(path)
    if text is None:
        return ()
    return parse_service_observations(text)


def _merge(left: ServiceInstance, right: ServiceInstance) -> ServiceInstance:
    """Merge two records for the same instance, keeping the richer field."""

    return ServiceInstance(
        host=left.host,
        transport=left.transport,
        port=left.port,
        service=left.service or right.service,
        product=left.product or right.product,
        version=left.version or right.version,
        confidence=max(left.confidence, right.confidence),
        tls=left.tls or right.tls,
        auxiliary=left.auxiliary or right.auxiliary,
        source=left.source or right.source,
    )


def dedupe_instances(instances: Iterable[ServiceInstance]) -> tuple[ServiceInstance, ...]:
    """Collapse duplicate and auxiliary listeners into canonical instances.

    Primary services dedupe on ``(host, transport, port)``. Auxiliary/ephemeral
    listeners dedupe per host on ``(service, product, version, tls)`` using the
    lowest observed port as the representative, so a dynamic range shares one
    obligation set while distinct hosts still receive host-specific checks.
    """

    merged: dict[tuple, ServiceInstance] = {}
    for instance in instances:
        if instance.auxiliary:
            key = (
                "auxiliary",
                instance.host,
                instance.transport,
                instance.service.lower(),
                instance.product.lower(),
                instance.version.lower(),
                instance.tls,
                instance.is_unknown,
            )
        else:
            key = ("primary", instance.host, instance.transport, instance.port)
        existing = merged.get(key)
        if existing is None:
            merged[key] = instance
            continue
        combined = _merge(existing, instance)
        if instance.auxiliary:
            combined = replace(combined, port=min(existing.port, instance.port))
        merged[key] = combined
    return tuple(merged.values())


def service_checks(instance: ServiceInstance) -> tuple[str, ...]:
    """Return the applicable checks for one instance.

    Unknown/low-confidence identifications get a single bounded fallback
    obligation; dynamic/auxiliary listeners get a bounded identification-only
    cell instead of the full matrix; everything else receives the core checks
    plus TLS configuration when the transport warrants it.
    """

    if instance.is_unknown:
        return (UNKNOWN_IDENTIFICATION,)
    if instance.auxiliary:
        return (IDENTIFICATION,)
    checks = list(_CORE_CHECKS)
    if instance.is_tls:
        checks.append(TLS_CONFIGURATION)
    return tuple(checks)


def obligation_key(instance: ServiceInstance, check: str) -> str:
    """Return the canonical ``service:<host>:<transport>:<port>:<check>`` key."""

    return f"service:{instance.host}:{instance.transport}:{instance.port}:{check}"


def service_obligations(instances: Iterable[ServiceInstance]) -> tuple[str, ...]:
    """Return the sorted, de-duplicated obligations for a service inventory."""

    keys = {
        obligation_key(instance, check)
        for instance in dedupe_instances(instances)
        for check in service_checks(instance)
    }
    return tuple(sorted(keys))


def discover_service_obligations(engagement: str | Path) -> tuple[str, ...]:
    """Return the dynamic service obligations recorded for an engagement."""

    return service_obligations(read_service_inventory(Path(engagement) / INVENTORY_RELATIVE_PATH))


# ---------------------------------------------------------------------------
# Scope-supplied credential obligations
# ---------------------------------------------------------------------------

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
                return canonical_host(parsed.hostname)
        except ValueError:
            pass
    if ":" in text and not text.startswith("["):
        try:
            ipaddress.ip_address(text)
        except ValueError:
            host_part, _, maybe_port = text.rpartition(":")
            if host_part and maybe_port.isdigit():
                return canonical_host(host_part)
    return canonical_host(text)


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
    # Check nested container keys first (e.g., auth: {credentials: [...], accounts: [...]})
    consumed_containers: set[str] = set()
    for container_key in _CREDENTIAL_CONTAINER_KEYS:
        if container_key in lowered_map:
            consumed_containers.add(container_key)
            pairs.extend(_extract_credential_pairs(lowered_map[container_key][1], default_host))

    if strict_auth_container:
        # Under ``auth:``, only nested credential containers or explicit credential dicts
        # are parsed so auth config keys like ``type: oauth2`` never become credentials.
        for norm_key, (raw_key, val) in lowered_map.items():
            if norm_key in consumed_containers:
                continue
            if isinstance(val, Mapping) and (
                _looks_like_single_credential_dict(val)
                or set(str(k).strip().lower() for k in val) & _CREDENTIAL_SECRET_OR_META_KEYS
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
        else:
            # Flat mapping ``username: password`` under credentials/accounts/users.
            if raw_key and not isinstance(val, bool) and val is not None:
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


# ---------------------------------------------------------------------------
# Generic business-logic surface routing & work items
# ---------------------------------------------------------------------------

BUSINESS_LOGIC_SKILL = "business-logic"
_BUSINESS_LOGIC_CHECKS = (
    "state-transition",
    "idempotency-replay",
    "boundary-value",
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_SURFACE_OBSERVATION_TYPES = frozenset(
    {"surface_observation", "route_observation", "endpoint_observation"}
)

_SURFACE_SINGLE_TOKENS: tuple[tuple[str, str], ...] = (
    ("referral", "referral"),
    ("referrals", "referral"),
    ("referrer", "referral"),
    ("reward", "reward"),
    ("rewards", "reward"),
    ("cashback", "reward"),
    ("rebate", "reward"),
    ("bonus", "reward"),
    ("loyalty", "loyalty"),
    ("giftcard", "gift-card"),
    ("giftcards", "gift-card"),
    ("voucher", "gift-card"),
    ("vouchers", "gift-card"),
    ("points", "points"),
    ("coupon", "coupon"),
    ("coupons", "coupon"),
    ("promocode", "coupon"),
    ("promo", "coupon"),
    ("accountcredit", "account-credit"),
    ("storecredit", "account-credit"),
    ("wallet", "account-credit"),
    ("credit", "account-credit"),
    ("credits", "account-credit"),
)

_SURFACE_PHRASE_TOKENS: tuple[tuple[tuple[str, str], str], ...] = (
    (("account", "credit"), "account-credit"),
    (("account", "credits"), "account-credit"),
    (("store", "credit"), "account-credit"),
    (("store", "credits"), "account-credit"),
    (("credit", "balance"), "account-credit"),
    (("credit", "transfer"), "account-credit"),
    (("gift", "card"), "gift-card"),
    (("gift", "cards"), "gift-card"),
    (("loyalty", "point"), "loyalty"),
    (("loyalty", "points"), "loyalty"),
    (("reward", "point"), "reward"),
    (("reward", "points"), "reward"),
    (("redeem", "point"), "points"),
    (("redeem", "points"), "points"),
    (("referral", "code"), "referral"),
    (("referral", "bonus"), "referral"),
    (("signup", "bonus"), "reward"),
    (("promo", "code"), "coupon"),
    (("promo", "codes"), "coupon"),
)


@dataclass(frozen=True)
class SurfaceObservation:
    """One recon-discovered application route or functional surface."""

    host: str
    surface: str
    method: str = ""
    category: str = ""
    description: str = ""
    source: str = ""


@dataclass(frozen=True)
class BusinessLogicWorkItem:
    """Deterministic business-logic work item derived from a recon surface."""

    key: str
    host: str
    surface: str
    surface_class: str
    skill: str
    vuln_class: str
    candidate_source: str
    check: str
    title: str

    def to_dict(self) -> dict[str, str]:
        return {
            "key": self.key,
            "host": self.host,
            "surface": self.surface,
            "surface_class": self.surface_class,
            "skill": self.skill,
            "vuln_class": self.vuln_class,
            "candidate_source": self.candidate_source,
            "check": self.check,
            "title": self.title,
        }


def _surface_tokens(text: str) -> list[str]:
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", str(text or ""))
    return [tok for tok in re.split(r"[^a-z0-9]+", spaced.lower()) if tok]


def classify_business_logic_surface(
    surface: str, *, description: str = "", category: str = ""
) -> str | None:
    """Return canonical business-logic surface class or ``None`` when unrelated."""
    tokens = _surface_tokens(f"{surface} {category} {description}")
    if not tokens:
        return None
    pairs = set(zip(tokens, tokens[1:], strict=False))
    for phrase, surface_class in _SURFACE_PHRASE_TOKENS:
        if phrase in pairs:
            return surface_class
    token_set = set(tokens)
    for token, surface_class in _SURFACE_SINGLE_TOKENS:
        if token in token_set:
            return surface_class
    return None


def _surface_slug(surface: str, method: str = "") -> str:
    combined = (
        f"{method} {surface}".strip()
        if method and not surface.upper().startswith(method.upper())
        else surface
    )
    parts = [tok for tok in re.split(r"[^a-z0-9]+", combined.lower()) if tok]
    return "-".join(parts) or "surface"


def _surface_from_item(
    item: SurfaceObservation | str | Mapping[str, Any],
) -> SurfaceObservation | None:
    if isinstance(item, SurfaceObservation):
        return item if item.surface.strip() else None
    if isinstance(item, str):
        text = item.strip()
        return SurfaceObservation(host="", surface=text) if text else None
    if isinstance(item, Mapping):
        raw_surface = str(
            item.get("surface")
            or item.get("route")
            or item.get("endpoint")
            or item.get("path")
            or ""
        ).strip()
        if not raw_surface:
            return None
        return SurfaceObservation(
            host=canonical_host(str(item.get("host") or item.get("target") or "")),
            surface=raw_surface,
            method=str(item.get("method") or "").strip().upper(),
            category=str(item.get("category") or "").strip(),
            description=str(item.get("description") or item.get("notes") or "").strip(),
            source=str(item.get("source") or "").strip(),
        )
    return None


def parse_surface_observations(text: str) -> tuple[SurfaceObservation, ...]:
    """Parse structured JSONL surface observations from ``service-inventory.jsonl``."""
    observations: list[SurfaceObservation] = []
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(value, dict):
            continue
        record_type = str(value.get("type") or "").strip()
        if record_type not in _SURFACE_OBSERVATION_TYPES and not (
            record_type == "service_observation"
            and any(value.get(key) for key in ("surface", "route", "endpoint", "path"))
        ):
            continue
        obs = _surface_from_item(value)
        if obs is not None:
            observations.append(obs)
    return tuple(observations)


def read_surface_inventory(path: str | Path) -> tuple[SurfaceObservation, ...]:
    """Read recon-discovered surfaces from an inventory file (empty when absent)."""
    text = _inventory_text(path)
    if text is None:
        return ()
    return parse_surface_observations(text)


def business_logic_checks(surface_class: str) -> tuple[str, ...]:
    """Return the deterministic check set for one business-logic surface class."""
    if not surface_class:
        return ()
    return _BUSINESS_LOGIC_CHECKS


def business_logic_work_items(
    surfaces: Iterable[SurfaceObservation | str | Mapping[str, Any]],
) -> tuple[BusinessLogicWorkItem, ...]:
    """Build deterministic ``business-logic`` work items for matching recon surfaces."""
    by_key: dict[str, BusinessLogicWorkItem] = {}
    for raw in surfaces:
        obs = _surface_from_item(raw)
        if obs is None:
            continue
        surface_class = classify_business_logic_surface(
            obs.surface, description=obs.description, category=obs.category
        )
        if surface_class is None:
            continue
        slug = _surface_slug(obs.surface, obs.method)
        display_surface = (
            f"{obs.method} {obs.surface}".strip()
            if obs.method and not obs.surface.upper().startswith(obs.method.upper())
            else obs.surface
        )
        for check in business_logic_checks(surface_class):
            key = (
                f"business-logic:{obs.host}:{slug}:{check}"
                if obs.host
                else f"business-logic:{slug}:{check}"
            )
            by_key.setdefault(
                key,
                BusinessLogicWorkItem(
                    key=key,
                    host=obs.host,
                    surface=display_surface,
                    surface_class=surface_class,
                    skill=BUSINESS_LOGIC_SKILL,
                    vuln_class="workflow-state-abuse",
                    candidate_source=surface_class,
                    check=check,
                    title=(f"Test {surface_class} {check.replace('-', ' ')} on {display_surface}"),
                ),
            )
    return tuple(sorted(by_key.values(), key=lambda item: item.key))


def business_logic_obligations(
    surfaces: Iterable[SurfaceObservation | str | Mapping[str, Any]],
) -> tuple[str, ...]:
    """Return sorted, de-duplicated ``business-logic:...`` obligation keys for surfaces."""
    return tuple(item.key for item in business_logic_work_items(surfaces))


def discover_business_logic_obligations(engagement: str | Path) -> tuple[str, ...]:
    """Return dynamic business-logic obligations from recon surface observations."""
    return business_logic_obligations(
        read_surface_inventory(Path(engagement) / INVENTORY_RELATIVE_PATH)
    )


def discover_business_logic_work_items(engagement: str | Path) -> tuple[BusinessLogicWorkItem, ...]:
    """Return deterministic ``business-logic`` work items from recon inventory and scope routes."""
    eng_path = Path(engagement)
    surfaces: list[SurfaceObservation | str] = list(
        read_surface_inventory(eng_path / INVENTORY_RELATIVE_PATH)
    )
    scope_path = eng_path / "scope" / "scope.yaml"
    if scope_path.is_file():
        try:
            loaded = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            loaded = None
        if isinstance(loaded, Mapping):
            default_host = _default_scope_host(loaded)
            declared = (loaded.get("engagement") or {}).get("coverage_obligations") or []
            for item in declared if isinstance(declared, list) else []:
                text = str(item or "").strip()
                if text:
                    surfaces.append(SurfaceObservation(host=default_host, surface=text))
    return business_logic_work_items(surfaces)
