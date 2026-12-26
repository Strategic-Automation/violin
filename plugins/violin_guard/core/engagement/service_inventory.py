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
from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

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


from .business_logic_surfaces import (  # noqa: E402
    BUSINESS_LOGIC_SKILL,
    BusinessLogicWorkItem,
    SurfaceObservation,
    business_logic_checks,
    business_logic_obligations,
    business_logic_work_items,
    classify_business_logic_surface,
    discover_business_logic_obligations,
    discover_business_logic_work_items,
    parse_surface_observations,
    read_surface_inventory,
)
from .credential_obligations import (  # noqa: E402
    credential_obligations,
)
