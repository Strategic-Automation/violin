"""Assessment-depth profiles (`quick`, `standard`, `deep`) and coverage expansion.

Centralizes the coverage contract for each assessment depth so bootstrap,
disposition writes, phase-exit gates, reporting, and benchmark scoring share
one deterministic obligation-expansion and provenance model.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import state
from .component_inventory import discover_component_obligations
from .phases import Phase
from .scope_policy import PHASE_ACTIONS
from .scope_policy import action_key as _normalize_action
from .service_inventory import (
    AUTHENTICATION,
    IDENTIFICATION,
    INVENTORY_RELATIVE_PATH,
    PROTOCOL_SECURITY,
    TRANSPORT_UDP,
    UNAUTHENTICATED_ACCESS,
    UNKNOWN_IDENTIFICATION,
    VERSION_RESEARCH,
    ServiceInstance,
    credential_obligations,
    dedupe_instances,
    discover_business_logic_obligations,
    obligation_key,
    read_service_inventory,
    service_checks,
)

EXPECTED_METHODOLOGY_GATES = frozenset(
    {
        "information-gathering",
        "configuration-deployment",
        "authentication-session",
        "authorization",
        "input-validation",
        "error-handling",
        "cryptography",
        "business-logic",
        "client-side",
        "api-testing",
    }
)

AssessmentDepth = Literal["quick", "standard", "deep"]
ObligationProvenance = Literal[
    "client_scope",
    "discovered_surface",
    "baseline_methodology",
    "depth_profile",
]

ASSESSMENT_DEPTHS: tuple[AssessmentDepth, ...] = ("quick", "standard", "deep")
DEFAULT_ASSESSMENT_DEPTH: AssessmentDepth = "standard"
DEPTH_CHANGES_RELATIVE_PATH = Path("state") / "depth-changes.jsonl"

QUICK_METHODOLOGY_GATES: frozenset[str] = frozenset(
    {
        "information-gathering",
        "configuration-deployment",
        "authentication-session",
        "authorization",
        "input-validation",
        "api-testing",
    }
)

QUICK_DEPTH_LIMITATION_NOTICE = (
    "Quick assessment depth bounds coverage to explicit client-declared targets and "
    "core web/API checks (skipping exhaustive port scans, UDP/IPv6 sweeps, and "
    "broad-surface auto-expansion). Findings and negative observations from a quick "
    "assessment are bounded and cannot be reported as exhaustive coverage."
)

DEEP_AUTH_SESSION_CHECK = "auth-session"

_DEEP_DEPTH_OBLIGATIONS: tuple[tuple[str, str], ...] = (
    (
        "depth:network:exhaustive-tcp-ports",
        "Full TCP port discovery and service enumeration across in-scope targets.",
    ),
    (
        "depth:network:protocol-enumeration",
        "Deep protocol, banner, and transport security enumeration across discovered services.",
    ),
    (
        "depth:network:udp-discovery",
        "Bounded UDP service discovery across in-scope targets where permitted by ROE.",
    ),
    (
        "depth:network:ipv6-surface",
        "IPv6 reachability and dual-stack service enumeration where permitted by ROE.",
    ),
    (
        "depth:auth:session-and-privilege-matrix",
        "Multi-role authentication, session lifecycle, and privilege boundary verification.",
    ),
    (
        "depth:input:parameter-injection-matrix",
        "Per-parameter injection and encoding coverage across every discovered query, form, "
        "path, and JSON parameter on in-scope routes, including type-confusion and "
        "filter/ordering parameters.",
    ),
    (
        "depth:logic:business-rule-abuse",
        "Business-rule and parameter-tampering abuse of every discovered state-changing flow: "
        "pricing, discounts, credits and referral codes, shipping, and quantity or inventory.",
    ),
    (
        "depth:client:stored-sink-verification",
        "Stored and client-side sink verification: every persisted user-controlled field is "
        "re-fetched and rendered as a second principal before the class is dispositioned.",
    ),
)

_RECON_ACTION_KEYS = frozenset(_normalize_action(a) for a in PHASE_ACTIONS[Phase.RECON])
_ACTIVE_ASSESSMENT_ACTION_KEYS = frozenset(
    {
        "vulnerability scanning",
        *(
            _normalize_action(a)
            for phase in (Phase.VULN_RESEARCH, Phase.EXPLOITATION)
            for a in PHASE_ACTIONS[phase]
            if a not in {"cve-research", "exploitdb"}
        ),
    }
)

_FORBIDDEN_KEYWORDS_BY_OBLIGATION: dict[str, tuple[str, ...]] = {
    "depth:network:exhaustive-tcp-ports": (
        "port scanning",
        "port scan",
        "full port scan",
        "exhaustive port scan",
        "host port discovery",
        "active scanning",
    ),
    "depth:network:protocol-enumeration": (
        "banner grabbing",
        "version detection",
        "protocol enumeration",
        "vulnerability scanning",
        "active scanning",
    ),
    "depth:network:udp-discovery": (
        "udp",
        "udp scanning",
        "udp discovery",
        "port scanning",
        "host port discovery",
        "active scanning",
    ),
    "depth:network:ipv6-surface": (
        "ipv6",
        "ipv6 scanning",
        "ipv6 discovery",
        "active scanning",
    ),
    "depth:auth:session-and-privilege-matrix": (
        "authentication testing",
        "auth testing",
        "session testing",
        "credential testing",
        "vulnerability research",
    ),
    "depth:input:parameter-injection-matrix": (
        "injection testing",
        "input fuzzing",
        "fuzzing",
        "vulnerability research",
    ),
    "depth:logic:business-rule-abuse": (
        "business logic abuse",
        "abuse of business logic",
        "workflow abuse",
        "vulnerability research",
    ),
    "depth:client:stored-sink-verification": (
        "stored cross-site scripting testing",
        "stored xss testing",
        "cross-site scripting testing",
        "vulnerability research",
    ),
}


class DepthProfileConfig(BaseModel):
    """Typed Pydantic v2 contract for ``engagement.assessment_depth``."""

    model_config = ConfigDict(extra="forbid")

    assessment_depth: AssessmentDepth = Field(
        default=DEFAULT_ASSESSMENT_DEPTH,
        description="Coverage depth profile: quick, standard, or deep.",
    )

    @field_validator("assessment_depth", mode="before")
    @classmethod
    def _normalize_depth(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError(
                f"invalid assessment_depth {value!r}; expected one of: quick, standard, deep"
            )
        normalized = value.strip().lower()
        if normalized not in ASSESSMENT_DEPTHS:
            raise ValueError(
                f"invalid assessment_depth {value!r}; expected one of: quick, standard, deep"
            )
        return normalized


class DepthChangeRecord(BaseModel):
    """Typed audit record persisted when engagement depth changes mid-engagement."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = 1
    timestamp: str
    previous_depth: AssessmentDepth
    new_depth: AssessmentDepth
    reason: str = Field(..., min_length=1)
    approved_by: str = Field(..., min_length=1)

    @field_validator("previous_depth", "new_depth", mode="before")
    @classmethod
    def _validate_depths(cls, value: object) -> str:
        return validate_assessment_depth(value)

    @field_validator("reason", "approved_by", mode="after")
    @classmethod
    def _require_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must not be blank")
        return stripped


@dataclass(frozen=True)
class ObligationSpec:
    """One coverage or methodology obligation with provenance and initial disposition."""

    key: str
    provenance: ObligationProvenance
    initial_status: Literal["pending", "blocked", "not_applicable"] = "pending"
    initial_reason: str = ""
    description: str = ""


@dataclass(frozen=True)
class DepthExpansionResult:
    """Resolved depth profile, obligations, methodology gates, and provenance summary."""

    assessment_depth: AssessmentDepth
    obligations: tuple[ObligationSpec, ...]
    methodology_obligations: tuple[ObligationSpec, ...]
    require_corroboration: bool
    limitations: tuple[str, ...] = ()

    @property
    def obligation_keys(self) -> tuple[str, ...]:
        """Return ordered normalized coverage-matrix obligation keys."""
        return tuple(item.key for item in self.obligations)

    @property
    def methodology_gates(self) -> frozenset[str]:
        """Return required methodology gate names for this depth."""
        return frozenset(item.key for item in self.methodology_obligations)

    def provenance_summary(self) -> dict[str, Any]:
        """Return counts of obligations grouped by provenance source."""
        by_provenance: dict[str, int] = {
            "client_scope": 0,
            "discovered_surface": 0,
            "baseline_methodology": len(self.methodology_obligations),
            "depth_profile": 0,
        }
        for item in self.obligations:
            by_provenance[item.provenance] += 1
        return {
            "assessment_depth": self.assessment_depth,
            "require_corroboration": self.require_corroboration,
            "total_coverage_obligations": len(self.obligations),
            "blocked_coverage_obligations": sum(
                1 for item in self.obligations if item.initial_status == "blocked"
            ),
            "total_methodology_gates": len(self.methodology_obligations),
            "by_provenance": by_provenance,
        }


def validate_assessment_depth(value: object) -> AssessmentDepth:
    """Validate an explicit ``assessment_depth`` value fail-closed."""
    return DepthProfileConfig(assessment_depth=value).assessment_depth


def resolve_assessment_depth(scope_data: Mapping[str, Any] | None) -> AssessmentDepth:
    """Resolve ``engagement.assessment_depth`` from parsed scope data, defaulting to ``standard``."""
    if scope_data is None:
        return DEFAULT_ASSESSMENT_DEPTH
    if not isinstance(scope_data, Mapping):
        raise ValueError("scope.yaml root must be a mapping")
    engagement = scope_data.get("engagement")
    if engagement is None:
        return DEFAULT_ASSESSMENT_DEPTH
    if not isinstance(engagement, Mapping):
        raise ValueError("scope.engagement must be a mapping")
    if "assessment_depth" not in engagement or engagement.get("assessment_depth") is None:
        return DEFAULT_ASSESSMENT_DEPTH
    return validate_assessment_depth(engagement.get("assessment_depth"))


def _read_scope_mapping(eng_dir: str | Path) -> dict[str, Any]:
    """Load ``scope/scope.yaml`` as a mapping, returning ``{}`` when absent."""
    from ..commands.targets import read_scope_yaml

    scope_path = Path(eng_dir) / "scope" / "scope.yaml"
    if not scope_path.is_file():
        return {}
    loaded, exc = read_scope_yaml(scope_path)
    if exc is not None:
        raise ValueError(f"invalid scope.yaml: {exc}") from exc
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError("scope.yaml root must be a mapping")
    return loaded


def load_assessment_depth(eng_dir: str | Path) -> AssessmentDepth:
    """Load and validate ``engagement.assessment_depth`` from an engagement directory."""
    return resolve_assessment_depth(_read_scope_mapping(eng_dir))


def required_methodology_gates(depth: AssessmentDepth) -> frozenset[str]:
    """Return required WSTG methodology gate categories for ``depth``."""
    validated = validate_assessment_depth(depth)
    if validated == "quick":
        return QUICK_METHODOLOGY_GATES
    return EXPECTED_METHODOLOGY_GATES


def _is_ipv6_host(host: str) -> bool:
    candidate = str(host or "").strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1].strip()
    try:
        return ipaddress.ip_address(candidate).version == 6
    except ValueError:
        return False


def _has_declared_scope_surface(scope_data: Mapping[str, Any]) -> bool:
    engagement = scope_data.get("engagement")
    if isinstance(engagement, Mapping) and any(
        str(item).strip() for item in (engagement.get("coverage_obligations") or [])
    ):
        return True
    targets = scope_data.get("targets")
    if not isinstance(targets, Mapping):
        return False
    for field in ("ip_addresses", "cidrs", "domains", "hostnames", "urls", "in_scope_urls"):
        values = targets.get(field)
        if isinstance(values, list) and any(str(item).strip() for item in values):
            return True
    roles = targets.get("roles")
    if isinstance(roles, Mapping):
        return any(
            (isinstance(v, list) and any(str(x).strip() for x in v))
            or (isinstance(v, str) and v.strip())
            for v in roles.values()
        )
    return False


def _roe_context(scope_data: Mapping[str, Any]) -> tuple[str, set[str], set[str], set[int]]:
    mode = str(scope_data.get("mode") or "").strip().lower()
    roe = scope_data.get("rules_of_engagement")
    roe_map = roe if isinstance(roe, Mapping) else {}
    allowed = {
        _normalize_action(item)
        for item in (roe_map.get("allowed_actions") or [])
        if _normalize_action(item)
    }
    forbidden = {
        _normalize_action(item)
        for item in (roe_map.get("forbidden_actions") or [])
        if _normalize_action(item)
    }
    exclusions = scope_data.get("exclusions")
    excl_map = exclusions if isinstance(exclusions, Mapping) else {}
    excluded_ports: set[int] = set()
    for raw_port in excl_map.get("ports") or []:
        try:
            excluded_ports.add(int(raw_port))
        except (TypeError, ValueError):
            continue
    return mode, allowed, forbidden, excluded_ports


def _deep_obligation_block_reason(
    key: str,
    scope_data: Mapping[str, Any],
    *,
    roe_ctx: tuple[str, set[str], set[str], set[int]] | None = None,
) -> str:
    """Return a guard-referencing block reason when scope/ROE prohibits a deep obligation."""
    mode, allowed, forbidden, _ = roe_ctx if roe_ctx is not None else _roe_context(scope_data)
    if mode == "passive-recon":
        return "blocked by scope/ROE guard: mode 'passive-recon' prohibits active probing"

    is_auth_matrix = key == "depth:auth:session-and-privilege-matrix"
    if is_auth_matrix and mode == "active-recon":
        return "blocked by scope/ROE guard: mode 'active-recon' prohibits authentication/session exploitation"

    for keyword in _FORBIDDEN_KEYWORDS_BY_OBLIGATION.get(key, ()):
        if _normalize_action(keyword) in forbidden:
            return (
                f"blocked by scope/ROE guard: rules_of_engagement.forbidden_actions "
                f"prohibits '{keyword}'"
            )

    if allowed:
        if is_auth_matrix and not (allowed & _ACTIVE_ASSESSMENT_ACTION_KEYS):
            return (
                "blocked by scope/ROE guard: rules_of_engagement.allowed_actions does not "
                "authorize active vulnerability research or auth testing"
            )
        if not is_auth_matrix and not (
            allowed & (_RECON_ACTION_KEYS | _ACTIVE_ASSESSMENT_ACTION_KEYS)
        ):
            return (
                "blocked by scope/ROE guard: rules_of_engagement.allowed_actions does not "
                "authorize active network or protocol discovery"
            )
    return ""


def _deep_service_block_reason(
    instance: ServiceInstance,
    check: str,
    scope_data: Mapping[str, Any],
    *,
    roe_ctx: tuple[str, set[str], set[str], set[int]] | None = None,
) -> str:
    """Return a guard-referencing block reason when scope/ROE prohibits a service check."""
    mode, allowed, forbidden, excluded_ports = (
        roe_ctx if roe_ctx is not None else _roe_context(scope_data)
    )
    if instance.port in excluded_ports:
        return (
            f"blocked by scope/ROE guard: port {instance.port} is listed in scope.exclusions.ports"
        )
    if mode == "passive-recon":
        return "blocked by scope/ROE guard: mode 'passive-recon' prohibits active service probing"
    if instance.transport == TRANSPORT_UDP:
        for keyword in _FORBIDDEN_KEYWORDS_BY_OBLIGATION["depth:network:udp-discovery"]:
            if _normalize_action(keyword) in forbidden:
                return (
                    f"blocked by scope/ROE guard: rules_of_engagement.forbidden_actions "
                    f"prohibits '{keyword}'"
                )
    if _is_ipv6_host(instance.host):
        for keyword in _FORBIDDEN_KEYWORDS_BY_OBLIGATION["depth:network:ipv6-surface"]:
            if _normalize_action(keyword) in forbidden:
                return (
                    f"blocked by scope/ROE guard: rules_of_engagement.forbidden_actions "
                    f"prohibits '{keyword}'"
                )
    if check in {AUTHENTICATION, DEEP_AUTH_SESSION_CHECK}:
        if mode == "active-recon":
            return (
                "blocked by scope/ROE guard: mode 'active-recon' prohibits "
                "authentication/session testing"
            )
        for keyword in _FORBIDDEN_KEYWORDS_BY_OBLIGATION["depth:auth:session-and-privilege-matrix"]:
            if _normalize_action(keyword) in forbidden:
                return (
                    f"blocked by scope/ROE guard: rules_of_engagement.forbidden_actions "
                    f"prohibits '{keyword}'"
                )
        if allowed and not (allowed & _ACTIVE_ASSESSMENT_ACTION_KEYS):
            return (
                "blocked by scope/ROE guard: rules_of_engagement.allowed_actions does not "
                "authorize authentication/session testing"
            )
    return ""


def _service_checks_for_depth(instance: ServiceInstance, depth: AssessmentDepth) -> tuple[str, ...]:
    if depth == "quick":
        if (
            instance.transport == TRANSPORT_UDP
            or _is_ipv6_host(instance.host)
            or instance.auxiliary
        ):
            return ()
        if instance.is_unknown:
            return (UNKNOWN_IDENTIFICATION,)
        return (IDENTIFICATION, UNAUTHENTICATED_ACCESS)

    if depth == "standard":
        return service_checks(instance)

    # deep
    if instance.is_unknown:
        return (UNKNOWN_IDENTIFICATION,)
    if instance.auxiliary:
        return (
            IDENTIFICATION,
            UNAUTHENTICATED_ACCESS,
            VERSION_RESEARCH,
            PROTOCOL_SECURITY,
        )
    return (*service_checks(instance), DEEP_AUTH_SESSION_CHECK)


def expand_coverage_obligations(
    eng_dir: str | Path | None = None,
    scope_data: Mapping[str, Any] | None = None,
) -> DepthExpansionResult:
    """Expand client scope, discovered surface, methodology, and depth obligations.

    Every obligation carries provenance metadata (``client_scope``,
    ``discovered_surface``, ``baseline_methodology``, or ``depth_profile``).
    When ``scope_data`` omits ``engagement.assessment_depth``, ``standard`` is
    used so existing engagements preserve identical expectations.
    """
    resolved_scope: Mapping[str, Any]
    if scope_data is not None:
        resolved_scope = scope_data
    elif eng_dir is not None:
        resolved_scope = _read_scope_mapping(eng_dir)
    else:
        resolved_scope = {}

    depth = resolve_assessment_depth(resolved_scope)
    roe_ctx = _roe_context(resolved_scope) if depth == "deep" else None
    gates = required_methodology_gates(depth)
    methodology_obligations = tuple(
        ObligationSpec(key=gate, provenance="baseline_methodology") for gate in sorted(gates)
    )

    obligations_by_key: dict[str, ObligationSpec] = {}

    # 1. Explicit client_scope obligations from scope.yaml
    engagement_cfg = resolved_scope.get("engagement")
    raw_declared = (
        engagement_cfg.get("coverage_obligations") if isinstance(engagement_cfg, Mapping) else None
    )
    for item in raw_declared if isinstance(raw_declared, list) else []:
        normalized = str(item).strip().lower()
        if normalized and normalized not in obligations_by_key:
            obligations_by_key[normalized] = ObligationSpec(
                key=normalized,
                provenance="client_scope",
            )
    for normalized in credential_obligations(resolved_scope):
        if normalized and normalized not in obligations_by_key:
            obligations_by_key[normalized] = ObligationSpec(
                key=normalized,
                provenance="client_scope",
            )

    # 2. Discovered surface obligations from state/service-inventory.jsonl
    if eng_dir is not None:
        instances = dedupe_instances(
            read_service_inventory(Path(eng_dir) / INVENTORY_RELATIVE_PATH)
        )
        for instance in instances:
            for check in _service_checks_for_depth(instance, depth):
                key = obligation_key(instance, check)
                if key in obligations_by_key:
                    continue
                block_reason = (
                    _deep_service_block_reason(instance, check, resolved_scope, roe_ctx=roe_ctx)
                    if depth == "deep"
                    else ""
                )
                obligations_by_key[key] = ObligationSpec(
                    key=key,
                    provenance="discovered_surface",
                    initial_status="blocked" if block_reason else "pending",
                    initial_reason=block_reason,
                )
        for normalized in discover_business_logic_obligations(eng_dir):
            if normalized and normalized not in obligations_by_key:
                obligations_by_key[normalized] = ObligationSpec(
                    key=normalized,
                    provenance="discovered_surface",
                )
        for normalized in discover_component_obligations(eng_dir):
            if normalized and normalized not in obligations_by_key:
                obligations_by_key[normalized] = ObligationSpec(
                    key=normalized,
                    provenance="discovered_surface",
                )

    # 3. Depth-profile obligations (deep expands beyond explicit + discovered surface)
    if depth == "deep" and _has_declared_scope_surface(resolved_scope):
        for key, description in _DEEP_DEPTH_OBLIGATIONS:
            if key in obligations_by_key:
                continue
            block_reason = _deep_obligation_block_reason(key, resolved_scope, roe_ctx=roe_ctx)
            obligations_by_key[key] = ObligationSpec(
                key=key,
                provenance="depth_profile",
                initial_status="blocked" if block_reason else "pending",
                initial_reason=block_reason,
                description=description,
            )

    limitations = (QUICK_DEPTH_LIMITATION_NOTICE,) if depth == "quick" else ()
    return DepthExpansionResult(
        assessment_depth=depth,
        obligations=tuple(obligations_by_key.values()),
        methodology_obligations=methodology_obligations,
        require_corroboration=(depth == "deep"),
        limitations=limitations,
    )


def record_depth_change(
    eng_dir: str | Path,
    *,
    previous_depth: str,
    new_depth: str,
    reason: str,
    approved_by: str,
) -> dict[str, Any]:
    """Append an auditable mid-engagement depth transition to ``state/depth-changes.jsonl``.

    Acquires ``workflow_lock`` and ``lock_file`` before writing, validates all
    inputs fail-closed, and never silently mutates ``scope.yaml`` or
    ``coverage-matrix.yaml``.
    """
    eng_path = state.require_existing_eng_dir(eng_dir)
    prev = validate_assessment_depth(previous_depth)
    nxt = validate_assessment_depth(new_depth)
    if prev == nxt:
        raise ValueError(f"new_depth ({nxt!r}) must differ from previous_depth ({prev!r})")

    record = DepthChangeRecord(
        timestamp=datetime.now(UTC).isoformat(),
        previous_depth=prev,
        new_depth=nxt,
        reason=reason,
        approved_by=approved_by,
    )
    payload = record.model_dump()
    log_path = eng_path / DEPTH_CHANGES_RELATIVE_PATH

    with state.workflow_lock(eng_path), state.lock_file(log_path):
        existing = log_path.read_text(encoding="utf-8") if log_path.is_file() else ""
        if existing and not existing.endswith("\n"):
            existing += "\n"
        line = json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n"
        state.atomic_text(log_path, existing + line)

    return payload


def read_depth_changes(eng_dir: str | Path) -> list[dict[str, Any]]:
    """Read and validate recorded mid-engagement depth changes."""
    log_path = Path(eng_dir) / DEPTH_CHANGES_RELATIVE_PATH
    if not log_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for index, raw_line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in depth-changes.jsonl line {index}: {exc}") from exc
        record = DepthChangeRecord.model_validate(parsed)
        entries.append(record.model_dump())
    return entries


def summarize_depth_profile(
    eng_dir: str | Path,
    *,
    expansion: DepthExpansionResult | None = None,
) -> dict[str, Any]:
    """Build a read-only summary of depth profile, provenance, and depth-change history."""
    eng_path = Path(eng_dir)
    resolved_expansion = (
        expansion if expansion is not None else expand_coverage_obligations(eng_path)
    )
    changes = read_depth_changes(eng_path)
    return {
        **resolved_expansion.provenance_summary(),
        "limitations": list(resolved_expansion.limitations),
        "depth_changes_count": len(changes),
        "latest_depth_change": changes[-1] if changes else None,
    }


__all__ = [
    "ASSESSMENT_DEPTHS",
    "DEEP_AUTH_SESSION_CHECK",
    "DEFAULT_ASSESSMENT_DEPTH",
    "DEPTH_CHANGES_RELATIVE_PATH",
    "QUICK_DEPTH_LIMITATION_NOTICE",
    "QUICK_METHODOLOGY_GATES",
    "AssessmentDepth",
    "DepthChangeRecord",
    "DepthExpansionResult",
    "DepthProfileConfig",
    "ObligationProvenance",
    "ObligationSpec",
    "expand_coverage_obligations",
    "load_assessment_depth",
    "read_depth_changes",
    "record_depth_change",
    "required_methodology_gates",
    "resolve_assessment_depth",
    "summarize_depth_profile",
    "validate_assessment_depth",
]
