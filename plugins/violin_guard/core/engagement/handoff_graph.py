"""Static ``handoff-graph.yaml`` loading, schema validation, and route resolution.

Split from ``handoffs.py`` so release-time graph validation never pulls in
mutable parent/child PTT state management.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..skills.skill_catalog import _normalize, skill_spec
from ..skills.skill_policy import resolve_skill_route, routable_context, validate_skill_selection
from .phases import Phase, normalize_phase

__all__ = [
    "HandoffGraphEntryModel",
    "HandoffGraphModel",
    "HandoffRoute",
    "ResolvedHandoffPlan",
    "default_handoff_graph_path",
    "default_skills_root",
    "load_handoff_graph",
    "resolve_handoff_route",
    "validate_handoff_graph",
]


def _repo_root() -> Path:
    # plugins/violin_guard/core/engagement/handoff_graph.py -> repo root
    return Path(__file__).resolve().parents[4]


def default_handoff_graph_path() -> Path:
    """Return the canonical path to ``skills/pentest/references/handoff-graph.yaml``."""
    return _repo_root() / "skills" / "pentest" / "references" / "handoff-graph.yaml"


def default_skills_root() -> Path:
    """Return the canonical shipped ``skills/`` directory."""
    return _repo_root() / "skills"


class HandoffGraphEntryModel(BaseModel):
    """Schema for one scenario trigger entry in ``handoff-graph.yaml``."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    source_skills: str | list[str] = Field(alias="from")
    to: str
    phase: str
    description: str
    vuln_class: str = ""
    candidate_source: str = ""

    @field_validator("source_skills", mode="after")
    @classmethod
    def _validate_source_skills(cls, value: str | list[str]) -> list[str]:
        items = [value] if isinstance(value, str) else list(value)
        cleaned = [_normalize(item) for item in items if str(item).strip()]
        if not cleaned or len(cleaned) != len(items):
            raise ValueError("'from' must be a non-empty skill name or list of skill names")
        return cleaned

    @field_validator("to", "phase", "description", mode="after")
    @classmethod
    def _require_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must be non-empty")
        return stripped


class HandoffGraphModel(BaseModel):
    """Top-level schema for ``handoff-graph.yaml``."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    handoffs: dict[str, HandoffGraphEntryModel]

    @field_validator("handoffs", mode="after")
    @classmethod
    def _require_non_empty_handoffs(
        cls, value: dict[str, HandoffGraphEntryModel]
    ) -> dict[str, HandoffGraphEntryModel]:
        if not value:
            raise ValueError("handoffs mapping must be non-empty")
        for trigger in value:
            if not str(trigger).strip() or _normalize(trigger) != str(trigger).strip():
                raise ValueError(
                    f"handoff trigger {trigger!r} must be a non-empty lowercase kebab-case slug"
                )
        return value


@dataclass(frozen=True)
class HandoffRoute:
    """Validated handoff transition definition loaded from ``handoff-graph.yaml``."""

    trigger: str
    from_skills: tuple[str, ...]
    to_skill: str
    phase: str
    description: str
    vuln_class: str = ""
    candidate_source: str = ""


@dataclass(frozen=True)
class ResolvedHandoffPlan:
    """Deterministic handoff route resolved through ``skill_policy``."""

    route: HandoffRoute
    target_phase: str
    specialist_skill: str
    vulnerability_class: str
    candidate_source: str
    routing_basis: str


def _is_shipped_skill(skill_name: str, skills_root: Path | None) -> bool:
    if skill_spec(skill_name) is None:
        return False
    if skills_root is not None and skills_root.is_dir():
        return (skills_root / skill_name / "SKILL.md").is_file()
    return True


def _parse_and_validate_graph(
    graph_path: Path | None = None,
    *,
    skills_root: Path | None = None,
) -> tuple[dict[str, HandoffRoute], list[str]]:
    path = graph_path or default_handoff_graph_path()
    resolved_skills_root = default_skills_root() if skills_root is None else skills_root
    errors: list[str] = []

    if not path.is_file():
        return {}, [f"handoff graph not found: {path}"]

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return {}, [f"failed to parse handoff graph {path}: {exc}"]

    if not isinstance(raw, dict):
        return {}, [f"handoff graph {path} must be a YAML mapping"]

    try:
        model = HandoffGraphModel.model_validate(raw)
    except ValidationError as exc:
        return {}, [f"invalid handoff graph schema in {path}: {exc}"]

    routes: dict[str, HandoffRoute] = {}
    for trigger, entry in model.handoffs.items():
        to_skill = _normalize(entry.to)
        if not _is_shipped_skill(to_skill, resolved_skills_root):
            errors.append(
                f"handoff {trigger!r}: target skill {entry.to!r} is not a canonical shipped skill"
            )
        from_skills: list[str] = []
        for source in entry.source_skills:
            norm_source = _normalize(source)
            if not _is_shipped_skill(norm_source, resolved_skills_root):
                errors.append(
                    f"handoff {trigger!r}: source skill {source!r} is not a canonical shipped skill"
                )
            from_skills.append(norm_source)

        try:
            canonical_phase = normalize_phase(entry.phase)
        except ValueError:
            errors.append(f"handoff {trigger!r}: invalid phase {entry.phase!r}")
            continue

        vuln_class = _normalize(entry.vuln_class)
        candidate_source = _normalize(entry.candidate_source)
        decision = resolve_skill_route(
            canonical_phase.value,
            vuln_class or None,
            candidate_source or None,
        )
        if decision.mismatch_reasons:
            errors.append(
                f"handoff {trigger!r}: skill_policy mismatch: {'; '.join(decision.mismatch_reasons)}"
            )
        elif decision.selected != to_skill:
            errors.append(
                f"handoff {trigger!r}: target skill {to_skill!r} conflicts with "
                f"skill_policy route {decision.selected!r}"
            )

        routes[trigger] = HandoffRoute(
            trigger=trigger,
            from_skills=tuple(from_skills),
            to_skill=to_skill,
            phase=canonical_phase.value,
            description=entry.description,
            vuln_class=vuln_class,
            candidate_source=candidate_source,
        )

    return routes, errors


def validate_handoff_graph(
    graph_path: Path | None = None,
    *,
    skills_root: Path | None = None,
) -> list[str]:
    """Validate ``handoff-graph.yaml`` schema, triggers, shipped skills, phases, and policy routes."""
    _routes, errors = _parse_and_validate_graph(graph_path, skills_root=skills_root)
    return errors


def load_handoff_graph(
    graph_path: Path | None = None,
    *,
    skills_root: Path | None = None,
) -> dict[str, HandoffRoute]:
    """Load and validate the scenario handoff graph; raise ``ValueError`` if invalid."""
    routes, errors = _parse_and_validate_graph(graph_path, skills_root=skills_root)
    if errors:
        raise ValueError("; ".join(errors))
    return routes


def _compatible_target_phase(route_phase: str, requested_phase: str) -> str:
    if not requested_phase.strip():
        return route_phase
    canonical_requested = normalize_phase(requested_phase)
    canonical_route = normalize_phase(route_phase)
    if canonical_requested == canonical_route:
        return canonical_requested.value
    exploitation = {Phase.EXPLOITATION, Phase.POST_EXPLOITATION}
    if {canonical_requested, canonical_route} <= exploitation:
        return canonical_requested.value
    raise ValueError(
        f"phase {canonical_requested.value!r} is incompatible with handoff trigger phase "
        f"{canonical_route.value!r}"
    )


def resolve_handoff_route(
    trigger: str,
    *,
    graph_path: Path | None = None,
    requested_skill: str = "",
    vulnerability_class: str = "",
    candidate_source: str = "",
    requested_phase: str = "",
) -> ResolvedHandoffPlan:
    """Resolve one scenario handoff trigger through ``skill_policy.py``."""
    routes = load_handoff_graph(graph_path)
    normalized_trigger = _normalize(trigger)
    route = routes.get(normalized_trigger)
    if route is None:
        valid = ", ".join(sorted(routes))
        raise ValueError(f"unknown handoff trigger {trigger!r}; valid triggers are: {valid}")

    target_phase = _compatible_target_phase(route.phase, requested_phase)
    caller_vuln, caller_source = routable_context(vulnerability_class, candidate_source)
    eff_vuln = caller_vuln or route.vuln_class
    eff_source = caller_source or route.candidate_source
    decision = resolve_skill_route(
        target_phase,
        eff_vuln or None,
        eff_source or None,
    )
    if (decision.mismatch_reasons or decision.selected != route.to_skill) and (
        caller_vuln or caller_source
    ):
        reasons = "; ".join(decision.mismatch_reasons) or f"routed {decision.selected!r}"
        raise ValueError(
            f"handoff trigger {route.trigger!r} context conflicts with route "
            f"({route.to_skill!r}): {reasons}"
        )
    if decision.mismatch_reasons or decision.selected != route.to_skill:
        reasons = "; ".join(decision.mismatch_reasons) or f"routed {decision.selected!r}"
        raise ValueError(
            f"handoff trigger {route.trigger!r} could not route to {route.to_skill!r}: {reasons}"
        )

    selected_skill = _normalize(requested_skill) or route.to_skill
    validation = validate_skill_selection(
        selected_skill,
        target_phase,
        eff_vuln or None,
        eff_source or None,
    )
    if validation.mismatch_reasons:
        raise ValueError("; ".join(validation.mismatch_reasons))

    basis_parts = [f"trigger={route.trigger}", f"phase={target_phase}", f"skill={route.to_skill}"]
    if eff_vuln:
        basis_parts.append(f"vuln_class={eff_vuln}")
    elif eff_source:
        basis_parts.append(f"candidate_source={eff_source}")
    else:
        basis_parts.append("phase_default")
    routing_basis = "; ".join(basis_parts)

    return ResolvedHandoffPlan(
        route=route,
        target_phase=target_phase,
        specialist_skill=route.to_skill,
        vulnerability_class=eff_vuln,
        candidate_source=eff_source,
        routing_basis=routing_basis,
    )
