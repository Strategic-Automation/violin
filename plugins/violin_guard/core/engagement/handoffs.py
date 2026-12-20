"""Explicit scenario handoffs with persistent parent/child PTT return paths."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ...core.engagement.phases import Phase, normalize_phase
from ..skills.skill_catalog import _normalize, skill_spec
from ..skills.skill_policy import resolve_skill_route, routable_context, validate_skill_selection
from ..skills.skill_receipts import get_binding
from . import ptt, state

__all__ = [
    "HandoffGraphEntryModel",
    "HandoffGraphModel",
    "HandoffRecordModel",
    "HandoffRoute",
    "HandoffStoreModel",
    "ResolvedHandoffPlan",
    "activate_queued_handoff_locked",
    "complete_task_handoff",
    "complete_task_handoff_locked",
    "default_handoff_graph_path",
    "default_skills_root",
    "handoff_route_context",
    "handoff_status_summary",
    "is_paused_handoff_parent",
    "load_handoff_graph",
    "open_child_handoff",
    "open_child_handoff_locked",
    "resolve_handoff_route",
    "validate_handoff_graph",
    "validate_handoff_request",
]

_HANDOFFS_FILE = "handoffs.json"
_PAUSE_MARKER_RE = re.compile(r"\s*\[paused-for:[^\]]+\]")
_CLOSED_STATUSES = frozenset({"[x]", "[-]"})
_PAUSE_STATUSES = frozenset({"[ ]", "[!]"})


def _repo_root() -> Path:
    # plugins/violin_guard/core/engagement/handoffs.py -> repo root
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


class HandoffRecordModel(BaseModel):
    """Persistent parent/child handoff state entry in ``state/handoffs.json``."""

    model_config = ConfigDict(extra="forbid")

    id: str
    parent_task_id: str
    child_task_id: str
    trigger: str
    evidence_or_hypothesis: str
    specialist_skill: str
    routing_basis: str
    return_task_id: str
    status: Literal["active", "queued", "completed"]
    vulnerability_class: str = ""
    candidate_source: str = ""
    child_phase: str = ""
    return_phase: str = ""
    return_skill: str = ""
    parent_paused_status: str = "[ ]"
    created_at: str = ""
    updated_at: str = ""
    completed_at: str | None = None


class HandoffStoreModel(BaseModel):
    """Schema for ``state/handoffs.json``."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    handoffs: list[HandoffRecordModel] = Field(default_factory=list)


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


@dataclass(frozen=True)
class _PlannedHandoff:
    plan: ResolvedHandoffPlan
    parent_task: ptt.PttTask
    existing_child: ptt.PttTask | None
    parent_skill: str
    handoff_status: str
    pause_status: str
    evidence_or_hypothesis: str


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _handoffs_path(eng_dir: str | Path) -> Path:
    return state.resolve_eng_dir(eng_dir) / state._STATE_DIR / _HANDOFFS_FILE


def _load_store(eng_dir: str | Path) -> dict[str, Any]:
    path = _handoffs_path(eng_dir)
    raw = state.read_json(path)
    if not raw:
        return {"version": 1, "handoffs": []}
    model = HandoffStoreModel.model_validate(raw)
    return model.model_dump()


def _save_store(eng_dir: str | Path, data: dict[str, Any]) -> None:
    model = HandoffStoreModel.model_validate(data)
    state.atomic_json(_handoffs_path(eng_dir), model.model_dump())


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


def _infer_task_skill(eng_path: Path, task: ptt.PttTask, records: list[dict[str, Any]]) -> str:
    binding = get_binding(eng_path, task.id)
    if binding and str(binding.get("skill") or "").strip():
        return _normalize(str(binding["skill"]))
    for entry in reversed(records):
        if entry.get("child_task_id") == task.id and entry.get("status") in {"active", "completed"}:
            return _normalize(str(entry.get("specialist_skill") or ""))
    phase = normalize_phase(task.phase).value
    return resolve_skill_route(phase).selected or "pentest"


def _has_ancestor_cycle(
    records: list[dict[str, Any]], parent_task_id: str, child_task_id: str
) -> bool:
    open_parents = {
        str(entry["child_task_id"]): str(entry["parent_task_id"])
        for entry in records
        if entry.get("status") in {"active", "queued"}
    }
    cursor: str | None = parent_task_id
    seen: set[str] = set()
    while cursor and cursor not in seen:
        if cursor == child_task_id:
            return True
        seen.add(cursor)
        cursor = open_parents.get(cursor)
    return False


def _plan_child_handoff(
    eng_path: Path,
    tasks: list[ptt.PttTask],
    store: dict[str, Any],
    *,
    parent_task_id: str,
    child_task_id: str,
    trigger: str,
    evidence_or_hypothesis: str,
    child_phase: str = "",
    pause_status: str = "[ ]",
    requested_skill: str = "",
    vulnerability_class: str = "",
    candidate_source: str = "",
    activate_child: bool = True,
    graph_path: Path | None = None,
) -> _PlannedHandoff:
    parent_id = parent_task_id.strip()
    child_id = child_task_id.strip()
    evidence = evidence_or_hypothesis.strip()

    if not parent_id:
        raise ValueError("parent_task_id is required for a scenario handoff")
    if not child_id:
        raise ValueError("child_task_id is required for a scenario handoff")
    if child_id == parent_id:
        raise ValueError(f"child task {child_id!r} must be distinct from parent task {parent_id!r}")
    if not evidence:
        raise ValueError("evidence_or_hypothesis must be non-empty for a scenario handoff")
    if pause_status not in _PAUSE_STATUSES:
        raise ValueError(f"pause_status must be '[ ]' or '[!]', got {pause_status!r}")

    plan = resolve_handoff_route(
        trigger,
        graph_path=graph_path,
        requested_skill=requested_skill,
        vulnerability_class=vulnerability_class,
        candidate_source=candidate_source,
        requested_phase=child_phase,
    )

    task_map = {task.id: task for task in tasks}
    parent_task = task_map.get(parent_id)
    if parent_task is None:
        raise ValueError(f"parent PTT task {parent_id!r} not found")
    if parent_task.status in _CLOSED_STATUSES:
        raise ValueError(
            f"parent PTT task {parent_id!r} is already closed ({parent_task.status}); "
            "cannot open a child handoff"
        )

    existing_child = task_map.get(child_id)
    if existing_child is not None:
        if existing_child.status in _CLOSED_STATUSES:
            raise ValueError(
                f"child PTT task {child_id!r} is already closed ({existing_child.status})"
            )
        if not ptt.task_matches_phase(existing_child, plan.target_phase):
            raise ValueError(
                f"existing child PTT task {child_id!r} is in phase {existing_child.phase!r}, "
                f"incompatible with handoff trigger {plan.route.trigger!r} phase "
                f"{plan.target_phase!r}"
            )

    records = list(store.get("handoffs") or [])
    if any(
        entry.get("child_task_id") == child_id and entry.get("status") in {"active", "queued"}
        for entry in records
    ):
        raise ValueError(f"child task {child_id!r} already has an open handoff")
    if _has_ancestor_cycle(records, parent_id, child_id):
        raise ValueError(f"cyclic handoff detected between {parent_id!r} and {child_id!r}")

    parent_skill = _infer_task_skill(eng_path, parent_task, records)
    if parent_skill not in plan.route.from_skills:
        allowed = ", ".join(plan.route.from_skills)
        raise ValueError(
            f"handoff trigger {plan.route.trigger!r} is not permitted from parent skill "
            f"{parent_skill!r} (allowed source skills: {allowed})"
        )

    parent_has_active_child = any(
        entry.get("parent_task_id") == parent_id and entry.get("status") == "active"
        for entry in records
    )
    if not activate_child or parent_has_active_child:
        handoff_status = "queued"
    else:
        active_task = ptt.find_active_task(tasks)
        if active_task is not None and active_task.id != parent_id:
            raise ValueError(
                f"cannot activate handoff {child_id!r} under parent {parent_id!r} while "
                f"unrelated task {active_task.id!r} is active"
            )
        handoff_status = "active"

    return _PlannedHandoff(
        plan=plan,
        parent_task=parent_task,
        existing_child=existing_child,
        parent_skill=parent_skill,
        handoff_status=handoff_status,
        pause_status=pause_status,
        evidence_or_hypothesis=evidence,
    )


def validate_handoff_request(
    eng_dir: str | Path,
    *,
    parent_task_id: str,
    child_task_id: str,
    trigger: str,
    evidence_or_hypothesis: str,
    child_phase: str = "",
    pause_status: str = "[ ]",
    requested_skill: str = "",
    vulnerability_class: str = "",
    candidate_source: str = "",
    activate_child: bool = True,
    graph_path: Path | None = None,
) -> ResolvedHandoffPlan:
    """Validate a handoff request read-only before skill reservation or state mutation."""
    eng_path = state.resolve_eng_dir(eng_dir)
    tasks = ptt.parse_ptt(eng_path / state._STATE_DIR / "ptt.md")
    store = _load_store(eng_path)
    planned = _plan_child_handoff(
        eng_path,
        tasks,
        store,
        parent_task_id=parent_task_id,
        child_task_id=child_task_id,
        trigger=trigger,
        evidence_or_hypothesis=evidence_or_hypothesis,
        child_phase=child_phase,
        pause_status=pause_status,
        requested_skill=requested_skill,
        vulnerability_class=vulnerability_class,
        candidate_source=candidate_source,
        activate_child=activate_child,
        graph_path=graph_path,
    )
    return planned.plan


def _with_pause_marker(note: str, child_task_id: str) -> str:
    stripped = _PAUSE_MARKER_RE.sub("", note).strip()
    return f"{stripped} [paused-for:{child_task_id}]".strip()


def _next_handoff_id(records: list[dict[str, Any]]) -> str:
    highest = 0
    for entry in records:
        raw_id = str(entry.get("id") or "")
        if raw_id.startswith("HO-") and raw_id[3:].isdigit():
            highest = max(highest, int(raw_id[3:]))
    return f"HO-{highest + 1:03d}"


def open_child_handoff_locked(
    eng_dir: str | Path,
    *,
    parent_task_id: str,
    child_task_id: str,
    trigger: str,
    evidence_or_hypothesis: str,
    child_title: str = "",
    child_phase: str = "",
    child_note: str = "",
    pause_status: str = "[ ]",
    requested_skill: str = "",
    vulnerability_class: str = "",
    candidate_source: str = "",
    activate_child: bool = True,
    graph_path: Path | None = None,
) -> dict[str, Any]:
    """Open a child handoff while caller already holds ``workflow_lock``."""
    eng_path = state.resolve_eng_dir(eng_dir)
    ptt_path = eng_path / state._STATE_DIR / "ptt.md"
    tasks = ptt.parse_ptt(ptt_path)
    store = _load_store(eng_path)

    planned = _plan_child_handoff(
        eng_path,
        tasks,
        store,
        parent_task_id=parent_task_id,
        child_task_id=child_task_id,
        trigger=trigger,
        evidence_or_hypothesis=evidence_or_hypothesis,
        child_phase=child_phase,
        pause_status=pause_status,
        requested_skill=requested_skill,
        vulnerability_class=vulnerability_class,
        candidate_source=candidate_source,
        activate_child=activate_child,
        graph_path=graph_path,
    )

    clean_child_note = child_note.strip() or planned.evidence_or_hypothesis
    if planned.existing_child is None:
        title = child_title.strip() or f"Handoff ({planned.plan.route.trigger})"
        ptt.create_task(
            ptt_path,
            child_task_id.strip(),
            title,
            planned.plan.target_phase,
            clean_child_note,
        )

    if planned.handoff_status == "active":
        updates: dict[str, tuple[str, str]] = {
            child_task_id.strip(): ("[~]", clean_child_note),
            planned.parent_task.id: (
                planned.pause_status,
                _with_pause_marker(planned.parent_task.note, child_task_id.strip()),
            ),
        }
        ptt.update_tasks(ptt_path, updates)
    elif planned.existing_child is not None and child_note.strip():
        ptt.update_task(ptt_path, child_task_id.strip(), "[ ]", clean_child_note)

    now = _now_iso()
    records = list(store.get("handoffs") or [])
    record = HandoffRecordModel(
        id=_next_handoff_id(records),
        parent_task_id=planned.parent_task.id,
        child_task_id=child_task_id.strip(),
        trigger=planned.plan.route.trigger,
        evidence_or_hypothesis=planned.evidence_or_hypothesis,
        specialist_skill=planned.plan.specialist_skill,
        routing_basis=planned.plan.routing_basis,
        return_task_id=planned.parent_task.id,
        status=planned.handoff_status,
        vulnerability_class=planned.plan.vulnerability_class,
        candidate_source=planned.plan.candidate_source,
        child_phase=planned.plan.target_phase,
        return_phase=planned.parent_task.phase,
        return_skill=planned.parent_skill,
        parent_paused_status=planned.pause_status,
        created_at=now,
        updated_at=now,
        completed_at=None,
    ).model_dump()
    records.append(record)
    store["handoffs"] = records
    _save_store(eng_path, store)

    return {
        **record,
        "paused_parent": planned.parent_task.id if planned.handoff_status == "active" else None,
        "active_task": ptt.find_active_task(ptt.parse_ptt(ptt_path)).id
        if ptt.find_active_task(ptt.parse_ptt(ptt_path))
        else None,
    }


def open_child_handoff(
    eng_dir: str | Path,
    *,
    parent_task_id: str,
    child_task_id: str,
    trigger: str,
    evidence_or_hypothesis: str,
    child_title: str = "",
    child_phase: str = "",
    child_note: str = "",
    pause_status: str = "[ ]",
    requested_skill: str = "",
    vulnerability_class: str = "",
    candidate_source: str = "",
    activate_child: bool = True,
    graph_path: Path | None = None,
) -> dict[str, Any]:
    """Validate and open a child handoff atomically under ``workflow_lock``."""
    with state.workflow_lock(eng_dir):
        return open_child_handoff_locked(
            eng_dir,
            parent_task_id=parent_task_id,
            child_task_id=child_task_id,
            trigger=trigger,
            evidence_or_hypothesis=evidence_or_hypothesis,
            child_title=child_title,
            child_phase=child_phase,
            child_note=child_note,
            pause_status=pause_status,
            requested_skill=requested_skill,
            vulnerability_class=vulnerability_class,
            candidate_source=candidate_source,
            activate_child=activate_child,
            graph_path=graph_path,
        )


def activate_queued_handoff_locked(eng_dir: str | Path, task_id: str) -> dict[str, Any] | None:
    """Promote a queued sibling handoff to ``active`` when started via ``violin_record_ptt``."""
    eng_path = state.resolve_eng_dir(eng_dir)
    store = _load_store(eng_path)
    records = list(store.get("handoffs") or [])
    for entry in records:
        if entry.get("child_task_id") == task_id and entry.get("status") == "queued":
            entry["status"] = "active"
            entry["updated_at"] = _now_iso()
            store["handoffs"] = records
            _save_store(eng_path, store)
            return dict(entry)
    return None


def _build_next_sibling_payload(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "task_id": entry["child_task_id"],
        "parent_task_id": entry["parent_task_id"],
        "phase": entry.get("child_phase") or "",
        "required_skill": entry["specialist_skill"],
        "trigger": entry["trigger"],
        "evidence_or_hypothesis": entry["evidence_or_hypothesis"],
        "routing_basis": entry["routing_basis"],
        "instructions": (
            f"Start queued sibling handoff {entry['child_task_id']} via violin_record_ptt("
            f"id={entry['child_task_id']!r}, status='[~]', "
            f"skill={entry['specialist_skill']!r}, ...) before returning to "
            f"{entry['return_task_id']}."
        ),
    }


def _build_resume_path(
    entry: dict[str, Any],
    task_map: dict[str, ptt.PttTask],
) -> dict[str, Any] | None:
    return_task_id = str(entry.get("return_task_id") or "")
    parent_task = task_map.get(return_task_id)
    if parent_task is None or parent_task.status in _CLOSED_STATUSES:
        return None
    resume_phase = str(entry.get("return_phase") or parent_task.phase)
    required_skill = str(
        entry.get("return_skill") or resolve_skill_route(resume_phase).selected or "pentest"
    )
    return {
        "resume_task_id": return_task_id,
        "resume_phase": resume_phase,
        "required_skill": required_skill,
        "parent_status": parent_task.status,
        "instructions": (
            f"Resume parent task {return_task_id} via violin_record_ptt("
            f"id={return_task_id!r}, status='[~]', skill={required_skill!r}, ...) "
            "to obtain a receipt-backed skill delivery before executing target commands."
        ),
    }


def complete_task_handoff_locked(
    eng_dir: str | Path,
    task_id: str,
    *,
    task_status: str = "[x]",
) -> dict[str, Any] | None:
    """Complete a child handoff and compute queued sibling or deterministic return path."""
    if task_status not in _CLOSED_STATUSES:
        raise ValueError(f"task_status must be '[x]' or '[-]', got {task_status!r}")

    eng_path = state.resolve_eng_dir(eng_dir)
    store = _load_store(eng_path)
    records = list(store.get("handoffs") or [])
    target_entry: dict[str, Any] | None = None
    for entry in reversed(records):
        if entry.get("child_task_id") == task_id and entry.get("status") in {"active", "queued"}:
            target_entry = entry
            break

    if target_entry is None:
        return None

    now = _now_iso()
    target_entry["status"] = "completed"
    target_entry["updated_at"] = now
    target_entry["completed_at"] = now
    store["handoffs"] = records
    _save_store(eng_path, store)

    tasks = ptt.parse_ptt(eng_path / state._STATE_DIR / "ptt.md")
    task_map = {task.id: task for task in tasks}
    return_task_id = str(target_entry.get("return_task_id") or "")
    parent_task = task_map.get(return_task_id)

    queued_siblings = [
        entry
        for entry in records
        if entry.get("parent_task_id") == return_task_id
        and entry.get("status") == "queued"
        and (
            task_map.get(str(entry.get("child_task_id"))) is None
            or task_map[str(entry["child_task_id"])].status not in _CLOSED_STATUSES
        )
    ]

    next_sibling = _build_next_sibling_payload(queued_siblings[0]) if queued_siblings else None
    resume_path = None if next_sibling else _build_resume_path(target_entry, task_map)

    return {
        "handoff_id": target_entry["id"],
        "completed_task_id": task_id,
        "return_task_id": return_task_id,
        "parent_status": parent_task.status if parent_task else "missing",
        "parent_already_closed": bool(parent_task and parent_task.status in _CLOSED_STATUSES),
        "queued_siblings": [entry["child_task_id"] for entry in queued_siblings],
        "next_sibling": next_sibling,
        "resume_path": resume_path,
        "status": "completed",
    }


def complete_task_handoff(
    eng_dir: str | Path,
    task_id: str,
    *,
    task_status: str = "[x]",
) -> dict[str, Any] | None:
    """Complete a child handoff atomically under ``workflow_lock``."""
    with state.workflow_lock(eng_dir):
        return complete_task_handoff_locked(eng_dir, task_id, task_status=task_status)


def handoff_route_context(eng_dir: str | Path, task_id: str) -> tuple[str, str]:
    """Return stored ``(vuln_class, candidate_source)`` for an open handoff child task."""
    store = _load_store(eng_dir)
    for entry in reversed(store.get("handoffs") or []):
        if entry.get("child_task_id") == task_id and entry.get("status") in {"active", "queued"}:
            return (
                str(entry.get("vulnerability_class") or ""),
                str(entry.get("candidate_source") or ""),
            )
    return "", ""


def is_paused_handoff_parent(eng_dir: str | Path, task_id: str) -> bool:
    """Return True if ``task_id`` has been paused as a handoff return target."""
    store = _load_store(eng_dir)
    return any(entry.get("return_task_id") == task_id for entry in (store.get("handoffs") or []))


def _order_active_chain(active_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not active_records:
        return []
    child_ids = {str(entry["child_task_id"]) for entry in active_records}
    by_parent: dict[str, list[dict[str, Any]]] = {}
    for entry in active_records:
        by_parent.setdefault(str(entry["parent_task_id"]), []).append(entry)

    roots = [entry for entry in active_records if str(entry["parent_task_id"]) not in child_ids]
    ordered: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _walk(entry: dict[str, Any]) -> None:
        entry_id = str(entry["id"])
        if entry_id in seen_ids:
            return
        seen_ids.add(entry_id)
        ordered.append(entry)
        for child in by_parent.get(str(entry["child_task_id"]), []):
            _walk(child)

    for root in roots:
        _walk(root)
    for entry in active_records:
        _walk(entry)
    return ordered


def handoff_status_summary(eng_dir: str | Path) -> dict[str, Any]:
    """Return persistent handoff summary surviving restarts and context compression."""
    eng_path = state.resolve_eng_dir(eng_dir)
    store = _load_store(eng_path)
    records = list(store.get("handoffs") or [])
    tasks = ptt.parse_ptt(eng_path / state._STATE_DIR / "ptt.md")
    task_map = {task.id: task for task in tasks}
    active_task = ptt.find_active_task(tasks)

    active_records = [entry for entry in records if entry.get("status") == "active"]
    ordered_active = _order_active_chain(active_records)
    queued_records = [
        entry
        for entry in records
        if entry.get("status") == "queued"
        and (
            task_map.get(str(entry.get("child_task_id"))) is None
            or task_map[str(entry["child_task_id"])].status not in _CLOSED_STATUSES
        )
    ]

    active_chain = [
        {
            "id": entry["id"],
            "parent_task_id": entry["parent_task_id"],
            "child_task_id": entry["child_task_id"],
            "trigger": entry["trigger"],
            "evidence_or_hypothesis": entry["evidence_or_hypothesis"],
            "specialist_skill": entry["specialist_skill"],
            "routing_basis": entry["routing_basis"],
            "return_task_id": entry["return_task_id"],
            "status": entry["status"],
        }
        for entry in ordered_active
    ]

    queued_children = [
        {
            "id": entry["id"],
            "parent_task_id": entry["parent_task_id"],
            "child_task_id": entry["child_task_id"],
            "trigger": entry["trigger"],
            "evidence_or_hypothesis": entry["evidence_or_hypothesis"],
            "specialist_skill": entry["specialist_skill"],
            "routing_basis": entry["routing_basis"],
            "return_task_id": entry["return_task_id"],
            "status": entry["status"],
        }
        for entry in queued_records
    ]

    current_parent: str | None = None
    routing_basis: str | None = None
    resume_path: dict[str, Any] | None = None

    if ordered_active:
        leaf = ordered_active[-1]
        if active_task is not None:
            leaf = next(
                (
                    entry
                    for entry in reversed(ordered_active)
                    if entry["child_task_id"] == active_task.id
                ),
                leaf,
            )
        current_parent = str(leaf["parent_task_id"])
        routing_basis = str(leaf["routing_basis"])
        has_queued_sibling = any(
            entry["parent_task_id"] == leaf["return_task_id"] for entry in queued_records
        )
        if not has_queued_sibling:
            resume_path = _build_resume_path(leaf, task_map)
    elif active_task is None:
        # Child closed cleanly; surface deterministic return path or next sibling until resumed.
        for entry in reversed(records):
            if entry.get("status") != "completed":
                continue
            return_id = str(entry.get("return_task_id") or "")
            parent_task = task_map.get(return_id)
            if parent_task is not None and parent_task.status in _PAUSE_STATUSES:
                current_parent = return_id
                routing_basis = str(entry["routing_basis"])
                has_queued_sibling = any(
                    item["parent_task_id"] == return_id for item in queued_records
                )
                if not has_queued_sibling:
                    resume_path = _build_resume_path(entry, task_map)
                break

    return {
        "active_chain": active_chain,
        "current_parent": current_parent,
        "queued_children": queued_children,
        "resume_path": resume_path,
        "routing_basis": routing_basis,
    }
