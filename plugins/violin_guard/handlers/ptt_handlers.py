"""PTT workflow, task lifecycle transition handlers, and facade re-exports."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, NamedTuple

from ..core.engagement import hypotheses, ptt, state
from ..core.engagement.openapi_inventory import schema_family_lanes
from ..core.engagement.phases import requires_hypothesis
from ..core.skills.skill_policy import routable_context
from ..core.skills.skill_receipts import bind_task
from ..core.skills.skill_view import HermesSkillViewAdapter
from .base import (
    _eng_path,
    _json,
    _prepare_skill_reservation_payload,
    _resolve_and_record_routing_advisory,
    _serialize_errors,
)
from .ptt_gates import (
    _redact_sensitive_note,
    _validate_phase_exit,
    _with_skill_token,
    check_negative_confidence_for_close,
    pending_close_errors,
    recon_exit_missing,
)
from .ptt_review import (
    handle_review_batch,
)

_LOGGER = logging.getLogger(__name__)


class _ValidatedPttInput(NamedTuple):
    """Normalized inputs for ``violin_record_ptt`` (NamedTuple preserves 8-tuple unpacking)."""

    task: str
    note: str
    skill: str
    technique: str
    phase: ptt.Phase
    hypothesis_id: str
    vulnerability_class: str
    candidate_source: str


_PHASE_ORDER = tuple(ptt.Phase)
_GATED_PRIOR_PHASES = frozenset({ptt.Phase.RECON, ptt.Phase.TESTING, ptt.Phase.REPORTING})


def _validate_earlier_phases_exit(
    eng_dir: Path,
    tasks: list[ptt.PttTask],
    task_id: str,
    target_phase: ptt.Phase,
) -> None:
    """Enforce earlier phase-exit gates when advancing with no active ``[~]`` task."""
    target_idx = _PHASE_ORDER.index(target_phase)
    for earlier_phase in _PHASE_ORDER[:target_idx]:
        if earlier_phase not in _GATED_PRIOR_PHASES:
            continue
        earlier_tasks = [
            item
            for item in tasks
            if item.id != task_id and ptt.normalize_phase(item.phase) == earlier_phase
        ]
        if not earlier_tasks or any(item.status == "[x]" for item in earlier_tasks):
            continue
        closed_without_done = any(
            item.status in {"[-]", "[!]"} for item in earlier_tasks
        ) and not any(item.status == "[~]" for item in earlier_tasks)
        late_phase_jump = target_phase in {ptt.Phase.POST_EXPLOITATION, ptt.Phase.REPORTING}
        if not (closed_without_done or late_phase_jump):
            continue
        _validate_phase_exit(eng_dir, earlier_tasks[-1].id, "[x]")
        if closed_without_done or target_phase == ptt.Phase.REPORTING:
            raise ValueError(
                f"cannot start {target_phase.value} task {task_id!r} while earlier phase "
                f"{earlier_phase.value} has no completed [x] task"
            )


def _start_ptt_task_payload(
    ptt_path: Path,
    tasks: list[ptt.PttTask],
    task_id: str,
    status: str,
    note: str,
    eng_dir: str | Path | None = None,
    routing_advisory: dict[str, Any] | None = None,
    *,
    phase_exit_validated: bool = False,
) -> dict[str, Any]:
    """Arm one untouched, phase-bound task and return its structured response payload."""
    if status != "[~]":
        raise ValueError(f"invalid status {status!r}; starting a task requires status='[~]'")

    selected = next((item for item in tasks if item.id == task_id), None)
    if selected is None:
        raise ValueError(f"PTT task {task_id!r} not found")
    resolved_dir = ptt_path.parent.parent if eng_dir is None else Path(eng_dir)
    if selected.status not in {"[ ]", "[~]", "[x]", "[-]"}:
        raise ValueError(
            f"PTT task {task_id!r} has status {selected.status!r}; "
            "it must be [ ], [~], [x], or [-] before it can be started"
        )
    try:
        phase = ptt.normalize_phase(selected.phase)
    except ValueError as exc:
        raise ValueError(f"PTT task {task_id!r} must sit below a valid Phase heading") from exc

    active = ptt.resolve_lane_task(resolved_dir, state.DEFAULT_LANE, tasks=tasks)
    updates = {task_id: (status, note)}
    if active and active.id != task_id:
        owning_lanes = [
            str(lane.get("lane_id") or "")
            for lane in state.list_active_lanes(resolved_dir)
            if str(lane.get("task_id") or "") == active.id
        ]
        if owning_lanes:
            raise ValueError(
                f"cannot auto-supersede active PTT task {active.id!r} because it is owned by "
                f"active child lane(s) {', '.join(owning_lanes)}; wait for or stop the active "
                "child lane(s) first"
            )
        if state.has_pending_sync(resolved_dir):
            raise ValueError("an active PTT task already exists; review its pending batch first")
        if not phase_exit_validated:
            _validate_phase_exit(resolved_dir, active.id, "[x]")
        superseded_note = f"{active.note} [superseded-by:{task_id}]".strip()
        updates[active.id] = ("[x]", superseded_note)
    elif active is None and not phase_exit_validated:
        _validate_earlier_phases_exit(resolved_dir, tasks, task_id, phase)
    ptt.update_tasks(ptt_path, updates)
    payload: dict[str, Any] = {
        "task_id": task_id,
        "phase": phase.value,
        "task_started": True,
    }
    if routing_advisory is not None:
        payload["routing_advisory"] = routing_advisory
    return payload


def _start_ptt_task(
    ptt_path: Path,
    tasks: list[ptt.PttTask],
    task_id: str,
    status: str,
    note: str,
    eng_dir: str | Path | None = None,
    routing_advisory: dict[str, Any] | None = None,
    *,
    phase_exit_validated: bool = False,
) -> str:
    """Arm one untouched, phase-bound task and return its serialized JSON response."""
    return _json(
        "ok",
        **_start_ptt_task_payload(
            ptt_path,
            tasks,
            task_id,
            status,
            note,
            eng_dir=eng_dir,
            routing_advisory=routing_advisory,
            phase_exit_validated=phase_exit_validated,
        ),
    )


def _validate_hypothesis_context(
    eng_dir: str | Path, phase: ptt.Phase, hypothesis_id: str, requested_status: str
) -> tuple[str, str, str]:
    if requires_hypothesis(phase) and not hypothesis_id:
        # One obvious canonical hypothesis is not a decision point: bind it instead
        # of bouncing the call. Ambiguity still refuses, now naming what to pass.
        records = hypotheses.parse_hypotheses(_eng_path(str(eng_dir)) / "hypotheses.md")
        open_records = [
            item
            for item in records
            if item.canonical_status() not in {"Validated", "Rejected", "Duplicate"}
        ]
        if len(open_records) == 1:
            resolved_id = f"H-{open_records[0].id}"
            record = open_records[0]
            vuln_class, cand_source = routable_context(record.vuln_class, record.candidate_source)
            return resolved_id, vuln_class, cand_source
        transition = {
            "[~]": "start/update",
            "[x]": "close",
            "[-]": "cancel/close",
            "[!]": "block/review",
        }.get(requested_status, "update")
        existing_ids = [f"H-{item.id}" for item in records[:8]]
        avail = f" (existing: {', '.join(existing_ids)})" if existing_ids else ""
        raise ValueError(
            f"hypothesis_id is required to start, update, or close {phase.value} PTT work "
            f"(attempted transition: {transition} with status {requested_status!r}){avail}; "
            "create or select a canonical H-XXX hypothesis first and pass hypothesis_id='H-XXX'"
        )
    if not hypothesis_id:
        return "", "", ""
    record = hypotheses.find_by_id(_eng_path(str(eng_dir)) / "hypotheses.md", hypothesis_id)
    if record is None:
        raise ValueError(
            f"hypothesis {hypothesis_id!r} does not exist; create it with "
            "violin_record_hypothesis before binding the PTT task"
        )
    vuln_class, cand_source = routable_context(record.vuln_class, record.candidate_source)
    return hypothesis_id, vuln_class, cand_source


def _validate_record_ptt_inputs(
    args: dict[str, Any],
    doc: list[ptt.PttTask],
    pending: dict[str, Any] | None,
    *,
    validate_phase_exit: bool = True,
) -> _ValidatedPttInput:
    """Validate preconditions and return normalized phase and hypothesis details.

    ``validate_phase_exit=False`` skips the supersession gate; the caller's pre-lock
    pass does this because the authoritative gate run happens again under the lock.
    """
    task = args.get("id")
    note = (args.get("note") or "").strip()
    skill = str(args.get("skill") or "").strip()
    technique = str(args.get("technique") or "").strip()
    requested_status = (args.get("status") or "[~]").strip() or "[~]"

    if not task or not note:
        raise ValueError("task id and non-empty lifecycle note required")
    if not technique:
        raise ValueError("technique is required before a PTT update")
    if pending:
        raise ValueError(
            f"target batch {pending.get('batch_id')} is pending; call "
            f"violin_review_batch(eng_dir=..., id={pending.get('ptt_task_id')!r}, ...) "
            "instead of violin_record_ptt"
        )

    hypothesis_id = str(args.get("hypothesis_id") or "").strip()

    active = ptt.resolve_lane_task(_eng_path(args["eng_dir"]), state.DEFAULT_LANE, tasks=doc)
    if requested_status == "[~]" and active and active.id != task and validate_phase_exit:
        _validate_phase_exit(_eng_path(args["eng_dir"]), active.id, "[x]")
    selected = next((item for item in doc if item.id == task), None)
    requested_phase = str(args.get("phase") or "").strip()
    if selected and requested_phase:
        stored_norm = ptt.normalize_phase(selected.phase)
        req_norm = ptt.normalize_phase(requested_phase)
        if stored_norm != req_norm:
            raise ValueError(
                f"PTT task {task!r} already exists under phase {stored_norm.value}; "
                f"use a fresh task id to create a {req_norm.value} task"
            )
    selected_phase = selected.phase if selected else requested_phase
    if not selected_phase:
        raise ValueError(f"phase is required when creating PTT task {task!r}")
    try:
        phase = ptt.normalize_phase(selected_phase)
    except ValueError as exc:
        raise ValueError(f"PTT task {task!r} must sit below a valid Phase heading") from exc

    if requested_status == "[~]" and active is None and validate_phase_exit:
        _validate_earlier_phases_exit(_eng_path(args["eng_dir"]), doc, str(task), phase)

    hypothesis_id, vulnerability_class, candidate_source = _validate_hypothesis_context(
        args["eng_dir"], phase, hypothesis_id, requested_status
    )
    if not skill:
        from ..core.skills.skill_policy import resolve_skill_route

        decision = resolve_skill_route(
            phase.value, vulnerability_class or None, candidate_source or None
        )
        skill = decision.selected or ""
    if not skill:
        raise ValueError("skill and technique are required before a PTT update")

    return _ValidatedPttInput(
        task=task,
        note=note,
        skill=skill,
        technique=technique,
        phase=phase,
        hypothesis_id=hypothesis_id,
        vulnerability_class=vulnerability_class,
        candidate_source=candidate_source,
    )


def _prepare_record_ptt_delivery(
    eng_dir: str,
    task: str,
    skill: str,
    phase: ptt.Phase,
    vulnerability_class: str,
    candidate_source: str,
    *,
    delivered_skill_out: dict[str, Any] | None = None,
):
    """Prepare skill delivery reservation and return (reservation, digest, early_response_or_None)."""
    return _prepare_skill_reservation_payload(
        eng_dir,
        skill=skill,
        phase=phase.value,
        task_id=task,
        session_fallback="ptt",
        vulnerability_class=vulnerability_class or None,
        candidate_source=candidate_source or None,
        adapter_cls=HermesSkillViewAdapter,
        delivered_skill_out=delivered_skill_out,
    )


def _attach_closeout_checkpoint_hint(payload: dict[str, Any], eng_dir: str, task_id: str) -> None:
    """Flag a checkpoint that still claims the closed reporting task is active."""
    path = _eng_path(eng_dir) / "state" / "checkpoint.json"
    if not path.is_file():
        return
    try:
        checkpoint = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(checkpoint, dict):
        return
    stale = (
        str(checkpoint.get("engagement_state") or "") == "active"
        or str(checkpoint.get("active_task_id") or "") == task_id
    )
    if stale:
        payload["checkpoint_stale"] = True
        payload["next_action"] = (
            "Call violin_record_checkpoint now so state/checkpoint.json reflects the closed "
            "REPORTING task before the engagement is sealed."
        )


def _attach_recommended_lanes(
    payload: dict[str, Any], eng_dir: str, phase_value: str, task_id: str = ""
) -> None:
    """Attach phase hints on task activation: exit needs and API family lanes."""
    if task_id:
        # Same gate the close uses, asked ahead of time for any phase.
        pending = pending_close_errors(Path(eng_dir), task_id)
        if pending:
            payload["exit_requirements"] = pending
    elif phase_value == "RECON":
        # Name the missing recon categories at activation, not at a failed close.
        try:
            missing = recon_exit_missing(Path(eng_dir))
        except Exception as exc:
            _LOGGER.warning("failed to compute recon exit hints for %s: %s", eng_dir, exc)
            return
        if missing:
            payload["exit_requirements"] = missing
            payload["exit_requirement_hint"] = (
                "Save evidence under evidence/recon/ (or state/service-inventory.jsonl) for "
                "these before closing the RECON task; a short note file covers a category that "
                "is genuinely absent or excluded by RoE."
            )
        return
    if phase_value != "TESTING":
        return
    try:
        from ..core.engagement.component_inventory import discover_component_lanes

        root = Path(eng_dir)
        lanes = schema_family_lanes(root)
        component_lanes = discover_component_lanes(root)
        if lanes:
            # OpenAPI apps already carry per-family api lanes; drop redundant generic api ones.
            component_lanes = [lane for lane in component_lanes if lane.get("layer") != "api"]
        lanes.extend(component_lanes)
    except Exception as exc:
        _LOGGER.warning("failed to compute recommended lanes for %s: %s", eng_dir, exc)
        return
    if lanes:
        payload["recommended_lanes"] = lanes
        payload["parallel_hint"] = (
            "Dispatch independent families above in parallel batches of up to 4 via native "
            "delegate_task under violin_guard (already supported — no canary test needed; "
            "each child gets an isolated lane automatically)."
        )
    payload["depth_reminder"] = (
        "Happy-path requests do not satisfy attack-class testing: verify weak/default creds "
        "(submit any login success as a standalone finding), JWT/token and MFA bypass, repeated "
        "failed-login rate-limit check, negative/fee/discount/referral business "
        "logic, SQLi/SSRF/stored-XSS, unauth/low-priv/cross-user authz on every HTTP method, "
        "and non-REST/agent surfaces (e.g. MCP/JSON-RPC /mcp/, /sse, tools/list)."
    )


def _apply_ptt_task_transition(
    eng_dir: str,
    doc: list[ptt.PttTask],
    task: str,
    status: str,
    note: str,
    binding: dict[str, Any],
    title: str | None = None,
    raw_phase: str | None = None,
    routing_advisory: dict[str, Any] | None = None,
    *,
    phase_exit_validated: bool = False,
    result_disposition: str | None = None,
    negative_confidence: Any = None,
    hypothesis_id: str = "",
    outcome: str = "",
) -> dict[str, Any]:
    """Apply PTT state mutations and return structured response payload."""
    note = _redact_sensitive_note(note)
    ptt_file = _eng_path(eng_dir) / "state" / "ptt.md"

    existing = next((item for item in doc if item.id == task), None)
    if not existing:
        created = ptt.create_task(
            ptt_file,
            task,
            title or task,
            raw_phase or "",
            note,
        )
        if status == "[ ]":
            return {"task_id": created.id, "task_created": True}
        doc = ptt.parse_ptt(ptt_file)
        existing = next((item for item in doc if item.id == task), None)

    # Refreshing the active task
    if existing.status == "[~]" and status == "[~]":
        ptt.update_task(ptt_file, task, "[~]", note)
        payload: dict[str, Any] = {
            "task_id": task,
            "task_refreshed": True,
            "binding": binding,
        }
        if routing_advisory is not None:
            payload["routing_advisory"] = routing_advisory
        return payload

    # Closing an active task (or folding a queued same-phase [ ] sub-task) outside a batch
    if status in {"[x]", "[-]"}:
        active_task = ptt.resolve_lane_task(_eng_path(eng_dir), state.DEFAULT_LANE, tasks=doc)
        same_phase_queued = (
            existing.status == "[ ]"
            and active_task is not None
            and ptt.normalize_phase(existing.phase) == ptt.normalize_phase(active_task.phase)
        )
        if existing.status != "[~]" and not same_phase_queued:
            raise ValueError("only the active [~] task may be closed outside a batch")
        if same_phase_queued:
            ptt.update_task(ptt_file, task, status, note)
            return {"task_id": task, "task_closed": True}
        if status in {"[x]", "[-]"}:
            conf_errors = check_negative_confidence_for_close(
                _eng_path(eng_dir),
                task,
                result_disposition=result_disposition,
                negative_confidence=negative_confidence,
            )
            if conf_errors:
                raise ValueError(
                    "negative-confidence gate blocked closing task: " + "; ".join(conf_errors)
                )
            bound_hyp = (
                hypotheses.find_by_id(_eng_path(eng_dir) / "hypotheses.md", hypothesis_id)
                if hypothesis_id
                else None
            )
            is_negative_close = (
                (
                    result_disposition is not None
                    and str(result_disposition).strip().lower() == "negative"
                )
                or (bound_hyp is not None and bound_hyp.canonical_status() == "Rejected")
                or str(outcome or "").strip().lower() in {"rejected", "negative", "not_vulnerable"}
            )
            if is_negative_close:
                combined_fields = {
                    **(bound_hyp.to_dict() if bound_hyp is not None else {}),
                    "note": note,
                    **({"outcome": outcome} if outcome else {}),
                }
                xss_errors = hypotheses.stored_xss_rejection_errors(combined_fields)
                if xss_errors:
                    raise ValueError("; ".join(xss_errors))
        _validate_phase_exit(_eng_path(eng_dir), task, status)
        ptt.update_task(ptt_file, task, status, note)
        return {"task_id": task, "task_closed": True}

    # Starting a task
    return _start_ptt_task_payload(
        ptt_file,
        doc,
        task,
        status,
        note,
        eng_dir=eng_dir,
        routing_advisory=routing_advisory,
        phase_exit_validated=phase_exit_validated,
    )


def _maybe_auto_generate_closeout(eng_path: Path) -> None:
    """Auto-render closeout artifacts when closing REPORTING if report.md is absent."""
    scope_path = eng_path / "scope" / "scope.yaml"
    if (
        (eng_path / "reporting" / "report.md").exists()
        or not (eng_path / "evidence" / "findings.jsonl").is_file()
        or not scope_path.is_file()
    ):
        return
    try:
        from ..core.commands.targets import resolve_target
        from ..core.evidence import findings
        from ..gates import scope_gate

        if target := resolve_target(
            scope_gate.load_scope(scope_path), None, None, field="host", scope_path=scope_path
        ):
            findings.generate_closeout(eng_path, target=target, force=False)
    except Exception as exc:
        _LOGGER.warning("auto closeout generation failed for %s: %s", eng_path, exc)


@_serialize_errors
def handle_record_ptt(args: dict[str, Any], **kwargs: Any) -> str:
    eng_dir = args["eng_dir"]
    doc = ptt.parse_ptt(_eng_path(eng_dir) / "state" / "ptt.md")
    pending = state.get_pending_sync(eng_dir)
    status = (args.get("status") or "[~]").strip() or "[~]"

    (
        task,
        note,
        skill,
        technique,
        phase,
        hypothesis_id,
        vuln_class,
        cand_source,
    ) = _validate_record_ptt_inputs(args, doc, pending, validate_phase_exit=False)

    delivered_skill: dict[str, Any] = {}
    reservation, digest, early_response = _prepare_record_ptt_delivery(
        eng_dir, task, skill, phase, vuln_class, cand_source, delivered_skill_out=delivered_skill
    )
    if early_response is not None:
        return early_response

    with state.workflow_lock(eng_dir):
        doc = ptt.parse_ptt(_eng_path(eng_dir) / "state" / "ptt.md")
        pending = state.get_pending_sync(eng_dir)
        if status == "[x]" and phase.value == "REPORTING":
            _maybe_auto_generate_closeout(_eng_path(eng_dir))
        (
            task,
            note,
            skill,
            technique,
            phase,
            hypothesis_id,
            vuln_class,
            cand_source,
        ) = _validate_record_ptt_inputs(args, doc, pending)
        binding = bind_task(
            eng_dir,
            task_id=task,
            delivery_id=reservation.id,
            hypothesis_id=hypothesis_id,
            technique=technique,
        )
        routing_advisory = None
        if status == "[~]":
            _, routing_advisory = _resolve_and_record_routing_advisory(
                eng_dir,
                task_id=task,
                phase=phase.value,
                active_skill=skill,
                vuln_class=vuln_class,
                candidate_source=cand_source,
                technique=technique,
                hypothesis_id=hypothesis_id,
            )
        note = _with_skill_token(note, skill, digest)
        payload = _apply_ptt_task_transition(
            eng_dir,
            doc,
            task,
            status,
            note,
            binding,
            title=args.get("title"),
            raw_phase=args.get("phase"),
            routing_advisory=routing_advisory,
            phase_exit_validated=True,
            result_disposition=args.get("result_disposition"),
            negative_confidence=args.get("negative_confidence"),
            hypothesis_id=hypothesis_id,
            outcome=str(args.get("outcome") or ""),
        )
        if delivered_skill:
            payload["skill"] = delivered_skill
        if status == "[~]":
            _attach_recommended_lanes(payload, eng_dir, phase.value, str(task))
        elif status == "[x]" and phase.value == "REPORTING":
            _attach_closeout_checkpoint_hint(payload, eng_dir, str(task))
        return _json("ok", **payload)


__all__ = [
    "handle_record_ptt",
    "handle_review_batch",
]
