"""PTT workflow, task lifecycle transition handlers, and facade re-exports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core.engagement import hypotheses, ptt, state
from ..core.engagement.phases import requires_hypothesis
from ..core.skills.skill_policy import compute_routing_advisory, routable_context
from ..core.skills.skill_receipts import bind_task
from ..core.skills.skill_view import HermesSkillViewAdapter
from .base import (
    _eng_path,
    _json,
    _prepare_skill_reservation_payload,
    _serialize_errors,
)
from .ptt_gates import (
    _redact_sensitive_note,
    _validate_phase_exit,
    _with_skill_token,
)
from .ptt_rebind import (
    handle_rebind_pending_batch,
)
from .ptt_review import (
    handle_review_batch,
)


def _start_ptt_task(
    ptt_path: Path,
    tasks: list[ptt.PttTask],
    task_id: str,
    status: str,
    note: str,
    eng_dir: str | Path | None = None,
    routing_advisory: dict[str, Any] | None = None,
) -> str:
    """Arm one untouched, phase-bound task before the first target command."""
    if status != "[~]":
        raise ValueError(f"invalid status {status!r}; starting a task requires status='[~]'")

    selected = next((item for item in tasks if item.id == task_id), None)
    if selected is None:
        raise ValueError(f"PTT task {task_id!r} not found")
    if selected.status not in {"[ ]", "[~]", "[x]", "[-]"}:
        raise ValueError(
            f"PTT task {task_id!r} has status {selected.status!r}; "
            "it must be [ ], [~], [x], or [-] before it can be started"
        )
    try:
        phase = ptt.normalize_phase(selected.phase)
    except ValueError as exc:
        raise ValueError(f"PTT task {task_id!r} must sit below a valid Phase heading") from exc

    active = ptt.find_active_task(tasks)
    updates = {task_id: (status, note)}
    if active and active.id != task_id:
        resolved_dir = ptt_path.parent.parent if eng_dir is None else Path(eng_dir)
        if state.has_pending_sync(resolved_dir):
            raise ValueError("an active PTT task already exists; review its pending batch first")
        _validate_phase_exit(resolved_dir, active.id, "[x]")
        superseded_note = f"{active.note} [superseded-by:{task_id}]".strip()
        updates[active.id] = ("[x]", superseded_note)
    ptt.update_tasks(ptt_path, updates)
    extra = {"routing_advisory": routing_advisory} if routing_advisory is not None else {}
    return _json("ok", task_id=task_id, phase=phase.value, task_started=True, **extra)


def _validate_record_ptt_inputs(
    args: dict[str, Any], doc: list[ptt.PttTask], pending: dict[str, Any] | None
):
    """Validate preconditions and return normalized phase and hypothesis details."""
    task = args.get("id")
    note = (args.get("note") or "").strip()
    skill = str(args.get("skill") or "").strip()
    technique = str(args.get("technique") or "").strip()

    if not task or not note:
        raise ValueError("task id and non-empty lifecycle note required")
    if not skill or not technique:
        raise ValueError("skill and technique are required before a PTT update")
    if pending:
        raise ValueError(
            f"target batch {pending.get('batch_id')} is pending; "
            "use violin_review_batch instead of violin_record_ptt"
        )
    active = ptt.find_active_task(doc)
    if (args.get("status") or "[~]").strip() == "[~]" and active and active.id != task:
        _validate_phase_exit(_eng_path(args["eng_dir"]), active.id, "[x]")
    selected = next((item for item in doc if item.id == task), None)
    selected_phase = selected.phase if selected else str(args.get("phase") or "")
    if not selected_phase:
        raise ValueError(f"phase is required when creating PTT task {task!r}")
    try:
        phase = ptt.normalize_phase(selected_phase)
    except ValueError as exc:
        raise ValueError(f"PTT task {task!r} must sit below a valid Phase heading") from exc
    hypothesis_id = str(args.get("hypothesis_id") or "").strip()
    if requires_hypothesis(phase) and not hypothesis_id:
        requested_status = str(args.get("status") or "[~]").strip()
        transition = {
            "[~]": "start/update",
            "[x]": "close",
            "[-]": "cancel/close",
            "[!]": "block/review",
        }.get(requested_status, "update")
        raise ValueError(
            f"hypothesis_id is required to start, update, or close {phase.value} PTT work "
            f"(attempted transition: {transition} with status {requested_status!r}); "
            "create or select a canonical H-XXX hypothesis first and pass hypothesis_id='H-XXX'"
        )

    vulnerability_class = ""
    candidate_source = ""
    if hypothesis_id:
        record = hypotheses.find_by_id(_eng_path(args["eng_dir"]) / "hypotheses.md", hypothesis_id)
        if record is None:
            raise ValueError(
                f"hypothesis {hypothesis_id!r} does not exist; create it with "
                "violin_record_hypothesis before binding the PTT task"
            )
        vulnerability_class, candidate_source = routable_context(
            record.vuln_class, record.candidate_source
        )

    return task, note, skill, technique, phase, hypothesis_id, vulnerability_class, candidate_source


def _prepare_record_ptt_delivery(
    eng_dir: str,
    task: str,
    skill: str,
    phase: ptt.Phase,
    vulnerability_class: str,
    candidate_source: str,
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
) -> str:
    """Apply PTT state mutations and return final JSON response."""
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
            return _json("ok", task_id=created.id, task_created=True)
        doc = ptt.parse_ptt(ptt_file)
        existing = next((item for item in doc if item.id == task), None)

    # Refreshing the active task
    if existing.status == "[~]" and status == "[~]":
        ptt.update_task(ptt_file, task, "[~]", note)
        extra = {"routing_advisory": routing_advisory} if routing_advisory is not None else {}
        return _json("ok", task_id=task, task_refreshed=True, binding=binding, **extra)

    # Closing an active task outside of a batch
    if status in {"[x]", "[-]"}:
        if existing.status != "[~]":
            raise ValueError("only the active [~] task may be closed outside a batch")
        _validate_phase_exit(_eng_path(eng_dir), task, status)
        ptt.update_task(ptt_file, task, status, note)
        return _json("ok", task_id=task, task_closed=True)

    # Starting a task
    return _start_ptt_task(
        ptt_file,
        doc,
        task,
        status,
        note,
        eng_dir=eng_dir,
        routing_advisory=routing_advisory,
    )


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
    ) = _validate_record_ptt_inputs(args, doc, pending)

    reservation, digest, early_response = _prepare_record_ptt_delivery(
        eng_dir, task, skill, phase, vuln_class, cand_source
    )
    if early_response is not None:
        return early_response

    with state.workflow_lock(eng_dir):
        doc = ptt.parse_ptt(_eng_path(eng_dir) / "state" / "ptt.md")
        pending = state.get_pending_sync(eng_dir)
        _validate_record_ptt_inputs(args, doc, pending)
        binding = bind_task(
            eng_dir,
            task_id=task,
            delivery_id=reservation.id,
            hypothesis_id=hypothesis_id,
            technique=technique,
        )
        routing_advisory = None
        if status == "[~]":
            advisory_source = cand_source
            if hypothesis_id and not advisory_source:
                hyp_record = hypotheses.find_by_id(
                    _eng_path(eng_dir) / "hypotheses.md", hypothesis_id
                )
                if hyp_record is not None:
                    advisory_source = hyp_record.candidate_source
            advisory_candidate = compute_routing_advisory(
                phase=phase.value,
                active_skill=skill,
                vuln_class=vuln_class,
                candidate_source=advisory_source,
                technique=technique,
            )
            if advisory_candidate is not None:
                routing_advisory = state.record_routing_advisory_once(
                    eng_dir,
                    task_id=task,
                    current_binding=advisory_candidate["current_binding"],
                    recommended_skill=advisory_candidate["recommended_skill"],
                    routing_basis=advisory_candidate["routing_basis"],
                    advisory=advisory_candidate["advisory"],
                    rebind_required=advisory_candidate["rebind_required"],
                )
        note = _with_skill_token(note, skill, digest)
        return _apply_ptt_task_transition(
            eng_dir,
            doc,
            task,
            status,
            note,
            binding,
            title=args.get("title"),
            raw_phase=args.get("phase"),
            routing_advisory=routing_advisory,
        )


__all__ = [
    "handle_rebind_pending_batch",
    "handle_record_ptt",
    "handle_review_batch",
]
