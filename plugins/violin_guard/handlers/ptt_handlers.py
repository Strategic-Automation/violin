"""PTT workflow, task lifecycle transition handlers, and facade re-exports."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, NamedTuple

from ..core.engagement import deferred, handoffs, hypotheses, ptt, state
from ..core.engagement.disposition_policy import _extract_evidence_tokens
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
    attach_deferred_surfacing,
    check_negative_confidence_for_close,
    pending_close_errors,
    recon_exit_missing,
)
from .ptt_rebind import (
    handle_rebind_pending_batch,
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
    if selected.status == "[!]" and handoffs.is_paused_handoff_parent(resolved_dir, task_id):
        pass
    elif selected.status not in {"[ ]", "[~]", "[x]", "[-]"}:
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
        if state.has_pending_sync(resolved_dir):
            raise ValueError("an active PTT task already exists; review its pending batch first")
        if not phase_exit_validated:
            _validate_phase_exit(resolved_dir, active.id, "[x]")
        superseded_note = f"{active.note} [superseded-by:{task_id}]".strip()
        updates[active.id] = ("[x]", superseded_note)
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


def _handoff_fields(args: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(args.get("parent_task_id") or "").strip(),
        str(args.get("handoff_trigger") or "").strip(),
        str(args.get("handoff_evidence") or "").strip(),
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
    parent_task_id, handoff_trigger, handoff_evidence = _handoff_fields(args)
    is_handoff = bool(parent_task_id or handoff_trigger or handoff_evidence)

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
    if is_handoff:
        if not (parent_task_id and handoff_trigger and handoff_evidence):
            raise ValueError(
                "parent_task_id, handoff_trigger, and handoff_evidence must all be provided "
                "together when opening a scenario handoff"
            )
        if requested_status not in {"[~]", "[ ]"}:
            raise ValueError("opening a scenario handoff requires status='[~]' or status='[ ]'")
        selected = next((item for item in doc if item.id == task), None)
        raw_phase = selected.phase if selected else str(args.get("phase") or "")
        prelim_plan = handoffs.resolve_handoff_route(
            handoff_trigger,
            requested_skill=skill,
            requested_phase=raw_phase,
        )
        phase = ptt.normalize_phase(prelim_plan.target_phase)
        hypothesis_id, vulnerability_class, candidate_source = _validate_hypothesis_context(
            args["eng_dir"], phase, hypothesis_id, requested_status
        )
        plan = handoffs.validate_handoff_request(
            args["eng_dir"],
            parent_task_id=parent_task_id,
            child_task_id=str(task),
            trigger=handoff_trigger,
            evidence_or_hypothesis=handoff_evidence,
            child_phase=raw_phase,
            requested_skill=skill,
            vulnerability_class=vulnerability_class,
            candidate_source=candidate_source,
            activate_child=(requested_status == "[~]"),
        )
        return _ValidatedPttInput(
            task=task,
            note=note,
            skill=skill,
            technique=technique,
            phase=ptt.normalize_phase(plan.target_phase),
            hypothesis_id=hypothesis_id,
            vulnerability_class=plan.vulnerability_class,
            candidate_source=plan.candidate_source,
        )

    active = ptt.find_active_task(doc)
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

    hypothesis_id, vulnerability_class, candidate_source = _validate_hypothesis_context(
        args["eng_dir"], phase, hypothesis_id, requested_status
    )
    if not vulnerability_class and not candidate_source:
        vulnerability_class, candidate_source = handoffs.handoff_route_context(
            args["eng_dir"], str(task)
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


def _extract_handoff_evidence_paths(eng_dir: str | Path, handoff_evidence: str) -> list[str]:
    """Extract engagement-relative evidence/ paths from handoff evidence or linked hypothesis."""
    tokens = _extract_evidence_tokens(handoff_evidence)
    if tokens:
        return tokens
    hyp = hypotheses.find_by_id(_eng_path(str(eng_dir)) / "hypotheses.md", handoff_evidence.strip())
    if hyp is not None and hyp.runtime_evidence.strip():
        return [item.strip() for item in hyp.runtime_evidence.split(",") if item.strip()]
    return []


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
    if phase_value != "VULN_RESEARCH":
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
        active_task = ptt.find_active_task(doc)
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
        if status == "[x]":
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
        parent_task_id, handoff_trigger, handoff_evidence = _handoff_fields(args)
        if parent_task_id:
            redacted_note = _redact_sensitive_note(note)
            handoff_result = handoffs.open_child_handoff_locked(
                eng_dir,
                parent_task_id=parent_task_id,
                child_task_id=str(task),
                trigger=handoff_trigger,
                evidence_or_hypothesis=handoff_evidence,
                child_title=str(args.get("title") or ""),
                child_phase=phase.value,
                child_note=redacted_note,
                requested_skill=skill,
                vulnerability_class=vuln_class,
                candidate_source=cand_source,
                activate_child=(status == "[~]"),
            )
            deferred_eval: dict[str, Any] | None = None
            if handoff_trigger.strip().lower() == "initial-access-obtained":
                ev_paths = _extract_handoff_evidence_paths(eng_dir, handoff_evidence)
                if ev_paths:
                    deferred_eval = deferred.evaluate_reactivations_locked(
                        _eng_path(eng_dir),
                        capability="initial_access",
                        evidence=ev_paths,
                    )
            resp_payload: dict[str, Any] = {
                "task_id": str(task),
                "phase": phase.value,
                "task_started": handoff_result["status"] == "active",
                "task_created": True,
                "task_status": "[~]" if handoff_result["status"] == "active" else "[ ]",
                "binding": binding,
                "handoff": handoff_result,
            }
            if delivered_skill:
                resp_payload["skill"] = delivered_skill
            attach_deferred_surfacing(resp_payload, eng_dir, deferred_eval)
            if resp_payload["task_status"] == "[~]":
                _attach_recommended_lanes(resp_payload, eng_dir, phase.value, str(task))
            return _json("ok", **resp_payload)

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
        )
        if delivered_skill:
            payload["skill"] = delivered_skill
        if status == "[~]":
            handoffs.activate_queued_handoff_locked(eng_dir, str(task))
            _attach_recommended_lanes(payload, eng_dir, phase.value, str(task))
        elif status in {"[x]", "[-]"}:
            completion = handoffs.complete_task_handoff_locked(
                eng_dir, str(task), task_status=status
            )
            if completion is not None:
                payload["handoff"] = completion
            attach_deferred_surfacing(payload, eng_dir)
            if status == "[x]" and phase.value == "REPORTING":
                _attach_closeout_checkpoint_hint(payload, eng_dir, str(task))
        return _json("ok", **payload)


__all__ = [
    "handle_rebind_pending_batch",
    "handle_record_ptt",
    "handle_review_batch",
]
