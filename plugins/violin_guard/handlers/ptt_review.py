"""Batch review handlers and validation."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from .. import hook_session_state as _session_state
from ..core.engagement import hypotheses, ptt, state, storage
from ..core.engagement.openapi_inventory import schema_family_lanes
from ..core.engagement.phases import requires_hypothesis
from ..core.evidence import findings
from ..core.skills.skill_receipts import get_binding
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
    check_negative_confidence_for_close,
    pending_close_errors,
    recon_exit_missing,
    unresolved_hypotheses,
)
from .ptt_pending import (
    owned_active_tasks as _owned_active_tasks,
)
from .ptt_pending import (
    resolve_lane_id as _resolve_lane_id,
)
from .ptt_pending import (
    validate_pending_history,
    validate_pending_phases,
)

_LOGGER = logging.getLogger(__name__)


def _task_row_contains(path: Path, task_id: str, marker: str) -> bool:
    for line in storage.read_text_retry(path).splitlines():
        match = re.match(r"^\|\s*(PT-[\w-]+)\s*\|", line.strip())
        if match and match.group(1) == task_id:
            return marker in line
    return False


def _validate_review_identity(
    args: dict[str, Any], pending: dict[str, Any]
) -> tuple[str, str, str, str, str, str]:
    """Extract and validate core identity fields from a review request."""
    eng_dir = str(args.get("eng_dir") or "")
    task_id = str(args.get("id") or "").strip()
    note = _redact_sensitive_note(str(args.get("note") or "").strip())
    status = str(args.get("status") or "[~]").strip()
    if not task_id or not note:
        raise ValueError("active task id and non-empty review note are required")
    if status not in {"[~]", "[x]", "[!]", "[-]"}:
        raise ValueError("status must be one of [~], [x], [!], or [-]")

    batch_id = str(pending.get("batch_id") or "").strip()
    captured_task = str(pending.get("ptt_task_id") or "").strip()
    if not batch_id or not captured_task:
        raise ValueError("pending batch is missing its batch or PTT task identity")
    if task_id != captured_task:
        raise ValueError(f"reviewed task {task_id!r} does not match batch task {captured_task!r}")
    return eng_dir, task_id, note, status, batch_id, captured_task


def _validate_review_ptt_state(
    eng_dir: str,
    task_id: str,
    status: str,
    batch_id: str,
    pending: dict[str, Any],
    *,
    lane_id: str = "default",
) -> tuple[Path, str, bool]:
    """Verify the PTT is in a valid state for batch review."""
    ptt_path = _eng_path(eng_dir) / "state" / "ptt.md"
    tasks = ptt.parse_ptt(ptt_path)
    selected = ptt.find_task_by_id(tasks, task_id)
    if selected is None:
        raise ValueError(f"batch task {task_id!r} is missing from the PTT")
    marker = f"[reviewed-batch:{batch_id}]"
    already_recorded = selected.status == status and _task_row_contains(ptt_path, task_id, marker)
    if not already_recorded:
        owned = _owned_active_tasks(eng_dir, task_id, tasks=tasks)
        validation = ptt.validate_ptt(tasks, owned_active_tasks=owned)
        if validation.errors:
            raise ValueError(
                "PTT must have exactly one valid active task before batch review: "
                + "; ".join(validation.errors)
            )
        if owned is None:
            active = ptt.resolve_lane_task(eng_dir, lane_id, tasks=tasks)
            if not active or active.id != task_id:
                raise ValueError(f"batch task {task_id!r} must be the sole active [~] task")
        else:
            if selected.status != "[~]":
                raise ValueError(f"batch task {task_id!r} must be an active [~] task")
            active = selected
        validate_pending_phases(active, pending, task_label="batch task")
    return ptt_path, marker, already_recorded


def _validate_review_history(eng_dir: str, pending: dict[str, Any]) -> None:
    """Ensure every pending command has been recorded in the execution history."""
    validate_pending_history(
        eng_dir,
        pending,
        allow_running_background=True,
        wait_hint="wait for execution completion before review",
    )


def _validate_review_batch(
    args: dict[str, Any], pending: dict[str, Any], *, lane_id: str = "default"
) -> dict[str, Any]:
    """Validate all preconditions for a batch review."""
    eng_dir, task_id, note, status, batch_id, _ = _validate_review_identity(args, pending)
    ptt_path, marker, already_recorded = _validate_review_ptt_state(
        eng_dir, task_id, status, batch_id, pending, lane_id=lane_id
    )
    _validate_review_history(eng_dir, pending)
    return {
        "batch_id": batch_id,
        "task_id": task_id,
        "status": status,
        "note": note,
        "marker": marker,
        "already_recorded": already_recorded,
        "ptt_path": ptt_path,
    }


def _handle_review_batch_skill_reservation(
    engagement: Path,
    pending: dict[str, Any],
    args: dict[str, Any],
    skill: str,
    *,
    session_id: str | None = None,
    delivered_skill_out: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str | None]:
    """Handle an optional explicit review-skill reservation."""
    tasks = ptt.parse_ptt(engagement / "state" / "ptt.md")
    task_id = str(args.get("id") or "").strip()
    task = next((item for item in tasks if item.id == task_id), None)
    if task is None:
        raise ValueError(f"batch task {task_id!r} is missing from the PTT")
    hypothesis_id = str(args.get("hypothesis_id") or "").strip()
    phase = ptt.normalize_phase(task.phase)
    if requires_hypothesis(phase) and not hypothesis_id:
        raise ValueError(f"hypothesis_id is required for {phase.value} batch review")
    _, digest, early_resp = _prepare_skill_reservation_payload(
        engagement,
        skill=skill,
        phase="REPORTING" if skill == "fp-check" else phase.value,
        task_id=task_id,
        session_fallback="review",
        session_id=session_id,
        extra_fields={"released": False},
        adapter_cls=HermesSkillViewAdapter,
        tool_name="violin_review_batch",
        delivered_skill_out=delivered_skill_out,
    )
    if early_resp is not None:
        return args, early_resp
    updated_args = {**args, "note": _with_skill_token(str(args.get("note") or ""), skill, digest)}
    return updated_args, None


def _build_close_readiness(eng_dir: str, phase_value: str) -> dict[str, Any] | None:
    """Summarize remaining close-gate items proactively so models avoid blind close errors."""
    root = Path(eng_dir)
    if phase_value == "RECON":
        missing = recon_exit_missing(root, force=True)
        return {
            "phase": "RECON",
            "ready_to_close": not missing,
            "missing_recon": missing,
        }
    if phase_value == "TESTING":
        untested = [
            {"family": lane["family"], "skill": lane["skill"], "count": lane["op_count"]}
            for lane in schema_family_lanes(root)
        ]
        unresolved = unresolved_hypotheses(root)
        return {
            "phase": "TESTING",
            "ready_to_close": not untested and not unresolved,
            "untested_api_families": untested,
            "unresolved_hypotheses": unresolved,
            "depth_reminder": (
                "Before closing TESTING, verify weak/default creds (report any login "
                "success as a standalone finding), JWT/MFA bypass, repeated failed-login rate-limit "
                "check, discount/referral/negative-input business logic, SQLi/SSRF/stored-XSS, "
                "and non-REST/agent surfaces (e.g. MCP/JSON-RPC /mcp/, /sse, tools/list)."
            ),
        }
    return None


def _execute_batch_review(
    engagement: Path,
    pending: dict[str, Any],
    args: dict[str, Any],
    skill: str,
    *,
    lane_id: str = "default",
    delivered_skill: dict[str, Any] | None = None,
) -> str:
    """Validate and execute the core batch review transition."""
    context = _validate_review_batch(args, pending, lane_id=lane_id)
    result_disposition = args.get("result_disposition")
    negative_confidence = args.get("negative_confidence")
    if lane_id != state.DEFAULT_LANE:
        if context["status"] != "[~]":
            return _json(
                "refused",
                released=False,
                error=(
                    "delegated child lanes cannot close or block the parent PTT task; "
                    "pass status='[~]' to refresh lane sync credit and return findings to the orchestrator"
                ),
                next_action=(
                    "Retry violin_review_batch with status='[~]' to refresh lane sync credit "
                    "and return findings to the orchestrator."
                ),
            )
        supplied_evidence = [str(item) for item in (args.get("evidence_paths") or [])]
        evidence_paths = sorted(set(supplied_evidence))
        try:
            recorded_findings_count: int | None = len(findings.load_findings(engagement))
        except (OSError, ValueError, KeyError) as exc:
            _LOGGER.warning("failed to count recorded findings for %s: %s", engagement, exc)
            recorded_findings_count = None
        semantic = state.record_semantic_review(
            engagement,
            task_id=context["task_id"],
            hypothesis_id=str(args.get("hypothesis_id") or ""),
            skill=skill or "review",
            technique=str(args.get("technique") or "batch-review"),
            outcome=str(args.get("outcome") or ""),
            evidence_paths=evidence_paths,
            next_action=str(args.get("next_action") or "review evidence"),
            next_technique=str(args.get("next_technique") or ""),
            result_disposition=(
                str(result_disposition).strip().lower() if result_disposition is not None else None
            ),
            recorded_findings_count=recorded_findings_count,
        )
        state.clear_pending_sync(engagement, lane_id=lane_id)
        child_payload: dict[str, Any] = {
            "batch_id": context["batch_id"],
            "task_id": context["task_id"],
            "task_status": context["status"],
            "lane_id": lane_id,
            "lane_review_recorded": True,
            "ptt_mutated": False,
            "released": True,
            "binding_task_id": None,
            "semantic_progress": semantic,
        }
        if delivered_skill:
            child_payload["skill"] = delivered_skill
        return _json("ok", **child_payload)

    conf_errors = check_negative_confidence_for_close(
        engagement,
        context["task_id"],
        result_disposition=result_disposition,
        negative_confidence=negative_confidence,
    )
    recovery_action = ""
    if conf_errors:
        recovery_action = (
            "Keep task '[~]' or mark '[!]' and resolve negative-confidence failures before "
            "closing: " + "; ".join(conf_errors)
        )
        if context["status"] in {"[x]", "[-]"}:
            return _json(
                "blocked",
                released=False,
                error="negative-confidence gate blocked closing task: " + "; ".join(conf_errors),
                recovery_action=recovery_action,
                next_action=recovery_action,
            )
    if context["status"] in {"[x]", "[-]"}:
        hypothesis_id = str(args.get("hypothesis_id") or "").strip()
        bound_hyp = (
            hypotheses.find_by_id(engagement / "hypotheses.md", hypothesis_id)
            if hypothesis_id
            else None
        )
        bound_fields = bound_hyp.to_dict() if bound_hyp is not None else {}
        combined_fields = {
            **bound_fields,
            **{
                key: args.get(key)
                for key in ("note", "outcome", "technique", "evidence_paths")
                if args.get(key)
            },
        }
        is_negative_close = (
            (
                result_disposition is not None
                and str(result_disposition).strip().lower() == "negative"
            )
            or (bound_hyp is not None and bound_hyp.canonical_status() == "Rejected")
            or str(args.get("outcome") or "").strip().lower()
            in {"rejected", "negative", "not_vulnerable"}
        )
        if is_negative_close:
            xss_errors = hypotheses.stored_xss_rejection_errors(combined_fields)
            if xss_errors:
                xss_recovery = (
                    "Keep task '[~]' and perform a rendered-sink confirmation check (load the "
                    "rendered HTML/view/DOM as a viewing principal) before closing stored-XSS "
                    "testing."
                )
                return _json(
                    "blocked",
                    released=False,
                    error="; ".join(xss_errors),
                    recovery_action=xss_recovery,
                    next_action=xss_recovery,
                )
    _validate_phase_exit(engagement, context["task_id"], context["status"])
    if not context["already_recorded"]:
        review_note = f"{context['note']} {context['marker']}"
        ptt.update_task(context["ptt_path"], context["task_id"], context["status"], review_note)
    supplied_evidence = [str(item) for item in (args.get("evidence_paths") or [])]
    evidence_paths = sorted(set(supplied_evidence))
    try:
        recorded_findings_count: int | None = len(findings.load_findings(engagement))
    except (OSError, ValueError, KeyError) as exc:
        _LOGGER.warning("failed to count recorded findings for %s: %s", engagement, exc)
        recorded_findings_count = None
    semantic = state.record_semantic_review(
        engagement,
        task_id=context["task_id"],
        hypothesis_id=str(args.get("hypothesis_id") or ""),
        skill=skill or "review",
        technique=str(args.get("technique") or "batch-review"),
        outcome=str(args.get("outcome") or ""),
        evidence_paths=evidence_paths,
        next_action=str(args.get("next_action") or "review evidence"),
        next_technique=str(args.get("next_technique") or ""),
        result_disposition=(
            str(result_disposition).strip().lower() if result_disposition is not None else None
        ),
        recorded_findings_count=recorded_findings_count,
    )
    if lane_id == state.DEFAULT_LANE:
        state.clear_pending_sync(engagement)
    else:
        state.clear_pending_sync(engagement, lane_id=lane_id)
    payload: dict[str, Any] = {
        "batch_id": context["batch_id"],
        "task_id": context["task_id"],
        "task_status": context["status"],
        "released": True,
        "binding_task_id": None,
        "semantic_progress": semantic,
    }
    if conf_errors:
        payload["recovery_action"] = recovery_action
        payload["confidence_warnings"] = list(conf_errors)
    if context["status"] != "[x]":
        # State what still blocks the close now, so the next attempt is not blind.
        pending = pending_close_errors(engagement, context["task_id"])
        if pending:
            payload["exit_requirements"] = pending
    if context["status"] == "[~]":
        try:
            review_phase = (
                ptt.normalize_phase(reviewed_task.phase).value
                if (
                    reviewed_task := ptt.find_task_by_id(
                        ptt.parse_ptt(engagement / "state" / "ptt.md"), context["task_id"]
                    )
                )
                and reviewed_task.phase
                else ""
            )
            readiness = _build_close_readiness(str(engagement), review_phase)
            if readiness is not None:
                payload["close_readiness"] = readiness
        except Exception as exc:
            _LOGGER.warning("failed to build close readiness for %s: %s", engagement, exc)
    if delivered_skill:
        payload["skill"] = delivered_skill
    return _json("ok", **payload)


@_serialize_errors
def handle_review_batch(args: dict[str, Any], **kwargs: Any) -> str:
    """Review one completed batch and release its lock."""
    eng_dir = str(args.get("eng_dir") or "").strip()
    if not eng_dir:
        raise ValueError("eng_dir is required")
    trusted_session = str(kwargs.get("session_id") or "").strip()
    try:
        is_child = _session_state.check_delegated_child(eng_dir, trusted_session)
        lane_id = _resolve_lane_id(args, kwargs)
    except ValueError as exc:
        return _json(
            "blocked",
            released=False,
            error=f"session lineage state is corrupt or unreadable: {exc}",
            next_action="Repair state/sessions.json and retry violin_review_batch",
        )
    if is_child and lane_id == state.DEFAULT_LANE:
        return _json(
            "refused",
            released=False,
            error=(
                "delegated child callers with lane_id='default' cannot review batches; "
                "a specific non-default lane is required"
            ),
            next_action="Retry from a delegated child registered with a non-default lane_id",
        )
    engagement = _eng_path(eng_dir)
    review_lock = engagement / "state" / "review-batch.json"
    try:
        with state.workflow_lock(engagement), state.lock_file(review_lock):
            lane_kw = {} if lane_id == state.DEFAULT_LANE else {"lane_id": lane_id}
            if state.has_reserved_sync_credit(engagement, **lane_kw):
                raise ValueError(
                    "sync reservation still awaiting execution accounting; recover it with violin_exec_status before review"
                )
            pending = state.get_pending_sync(engagement, **lane_kw)
            if not pending:
                return _json(
                    "ok",
                    batch_id=None,
                    task_id=None,
                    task_status=None,
                    released=True,
                    message="nothing pending",
                )
            requested_status = str(args.get("status") or "[~]").strip()
            if (is_child or lane_id != state.DEFAULT_LANE) and requested_status != "[~]":
                return _json(
                    "refused",
                    released=False,
                    error=(
                        "delegated child lanes cannot close or block the parent PTT task; "
                        "pass status='[~]' to refresh lane sync credit and return findings to the orchestrator"
                    ),
                    next_action=(
                        "Retry violin_review_batch with status='[~]' to refresh lane sync credit "
                        "and return findings to the orchestrator."
                    ),
                )
            task_id = str(pending.get("ptt_task_id") or "").strip()
            binding = (
                get_binding(engagement, task_id, session_id=trusted_session) if task_id else None
            )
            if not binding:
                raise ValueError(
                    "the pending batch has no active delivered skill binding; "
                    "rebind or prepare the active PTT task before review"
                )
            skill = str(args.get("skill") or "").strip()
            binding_skill = str(binding.get("skill") or "")
            if skill and skill != "fp-check" and skill != binding_skill:
                # Intentional anti-deadlock invariant: the delivered task binding wins
                # over a phase-default or conflicting skill argument.
                skill = ""
            review_skill = skill or binding_skill
            args = {
                **args,
                "skill": review_skill,
                "hypothesis_id": str(
                    args.get("hypothesis_id") or binding.get("hypothesis_id") or ""
                ),
                "technique": str(
                    args.get("technique") or binding.get("technique") or "batch-review"
                ),
            }
            delivered_skill: dict[str, Any] = {}
            if skill:
                args, early_response = _handle_review_batch_skill_reservation(
                    engagement,
                    pending,
                    args,
                    review_skill,
                    session_id=trusted_session or None,
                    delivered_skill_out=delivered_skill,
                )
                if early_response is not None:
                    return early_response
            return _execute_batch_review(
                engagement,
                pending,
                args,
                review_skill,
                lane_id=lane_id,
                delivered_skill=delivered_skill or None,
            )
    except (OSError, ValueError) as exc:
        return _json(
            "blocked",
            released=False,
            error=str(exc),
            next_action="Resolve the reported batch, PTT, or history issue and retry violin_review_batch",
        )


__all__ = [
    "_execute_batch_review",
    "_handle_review_batch_skill_reservation",
    "_validate_review_batch",
    "_validate_review_history",
    "_validate_review_identity",
    "_validate_review_ptt_state",
    "handle_review_batch",
]
