"""Shared base utilities and error serialization wrappers for tool handlers."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from typing import Any

from ..core.engagement import handoffs, hypotheses, state
from ..core.skills.skill_catalog import skill_spec
from ..core.skills.skill_policy import (
    compute_routing_advisory,
    routable_context,
    validate_skill_selection,
)
from ..core.skills.skill_receipts import (
    complete_delivery,
    get_binding,
    prepare_delivery,
    skill_content_digest,
)
from ..core.skills.skill_view import HermesSkillViewAdapter, finish_skill_view, reserve_skill_view
from ..engine.execution_support import ACTIVE_BACKGROUND_STATES
from ..gates import command as cmd_module
from ..gates.command import CheckCommandArgs

logger = logging.getLogger(__name__)


def _running_background_command(eng_dir: str, command: str) -> bool:
    """Return True if command is currently running as an acknowledged background process."""
    exec_dir = _eng_path(eng_dir) / "evidence" / "executions"
    if not exec_dir.exists():
        return False
    for path in exec_dir.glob("*.json"):
        if path.name.endswith(".lock") or path.name.endswith(".tmp"):
            continue
        record = state.read_json(path)
        if (
            isinstance(record, dict)
            and record.get("background")
            and record.get("command") == command
            and record.get("status") in ACTIVE_BACKGROUND_STATES
        ):
            return True
    return False


def _eng_path(eng_dir: str) -> Path:
    return state.resolve_eng_dir(eng_dir)


# Hermes counts a tool result as a failed call when it carries an ``error`` key or a
# failed status. A policy refusal is an answer, so it carries this flag too; without
# it the transcript paints every guard decision as a red failure.
_REFUSAL_STATUSES = frozenset({"refused", "blocked"})


def _json(status_name: str, **payload) -> str:
    payload.pop("status", None)
    if status_name in _REFUSAL_STATUSES:
        payload.setdefault("guardrail_refusal", True)
    return json.dumps({"schema_version": 2, "status": status_name, **payload})


def _hypothesis_route_context(eng_dir: str | Path, hypothesis_id: str) -> tuple[str, str]:
    """Return the routable (vuln_class, candidate_source) a hypothesis records."""

    record = hypotheses.find_by_id(_eng_path(str(eng_dir)) / "hypotheses.md", hypothesis_id)
    if record is None:
        return "", ""
    return routable_context(record.vuln_class, record.candidate_source)


def _bound_route_context(eng_dir: str | Path, task_id: str) -> tuple[str, str]:
    """Resolve a task's routing context from the hypothesis its binding records.

    ``violin_record_ptt`` routes from the hypothesis ``vuln_class``, but a caller
    that passes no context resolves from the phase default instead, so the same
    task demanded two different skills depending on which tool asked. Reading the
    bound hypothesis here gives every caller one answer; the phase default stays
    as the fallback for a task with no binding.
    """

    hypothesis_id = str((get_binding(eng_dir, task_id) or {}).get("hypothesis_id") or "").strip()
    if hypothesis_id:
        vuln_class, cand_source = _hypothesis_route_context(eng_dir, hypothesis_id)
        if vuln_class or cand_source:
            return vuln_class, cand_source
    return handoffs.handoff_route_context(eng_dir, task_id)


def _resolve_and_record_routing_advisory(
    eng_dir: str | Path,
    *,
    task_id: str,
    phase: str,
    active_skill: str,
    vuln_class: str,
    candidate_source: str,
    technique: str,
    hypothesis_id: str = "",
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Compute a routing advisory and emit it once per unique recommendation.

    Returns ``(advisory_candidate, recorded_advisory)``.
    """
    advisory_source = candidate_source
    if hypothesis_id and not advisory_source:
        hyp_record = hypotheses.find_by_id(_eng_path(str(eng_dir)) / "hypotheses.md", hypothesis_id)
        if hyp_record is not None:
            advisory_source = hyp_record.candidate_source
    candidate = compute_routing_advisory(
        phase=phase,
        active_skill=active_skill,
        vuln_class=vuln_class,
        candidate_source=advisory_source,
        technique=technique,
    )
    if candidate is None:
        return None, None
    recorded = state.record_routing_advisory_once(
        eng_dir,
        task_id=task_id,
        current_binding=candidate["current_binding"],
        recommended_skill=candidate["recommended_skill"],
        routing_basis=candidate["routing_basis"],
        advisory=candidate["advisory"],
        rebind_required=candidate["rebind_required"],
    )
    return candidate, recorded


def _repeat_call_note(tool_name: str = "violin_record_ptt") -> str:
    return (
        f"the transition is not applied yet - call {tool_name} again with the identical "
        "arguments to apply it"
    )


def _prepare_skill_reservation_payload(
    eng_dir: str | Path,
    *,
    skill: str,
    phase: str,
    task_id: str,
    session_fallback: str = "ptt",
    session_id: str | None = None,
    vulnerability_class: str | None = None,
    candidate_source: str | None = None,
    extra_fields: dict[str, Any] | None = None,
    adapter_cls: Any = HermesSkillViewAdapter,
    tool_name: str = "violin_record_ptt",
) -> tuple[Any, str | None, str | None]:
    if not vulnerability_class and not candidate_source:
        vulnerability_class, candidate_source = _bound_route_context(eng_dir, task_id)
    policy = validate_skill_selection(
        skill, phase, vulnerability_class or None, candidate_source or None
    )
    if policy.mismatch_reasons:
        raise ValueError("; ".join(policy.mismatch_reasons))

    repeat_note = _repeat_call_note(tool_name)
    spec = skill_spec(skill)
    resolved_session_id = (
        str(session_id or "").strip() or state.resolve_session_id(eng_dir) or session_fallback
    )
    view_reservation = reserve_skill_view(
        eng_dir,
        session_id=resolved_session_id,
        skill=skill,
        phase=phase,
        vulnerability_class=vulnerability_class or None,
        candidate_source=candidate_source or None,
    )
    if not view_reservation.owner:
        early_resp = _json(
            "skill_preparing",
            transition_applied=False,
            next_step=repeat_note,
            **(extra_fields or {}),
            skill={"name": skill, "digest": None},
        )
        return None, None, early_resp

    slot_open = True
    try:
        viewed = adapter_cls().view(skill, task_id=task_id)
        if not viewed.ready:
            finish_skill_view(eng_dir, view_reservation)
            slot_open = False
            early_resp = _json(
                "skill_unavailable",
                transition_applied=False,
                next_step=repeat_note,
                **(extra_fields or {}),
                skill={
                    "name": skill,
                    "digest": None,
                    "content": "",
                    "error": viewed.error,
                    "delivery_id": None,
                    "source": spec.source if spec else None,
                    "install_hint": spec.install_hint if spec else None,
                    "trust": spec.trust if spec else None,
                },
            )
            return None, None, early_resp

        digest = skill_content_digest(viewed.content)
        reservation = prepare_delivery(
            eng_dir,
            session_id=resolved_session_id,
            skill=skill,
            content_digest=digest,
            phase=phase,
            vulnerability_class=vulnerability_class or None,
            candidate_source=candidate_source or None,
        )
        if not reservation.owner:
            finish_skill_view(eng_dir, view_reservation)
            slot_open = False
            if reservation.status != "delivered":
                # A concurrent request already owns the in-flight preparation for
                # this exact skill content. Report that plainly instead of letting
                # the caller fall through to bind_task, which would surface the
                # misleading "a delivered skill receipt is required before binding".
                early_resp = _json(
                    "skill_preparing",
                    transition_applied=False,
                    next_step=repeat_note,
                    **(extra_fields or {}),
                    skill={
                        "name": skill,
                        "digest": digest,
                        "content": "",
                        "delivery_id": reservation.id,
                        "status": reservation.status,
                    },
                )
                return reservation, digest, early_resp
            return reservation, digest, None
        completed = complete_delivery(eng_dir, reservation, viewed)
        finish_skill_view(eng_dir, view_reservation)
        slot_open = False
        digest = completed.content_digest
        early_resp = _json(
            "skill_prepared",
            transition_applied=False,
            next_step=repeat_note,
            **(extra_fields or {}),
            skill={
                "name": skill,
                "digest": digest,
                "content": viewed.content if viewed.ready else "",
                "error": viewed.error,
                "delivery_id": completed.id,
                "source": spec.source if spec else None,
                "install_hint": spec.install_hint if spec else None,
                "trust": spec.trust if spec else None,
            },
        )
        return completed, digest, early_resp
    except Exception:
        # A failed owner must release the slot so the next request can retry.
        if slot_open:
            finish_skill_view(eng_dir, view_reservation)
        raise


def _result(result) -> dict[str, list[str]]:
    hints = getattr(result, "hints", [])
    return {
        "errors": result.errors,
        "warnings": result.warnings,
        "infos": result.infos,
        "hints": hints,
    }


def _log_guard_friction(eng_dir: Path, result, command: str) -> None:
    """Append a guard-authored friction row to state/guard_feedback.md when the
    guard blocks or reviews.

    Guard rows live in their own file under their own heading — a distinct
    column schema from the agent-maintained framework_feedback.md table — so a
    guard-side write can never invalidate an agent edit queued against
    framework_feedback.md. Only writes for feedback-enabled engagements:
    engagement initialization creates state/framework_feedback.md, which marks
    the engagement as opted in. Recording here means friction is captured at
    the moment it happens, with zero agent bookkeeping, so the agent never has
    to reconstruct what was blocked from memory at the end of the run.
    """
    feedback_marker = eng_dir / "state" / "framework_feedback.md"
    if not feedback_marker.exists() or result.exit_code() == 0:
        return
    rows = [("Guard Block", err) for err in result.errors]
    if result.exit_code() == 2:
        rows.extend([("Guard Review", warn) for warn in result.warnings])
    if not rows:
        return
    guard_file = eng_dir / "state" / "guard_feedback.md"
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    with state.lock_file(guard_file):
        existing = (
            guard_file.read_text(encoding="utf-8", errors="replace") if guard_file.exists() else ""
        )
        lines = []
        for category, issue in rows:
            safe = str(issue).replace("|", "\\|").replace("\n", " ").strip()
            if (
                f"| {category} | {safe} |" in existing
            ):  # avoid spam from repeated identical failures
                continue
            lines.append(
                f"| {now} | {category} | {safe} | "
                f"command blocked: {command[:100]} | "
                f"use violin_record_hypothesis / violin_record_ptt / violin_exec with valid inputs |"
            )
        if not lines:
            return
        with guard_file.open("a", encoding="utf-8") as fh:
            if not existing:
                fh.write(
                    "# Violin Guard Friction Log\n"
                    "\n"
                    "Automated guard block/review records. This file is distinct from the "
                    "agent-maintained state/framework_feedback.md table by design: the guard "
                    "never writes into the file the agent patches.\n"
                    "\n"
                    "| Timestamp | Category | Issue | Impact | Prevention |\n"
                    "|---|---|---|---|---|\n"
                )
            fh.write("\n".join(lines) + "\n")


def _check_command_internal(
    args: dict[str, Any],
    *,
    trusted_session_id: str | None = None,
    lane_id: str = state.DEFAULT_LANE,
) -> cmd_module.CheckResult:
    result = cmd_module.check_command(
        CheckCommandArgs(
            command=args.get("command", ""),
            phase=args.get("phase", ""),
            eng_dir=args.get("eng_dir", ""),
            scope=args.get("scope", ""),
            target=args.get("target"),
            session_id=args.get("session_id"),
            trusted_session_id=trusted_session_id,
            lane_id=lane_id or state.DEFAULT_LANE,
            hypothesis_id=args.get("hypothesis_id"),
            is_burst=bool(args.get("is_burst", False)),
        )
    )
    try:
        eng_path = state.resolve_eng_dir(args.get("eng_dir", ""))
    except Exception:  # noqa: BLE001 — logging must never break the gate
        eng_path = None
    if eng_path is not None and result.exit_code() != 0:
        _log_guard_friction(eng_path, result, args.get("command", ""))
    return result


def _serialize_errors(fn):
    """Keep every model-visible handler on the stable JSON response contract."""

    @wraps(fn)
    def wrapped(args=None, **kwargs):
        try:
            return fn(args or {}, **kwargs)
        except (ValueError, TypeError, OSError, KeyError) as exc:
            # Policy refusals are normal outcomes: keep the model contract stable and
            # make the refusal distinguishable from a hard failure.
            return _json(
                "refused", ok=True, tool=getattr(fn, "__name__", "handler"), error=str(exc)
            )
        except Exception as exc:
            logger.exception("Unexpected handler error during execution: %s", exc)
            return _json("error", ok=False, tool=getattr(fn, "__name__", "handler"), error=str(exc))

    return wrapped
