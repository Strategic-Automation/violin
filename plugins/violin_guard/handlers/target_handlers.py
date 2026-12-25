"""Target resolution and status reporting handlers."""

from __future__ import annotations

import contextlib
from pathlib import Path

from ..core.commands.targets import _callback_hosts, diagnose_callback_route, resolve_target
from ..core.engagement import (
    bootstrap,
    deferred,
    depth_profiles,
    handoffs,
    ptt,
    state,
)
from ..core.engagement.phases import (
    Phase,
    requires_hypothesis,
    suppresses_heartbeat,
)
from ..core.engagement.service_inventory import discover_business_logic_work_items
from ..core.skills.skill_policy import (
    resolve_skill_route,
    route_basis,
)
from ..core.skills.skill_receipts import binding_readiness
from ..core.skills.tool_registry import select_tools
from ..engine import runtime_backend
from ..gates import command, scope_gate
from .base import (
    _bound_route_context,
    _eng_path,
    _json,
    _resolve_and_record_routing_advisory,
    _serialize_errors,
)


@_serialize_errors
def handle_target(args, **kwargs):
    """Resolve a target value from scope.yaml."""
    canonical = (_eng_path(args["eng_dir"]) / "scope" / "scope.yaml").resolve()
    scope_path_arg = str(args.get("scope") or "").strip()
    if scope_path_arg and Path(scope_path_arg).expanduser().resolve() != canonical:
        return _json(
            "blocked",
            error="runtime target resolution must use the engagement's canonical scope.yaml",
        )
    p = canonical

    if not p.exists():
        return _json("error", error=f"scope file not found: {p}")

    try:
        scope_data = scope_gate.load_scope(p)
    except ValueError as exc:
        return _json("error", error=f"failed to parse scope: {exc}")

    value = resolve_target(
        scope_data,
        role=args.get("role"),
        host_query=args.get("host"),
        field=args.get("field") or "ip",
        scope_path=p,
    )
    if value is None:
        return _json("error", error="no targets in scope")
    callback_host = str(args.get("callback_host") or "").strip()
    if callback_host or _callback_hosts(scope_data):
        diagnostics = diagnose_callback_route(
            scope_data,
            target_host=value,
            proposed_callback=callback_host or None,
        )
        return _json("ok", value=value, callback_diagnostics=diagnostics)
    return _json("ok", value=value)


def _build_lane_summary(
    eng_dir: Path,
    args: dict,
    kwargs: dict,
    *,
    active,
    pending: dict | None,
    credit: int,
) -> dict:
    """Summarize the caller's lane (default when none is requested/present)."""
    requested = ""
    for source in (kwargs, args):
        if isinstance(source, dict) and source.get("lane_id") is not None:
            value = str(source.get("lane_id")).strip()
            if value:
                requested = value
                break
    if requested and requested != state.DEFAULT_LANE:
        lane = state.get_lane(eng_dir, requested)
        if lane is not None:
            sync_obj = lane.get("sync")
            lane_pending = bool(sync_obj.get("pending")) if isinstance(sync_obj, dict) else False
            return {
                "lane_id": requested,
                "status": lane.get("status"),
                "role": lane.get("role"),
                "task_id": lane.get("task_id"),
                "session_id": lane.get("session_id"),
                "pending": lane_pending,
                "sync_credit_remaining": state.sync_credit_remaining(
                    eng_dir, None, lane_id=requested
                ),
                "updated_at": lane.get("updated_at"),
            }
    return {
        "lane_id": state.DEFAULT_LANE,
        "status": "active",
        "role": "default",
        "task_id": (pending.get("ptt_task_id") if pending else None)
        or (active.id if active else None),
        "session_id": state.resolve_session_id(eng_dir),
        "pending": bool(pending),
        "sync_credit_remaining": credit,
    }


def _evaluate_status_blockers(
    eng_dir: Path,
    bootstrap_result,
    ptt_result,
    active,
    session_id: str | None,
    binding_reason: str | None,
    pending: dict | None,
    credit: int,
    current_phase: str | None,
    depth_error: str | None = None,
) -> list[dict]:
    """Evaluate and collect all current engagement workflow blockers."""
    blockers = [
        {
            "code": "bootstrap",
            "reason": error,
            "next_action": "Run check-bootstrap and repair the named engagement artifact",
        }
        for error in bootstrap_result.errors
    ]
    if not session_id:
        blockers.append(
            {
                "code": "skill_session_unknown",
                "reason": "No session id is recorded for receipt-backed skill delivery",
                "next_action": "Use violin_record_ptt to select and prepare a routed skill",
            }
        )
    elif active and binding_reason:
        blockers.append(
            {
                "code": "skill_binding_required",
                "reason": binding_reason,
                "next_action": (
                    "Prepare the routed skill, then repeat the PTT update after its tool result "
                    "returns to the model"
                ),
            }
        )
    blockers.extend(
        {
            "code": "ptt",
            "reason": error,
            "next_action": "Use violin_record_ptt to leave exactly one phase-compatible [~] task",
        }
        for error in ptt_result.errors
    )
    if pending and credit == 0:
        blockers.append(
            {
                "code": "sync_required",
                "reason": "The bounded command batch is complete and still locked",
                "next_action": (
                    "Review its evidence, then call violin_review_batch with the active task"
                ),
            }
        )
    heartbeat_pending = state.has_heartbeat_pending(eng_dir)
    if heartbeat_pending:
        suppressed = False
        if current_phase:
            with contextlib.suppress(ValueError):
                suppressed = suppresses_heartbeat(ptt.normalize_phase(current_phase))
        if not suppressed:
            blockers.append(
                {
                    "code": "heartbeat_required",
                    "reason": state.get_heartbeat_reason(eng_dir) or "Periodic review is pending",
                    "next_action": "Review engagement state, then call violin_heartbeat_done",
                }
            )
    if depth_error:
        blockers.append(
            {
                "code": "invalid_assessment_depth",
                "reason": depth_error,
                "next_action": (
                    "Set engagement.assessment_depth in scope/scope.yaml to "
                    "quick, standard, or deep"
                ),
            }
        )
    return blockers


def _build_phase_requirements() -> dict:
    """Build requirement mapping for all phases."""
    return {
        phase.value: {
            "ptt_phase": "EXPLOITATION" if phase is Phase.POST_EXPLOITATION else phase.value,
            "hypothesis_required": requires_hypothesis(phase),
            "sync_window": state.sync_credit_limit(phase.value),
            "accepted_scope_actions": command.accepted_action_aliases(phase),
            "heartbeat_enabled": not suppresses_heartbeat(phase),
        }
        for phase in Phase
    }


def _build_status_skill_summary(
    session_id: str | None,
    binding,
    binding_reason: str | None,
    route,
    legacy_marker: str | None,
    *,
    current_binding: str | None = None,
    recommended_skill: str | None = None,
    routing_basis: str | None = None,
    routing_advisory: dict | None = None,
) -> dict:
    """Format skill binding and route summary dictionary."""
    return {
        "session_id": session_id or None,
        "binding": binding,
        "binding_ready": binding_reason is None,
        "binding_reason": binding_reason,
        "current_binding": current_binding,
        "recommended_skill": recommended_skill if recommended_skill is not None else route.selected,
        "routing_basis": routing_basis if routing_basis is not None else route_basis(route),
        "routing_advisory": routing_advisory,
        "route_candidates": list(route.allowed),
        "legacy_marker": legacy_marker,
        "legacy_marker_status": "obsolete" if legacy_marker else "absent",
        "recovery": (
            "Select a route candidate with violin_record_ptt; repeat after the preparation "
            "result returns to the model"
        ),
    }


def _untested_schema_operations(eng_dir: Path) -> dict[str, object] | None:
    """Return read-only OpenAPI operations with no matching request in execution receipts."""
    import json
    import re

    recon_dir = eng_dir / "evidence" / "recon"
    if not recon_dir.is_dir():
        return None
    specs = sorted(recon_dir.rglob("*openapi*.json")) + sorted(recon_dir.rglob("*swagger*.json"))
    if not specs:
        return None
    try:
        spec = json.loads(specs[0].read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    paths = spec.get("paths") if isinstance(spec, dict) else None
    if not isinstance(paths, dict) or not paths:
        return None
    ops = [
        (method.upper(), path)
        for path, item in sorted(paths.items())
        if isinstance(item, dict)
        for method in sorted(item)
        if method.lower() in {"get", "post", "put", "patch", "delete"}
    ]
    if not ops:
        return None
    exec_dir = eng_dir / "evidence" / "executions"
    exec_parts: list[str] = []
    if exec_dir.is_dir():
        for rec in exec_dir.glob("*.json"):
            with contextlib.suppress(OSError, ValueError):
                exec_parts.append(
                    str(json.loads(rec.read_text(encoding="utf-8")).get("command") or "")
                )
    exec_blob = "\n".join(exec_parts).lower()
    untested = [
        f"{method} {path}"
        for method, path in ops
        if not re.search(
            re.escape(re.sub(r"\{[^}]+\}", "___", path.lower())).replace("___", r"[^/?\s'\"]+"),
            exec_blob,
        )
    ]
    if not untested:
        return None
    return {
        "total": len(ops),
        "untested_count": len(untested),
        "sample": untested[:16],
        "hint": (
            "Review untested endpoint families before closing VULN_RESEARCH; fan out "
            "independent groups in parallel via Hermes delegate_task under violin_guard."
        ),
    }


def _load_status_callback_route(eng_dir: Path) -> dict:
    """Safely compute read-only callback-route diagnostics for violin_status."""
    scope_path = eng_dir / "scope" / "scope.yaml"
    if not scope_path.exists():
        return diagnose_callback_route({})
    try:
        loaded = scope_gate.load_scope(scope_path)
    except ValueError as exc:
        summary = diagnose_callback_route({})
        summary["warnings"].append(f"failed to parse scope.yaml for callback diagnostics: {exc}")
        return summary
    if not isinstance(loaded, dict):
        return diagnose_callback_route({})
    if not _callback_hosts(loaded):
        return {"status": "not_configured", "callback_hosts": [], "warnings": []}
    return diagnose_callback_route(loaded)


@_serialize_errors
def handle_status(args, **kwargs):
    if not str(args.get("eng_dir") or "").strip():
        raise ValueError("eng_dir is required")
    eng_dir = state.resolve_eng_dir(args.get("eng_dir", ""))
    bootstrap_result = bootstrap.check_bootstrap(eng_dir, auto_repair=False)
    tasks = ptt.parse_ptt(eng_dir / "state" / "ptt.md")
    ptt_result = ptt.validate_ptt(tasks)
    active = ptt.find_active_task(tasks) if not ptt_result.errors else None
    current_phase = active.phase if active else None
    pending = state.get_pending_sync(eng_dir)
    credit_limit = int(
        (pending or {}).get("credit_limit") or state.sync_credit_limit(current_phase)
    )
    credit = state.sync_credit_remaining(eng_dir, current_phase)
    counts = state.read_counts(eng_dir)
    session_id = state.resolve_session_id(eng_dir)
    marker = eng_dir / "state" / f".skill-loaded-{session_id}" if session_id else None
    legacy_marker = str(marker) if marker and marker.is_file() else None
    binding, binding_reason = (
        binding_readiness(eng_dir, task_id=active.id, session_id=session_id)
        if active and session_id
        else (None, "no active task or session")
    )
    vulnerability_class, candidate_source = (
        _bound_route_context(eng_dir, active.id) if active else ("", "")
    )
    route = resolve_skill_route(current_phase or "RECON", vulnerability_class, candidate_source)

    current_binding = str((binding or {}).get("skill") or "").strip() or None
    bound_technique = str((binding or {}).get("technique") or "").strip()
    advisory_candidate, routing_advisory = (
        _resolve_and_record_routing_advisory(
            eng_dir,
            task_id=active.id,
            phase=current_phase or "RECON",
            active_skill=current_binding,
            vuln_class=vulnerability_class,
            candidate_source=candidate_source,
            technique=bound_technique,
            hypothesis_id=str(binding.get("hypothesis_id") or "") if binding else "",
        )
        if active and current_binding
        else (None, None)
    )
    recommended_skill = (
        advisory_candidate["recommended_skill"] if advisory_candidate else route.selected
    )
    resolved_basis = (
        advisory_candidate["routing_basis"] if advisory_candidate else route_basis(route)
    )

    depth_error: str | None = None
    coverage_obligation_keys: list[str] = []
    try:
        depth_summary = depth_profiles.summarize_depth_profile(eng_dir)
        assessment_depth: str | None = str(depth_summary["assessment_depth"])
        coverage_obligation_keys = list(
            depth_profiles.expand_coverage_obligations(eng_dir).obligation_keys
        )
    except ValueError as exc:
        depth_error = str(exc)
        assessment_depth = None
        depth_summary = {"error": depth_error}

    blockers = _evaluate_status_blockers(
        eng_dir,
        bootstrap_result,
        ptt_result,
        active,
        session_id,
        binding_reason,
        pending,
        credit,
        current_phase,
        depth_error=depth_error,
    )
    phase_requirements = _build_phase_requirements()
    pending_commands = [
        {"command": item.get("command", ""), "required_phase": item.get("phase", "")}
        for item in (pending or {}).get("commands") or []
    ]
    heartbeat_pending = state.has_heartbeat_pending(eng_dir)
    tool_goal = str(args.get("tool_goal") or "").strip()
    tool_category = str(args.get("tool_category") or "").strip()
    tool_selection_payload = (
        {
            "goal": tool_goal,
            "category": tool_category,
            "tools": select_tools(goal=tool_goal, category=tool_category, max_results=5),
        }
        if (tool_goal or tool_category)
        else None
    )

    active_lanes = state.list_active_lanes(eng_dir)
    lanes_dir = Path(eng_dir) / "state" / "lanes"
    worker_lane_count = len(active_lanes) or (
        sum(1 for _ in lanes_dir.glob("*.json")) if lanes_dir.is_dir() else 0
    )
    orchestration_hint = (
        "Parallel native `delegate_task` under violin_guard is supported (no canary needed; "
        "children auto-receive isolated lanes). Dispatch independent endpoint families from "
        "untested_schema_ops.recommended_lanes, JS/schema review, and workflow probes in parallel "
        "batches of up to 4 — see references/platform-delegation.md."
        if current_phase in {"RECON", "VULN_RESEARCH", "EXPLOITATION"} and worker_lane_count == 0
        else ""
    )
    lane_summary = _build_lane_summary(
        eng_dir, args, kwargs, active=active, pending=pending, credit=credit
    )
    recon_checklist_missing: list[str] = []
    untested_schema_ops: dict[str, object] | None = None
    if current_phase == "RECON":
        from .ptt_gates import recon_exit_missing

        with contextlib.suppress(Exception):
            recon_checklist_missing = recon_exit_missing(Path(eng_dir), force=True)
    elif current_phase == "VULN_RESEARCH":
        with contextlib.suppress(Exception):
            untested_schema_ops = _untested_schema_operations(Path(eng_dir))
            if untested_schema_ops:
                from ..orchestrator import discover_schema_families

                lanes = [
                    {
                        "lane_id": f"api-{fam['family']}",
                        "skill": fam["skill"],
                        "op_count": len(fam["untested_ops"]),
                    }
                    for fam in discover_schema_families(Path(eng_dir))
                    if fam["untested_ops"]
                ]
                if lanes:
                    untested_schema_ops["recommended_lanes"] = lanes
    payload: dict[str, object] = {
        "engagement": str(eng_dir),
        "assessment_depth": assessment_depth,
        "depth_profile": depth_summary,
        "coverage_obligation_keys": coverage_obligation_keys,
        "current_task": active.id if active else None,
        "current_task_title": active.title if active else None,
        "current_phase": current_phase,
        "command_phase_rule": (
            "Every target command must declare the active task phase; POST_EXPLOITATION uses an "
            "EXPLOITATION PTT task"
        ),
        "phase_requirements": phase_requirements,
        **({"recon_checklist_missing": recon_checklist_missing} if recon_checklist_missing else {}),
        **({"untested_schema_operations": untested_schema_ops} if untested_schema_ops else {}),
        "blockers": blockers,
        "pending_batch": {
            "batch_id": (pending or {}).get("batch_id"),
            "task_id": (pending or {}).get("ptt_task_id"),
            "ptt_reviewed": bool((pending or {}).get("ptt_reviewed")),
            "commands": pending_commands,
        }
        if pending
        else None,
        "sync_credit_remaining": credit,
        "sync_credit_limit": credit_limit,
        "heartbeat_pending": heartbeat_pending,
        "heartbeat_reason": state.get_heartbeat_reason(eng_dir),
        "command_count": counts["commands"],
        "message_count": counts["messages"],
        "worker_lane_count": worker_lane_count,
        "orchestration_hint": orchestration_hint,
        "skill": _build_status_skill_summary(
            session_id,
            binding,
            binding_reason,
            route,
            legacy_marker,
            current_binding=current_binding,
            recommended_skill=recommended_skill,
            routing_basis=resolved_basis,
            routing_advisory=routing_advisory,
        ),
        "callback_route": _load_status_callback_route(eng_dir),
        "handoffs": handoffs.handoff_status_summary(eng_dir),
        "deferred": deferred.deferred_status_summary(eng_dir),
        "runtime": runtime_backend.runtime_readiness(eng_dir),
        "active_lanes": active_lanes,
        "lane": lane_summary,
    }
    if tool_selection_payload is not None:
        payload["tool_selection"] = tool_selection_payload
    work_items = discover_business_logic_work_items(eng_dir)
    if work_items:
        payload["business_logic_work_items"] = [item.to_dict() for item in work_items]

    engagement_state = ""
    with contextlib.suppress(OSError, ValueError, TypeError):
        ckpt = state.read_json(Path(eng_dir) / "state" / "checkpoint.json")
        if isinstance(ckpt, dict):
            engagement_state = str(ckpt.get("engagement_state") or "").strip().lower()
    if engagement_state == "completed" and not active and not pending:
        payload["blockers"] = [b for b in blockers if b.get("code") != "ptt"]
        payload["engagement_state"] = "completed"
        return _json("completed", **payload)

    return _json("blocked" if blockers else "ok", **payload)
