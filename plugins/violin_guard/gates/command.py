"""Check-command sub-guards orchestrator and pipeline.

This is the canonical command, freshness, and closeout policy implementation.
No subprocess calls — pure functions returning dataclasses.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..core.commands.http_proof import normalize_http_proof_flags
from ..core.commands.targets import (
    check_scope_targets,
    is_research_host,
    normalize_target,
)
from ..core.engagement import bootstrap, ptt, sessions, state
from ..core.engagement.phases import Phase, normalize_phase, suppresses_heartbeat
from ..core.evidence import history as history_mod
from ..core.results import GuardResult
from ..core.skills.skill_receipts import get_binding
from .hypothesis_gate import (
    _RECORD_AS_YOU_GO_GRACE,
    HypothesisResult,
    check_cross_engagement_paths,
    check_destructive_patterns,
    check_http_proof_flags,
    check_hypothesis_freshness,
    check_local_artifact_paths,
    check_skill_binding,
)
from .scope_gate import (
    ScopeResult,
    accepted_action_aliases,
    check_scope_authorization,
    map_scope_actions,
    validate_scope,
)


@dataclass
class CheckCommandArgs:
    command: str
    phase: str
    eng_dir: str
    scope: str = ""
    target: str | None = None
    session_id: str | None = None
    trusted_session_id: str | None = None
    lane_id: str = state.DEFAULT_LANE
    account_sync: bool = True
    hypothesis_id: str | None = None
    is_burst: bool = False


@dataclass
class CheckResult(GuardResult):
    """Command validation result."""


def check_command(args: CheckCommandArgs) -> CheckResult:
    """Run all command validation checks and return a unified CheckResult."""
    result = CheckResult()

    # 1. Phase validation
    try:
        phase = normalize_phase(args.phase)
    except ValueError as exc:
        result.add_error(str(exc))
        return result

    # 2. Scope checks
    eng_dir = state.resolve_eng_dir(args.eng_dir)
    isolation_result = check_cross_engagement_paths(args.command, eng_dir)
    result.errors.extend(isolation_result.errors)
    canonical_scope_path = (eng_dir / "scope" / "scope.yaml").resolve()
    requested_scope_path = (
        Path(args.scope).expanduser().resolve() if args.scope else canonical_scope_path
    )
    scope_path = canonical_scope_path

    if requested_scope_path != canonical_scope_path:
        result.add_error(
            "runtime execution must use the engagement's canonical scope.yaml; "
            "validate alternate scope files separately with validate-scope"
        )

    # 1. Bootstrap completeness
    bootstrap_result = bootstrap.check_bootstrap(str(eng_dir), auto_repair=False)
    result.errors.extend(bootstrap_result.errors)
    result.warnings.extend(bootstrap_result.warnings)
    result.infos.extend(bootstrap_result.infos)

    # 2. Scope validation
    scope_result = validate_scope(scope_path)
    result.errors.extend(scope_result.errors)
    result.warnings.extend(scope_result.warnings)

    authorization_result = check_scope_authorization(scope_result.scope_data, phase)
    result.errors.extend(authorization_result.errors)

    # 2b. Scope target enforcement
    research_primary = bool(
        args.target
        and isinstance(scope_result.scope_data, dict)
        and is_research_host(scope_result.scope_data, args.target)
    )
    target_result = check_scope_targets(
        scope_path,
        args.command,
        args.target,
        allow_research_primary=research_primary,
        scope_data=scope_result.scope_data if scope_result.scope_data is not None else None,
    )
    result.errors.extend(target_result.errors)
    result.warnings.extend(target_result.warnings)
    if research_primary:
        if phase is not Phase.TESTING:
            result.add_error("research_hosts may be explicit execution targets only during TESTING")
        else:
            result.add_info(
                f"authorized research endpoint: {normalize_target(args.target or '')} "
                "(not an assessment target)"
            )

    # 2c. Destructive-pattern hard block
    destructive_result = check_destructive_patterns(args.command)
    result.errors.extend(destructive_result.errors)

    # Review the same status capture the executor will use, without rewriting authorization input.
    proof_result = check_http_proof_flags(normalize_http_proof_flags(args.command))
    result.warnings.extend(proof_result.warnings)
    result.infos.extend(proof_result.infos)

    artifact_result = check_local_artifact_paths(args.command)
    result.infos.extend(artifact_result.infos)

    # 3. Session identity gate — resolve the hook-recorded session identity only.
    # args.session_id is a transport echo the model can read from
    # violin_status.skill.session_id, so a caller-supplied value must not satisfy
    # the binding gate on its own; only the runtime-recorded parent id or a
    # runtime-supplied trusted_session_id verified against parent/child lineage
    # is accepted.
    parent_session_id = state.resolve_session_id(eng_dir)
    lane_id = str(args.lane_id or state.DEFAULT_LANE).strip() or state.DEFAULT_LANE
    candidate_trusted = str(args.trusted_session_id or "").strip()
    if candidate_trusted:
        if candidate_trusted == parent_session_id or sessions.is_child_session(
            eng_dir, candidate_trusted
        ):
            session_id = candidate_trusted
        else:
            session_id = ""
            result.add_error(
                "session_id is not recognized for this engagement — invoke through the "
                "Hermes lifecycle with the authoritative parent or registered child session_id."
            )
    else:
        session_id = parent_session_id
    if not session_id and not candidate_trusted:
        result.add_error(
            "session_id is required for the skill receipt gate — no runtime session "
            "identity is recorded; invoke through the Hermes lifecycle so the hook "
            "records the authoritative session_id."
        )

    # 4. PTT active task (target-touching execution only)
    ptt_path = eng_dir / "state" / "ptt.md"
    parsed_tasks = ptt.parse_ptt(ptt_path)
    active_lanes = state.list_active_lanes(eng_dir)
    owned_active: set[str] | None = (
        {str(lane.get("task_id") or "") for lane in active_lanes if lane.get("task_id")}
        if active_lanes
        else None
    )
    if owned_active is not None:
        default_task = ptt.resolve_lane_task(eng_dir, state.DEFAULT_LANE, tasks=parsed_tasks)
        if default_task is not None:
            owned_active.add(default_task.id)
    ptt_validation = ptt.validate_ptt(parsed_tasks, owned_active_tasks=owned_active)
    if args.account_sync:
        result.errors.extend(ptt_validation.errors)
    result.warnings.extend(ptt_validation.warnings)
    active_task = None
    active_task_hyp_id = None
    if ptt_validation.active_task:
        active_task = ptt.resolve_lane_task(eng_dir, lane_id, tasks=parsed_tasks)
        if active_task is not None:
            result.infos.append(f"active PTT task: {active_task.id}")
        elif args.account_sync:
            result.add_error(
                f"no active PTT task could be resolved for lane {lane_id!r} "
                f"(PTT active task: {ptt_validation.active_task}); ensure the lane is "
                "registered and owns an active [~] task before executing target commands"
            )
        else:
            result.infos.append(f"active PTT task: {ptt_validation.active_task}")
        if active_task and not ptt.task_matches_phase(active_task, phase):
            task_phase_display = active_task.phase or "RECON (unspecified '## Phase:' header)"
            result.add_error(
                f"active PTT task {active_task.id} phase is '{task_phase_display}' (heading-derived from '## Phase:' section in state/ptt.md); "
                f"requested phase is '{phase.value}'. Next action: use violin_record_ptt to start a different task already under that phase, "
                "or create one with a new id, title, and phase before executing this command."
            )
        if active_task:
            bound = get_binding(eng_dir, active_task.id, session_id or None) or {}
            bound_hyp = str(bound.get("hypothesis_id") or "").strip().upper()
            if bound_hyp:
                active_task_hyp_id = bound_hyp if bound_hyp.startswith("H-") else f"H-{bound_hyp}"
        if active_task and session_id:
            binding_result = check_skill_binding(eng_dir, active_task.id, session_id, phase)
            result.errors.extend(binding_result.errors)
            result.warnings.extend(binding_result.warnings)
            result.infos.extend(binding_result.infos)
            result.hints.extend(binding_result.hints)

    semantic_lock = state.semantic_lock(eng_dir)
    if semantic_lock:
        result.add_hint(
            "semantic anti-stuck lock active: five evidence-poor reviews suggest the "
            "current technique is not yielding fresh evidence. To clear it: record a "
            "research attempt (violin_record_hypothesis ... research_attempted=true) "
            "whose next_technique differs from the current one, or pass non-empty new "
            "evidence_paths on your next violin_review_batch call. "
            "This is a hint — execution is still allowed."
        )

    # 5. History staleness (duplicate detection)
    pending = state.get_pending_sync(str(eng_dir), lane_id=lane_id) or {}
    pending_commands = {str(item.get("command") or "") for item in pending.get("commands") or []}
    try:
        h_errors, h_warnings, h_infos = history_mod.check_history_staleness(
            eng_dir, args.command, allow_pending_repeat=args.command in pending_commands
        )
        result.errors.extend(h_errors)
        result.warnings.extend(h_warnings)
        result.infos.extend(h_infos)
    except ValueError as exc:
        result.add_error(f"corrupt execution history: {exc}")

    # 6. Hypothesis freshness
    hyp_result = check_hypothesis_freshness(
        eng_dir,
        phase,
        args.command,
        args.target,
        hypothesis_id=args.hypothesis_id or active_task_hyp_id,
        match_command_target=not research_primary,
        is_burst=args.is_burst or bool(pending),
        task_id=active_task.id if active_task else None,
        scope_data=scope_result.scope_data if scope_result.scope_data is not None else None,
    )
    result.errors.extend(hyp_result.errors)
    result.warnings.extend(hyp_result.warnings)
    result.infos.extend(hyp_result.infos)
    result.hints.extend(hyp_result.hints)

    # 7-8. Target execution accounting.
    if args.account_sync:
        if state.has_reserved_sync_credit(eng_dir, lane_id=lane_id):
            result.add_error(
                "sync reservation still awaiting execution accounting; finish the burst or recover it with violin_exec_status"
            )
        sync_pending = state.get_pending_sync(str(eng_dir), lane_id=lane_id)
        if sync_pending:
            credit = state.sync_credit_remaining(str(eng_dir), phase.value, lane_id=lane_id)
            last_command = (sync_pending.get("commands") or [{}])[-1].get(
                "command", sync_pending.get("command", "prior command")
            )
            if credit == 0:
                result.add_error(
                    f"prior command's artifacts not synced: {last_command} "
                    f"(phase: {sync_pending.get('phase')}). Next: review the batch evidence and call "
                    "violin_review_batch with the active PTT task and a truthful note",
                    code="sync_required",
                )
            else:
                result.add_info(
                    f"bounded batch in progress after: {last_command} "
                    f"(phase: {sync_pending.get('phase')}); {credit} credit(s) remain"
                )

        credit = state.sync_credit_remaining(str(eng_dir), phase.value, lane_id=lane_id)
        credit_limit = int(
            (sync_pending or {}).get("credit_limit") or state.sync_credit_limit(phase.value)
        )
        result.infos.append(f"sync credit remaining: {credit}/{credit_limit}")
        if credit == 0:
            result.add_error(
                "sync-credit window exhausted; review the saved batch evidence, then call "
                "violin_review_batch (refreshes sync credit)",
                code="sync_required",
            )
    else:
        result.add_info("local analysis is recorded without target sync-credit accounting")

    # 9. Heartbeat gate
    if (
        args.account_sync
        and not suppresses_heartbeat(phase)
        and state.has_heartbeat_pending(str(eng_dir))
    ):
        reason = state.get_heartbeat_reason(str(eng_dir))
        detail = f": {reason}" if reason else ""
        result.add_error(
            f"heartbeat pending{detail} — review engagement state, then run violin_heartbeat_done. "
            "If this run has executed many commands (large context), compact/summarize your "
            "conversation now to stay under the provider prompt-token limit."
        )

    return result


__all__ = [
    "CheckCommandArgs",
    "CheckResult",
    "GuardResult",
    "HypothesisResult",
    "Phase",
    "ScopeResult",
    "_RECORD_AS_YOU_GO_GRACE",
    "accepted_action_aliases",
    "check_command",
    "check_cross_engagement_paths",
    "check_destructive_patterns",
    "check_http_proof_flags",
    "check_hypothesis_freshness",
    "check_local_artifact_paths",
    "check_scope_authorization",
    "check_skill_binding",
    "map_scope_actions",
    "validate_scope",
]
