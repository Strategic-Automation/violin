"""Hermes tool definitions, argument validators, and plugin discovery registry."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ValidationError

from . import handlers
from .core import schemas
from .core.skills.skill_view import set_skill_view_dispatcher
from .hooks import (
    _get_session_engagement,
    _on_session_finalize_hook,
    _on_session_reset_hook,
    _post_compaction_hook,
    _post_tool_call_hook,
    _pre_llm_call_hook,
    _pre_tool_call_hook,
    _subagent_start_hook,
    _subagent_stop_hook,
    _transform_tool_result_hook,
    set_in_delegated_child_resolver,
    set_plugin_state_store,
)


@dataclass(frozen=True)
class ToolDefinition:
    """Single source of truth for one registered Hermes tool."""

    name: str
    model: type[BaseModel]
    schema: dict[str, Any]
    handler: Callable[..., str]
    emoji: str


TOOL_DEFINITIONS = (
    ToolDefinition(
        "violin_record_ptt",
        schemas.RecordPttArgsModel,
        schemas.RECORD_PTT_SCHEMA,
        handlers.handle_record_ptt,
        "📝",
    ),
    ToolDefinition(
        "violin_record_hypothesis",
        schemas.RecordHypothesisArgsModel,
        schemas.RECORD_HYPOTHESIS_SCHEMA,
        handlers.handle_record_hypothesis,
        "🔎",
    ),
    ToolDefinition(
        "violin_record_board_log",
        schemas.RecordBoardLogArgsModel,
        schemas.RECORD_BOARD_LOG_SCHEMA,
        handlers.handle_record_board_log,
        "🗒️",
    ),
    ToolDefinition(
        "violin_record_dispositions",
        schemas.RecordDispositionsArgsModel,
        schemas.RECORD_DISPOSITIONS_SCHEMA,
        handlers.handle_record_dispositions,
        "📋",
    ),
    ToolDefinition(
        "violin_submit_finding",
        schemas.SubmitFindingArgsModel,
        schemas.SUBMIT_FINDING_SCHEMA,
        handlers.handle_submit_finding,
        "📌",
    ),
    ToolDefinition(
        "violin_exec", schemas.ExecArgsModel, schemas.EXEC_SCHEMA, handlers.handle_exec, "⚡"
    ),
    ToolDefinition(
        "violin_exec_status",
        schemas.ExecStatusArgsModel,
        schemas.EXEC_STATUS_SCHEMA,
        handlers.handle_exec_status,
        "i",
    ),
    ToolDefinition(
        "violin_exec_cancel",
        schemas.ExecCancelArgsModel,
        schemas.EXEC_CANCEL_SCHEMA,
        handlers.handle_exec_cancel,
        "x",
    ),
    ToolDefinition(
        "violin_review_batch",
        schemas.ReviewBatchArgsModel,
        schemas.REVIEW_BATCH_SCHEMA,
        handlers.handle_review_batch,
        "✅",
    ),
    ToolDefinition(
        "violin_rebind_pending_batch",
        schemas.RebindPendingBatchArgsModel,
        schemas.REBIND_PENDING_BATCH_SCHEMA,
        handlers.handle_rebind_pending_batch,
        "↔",
    ),
    ToolDefinition(
        "violin_heartbeat_done",
        schemas.HeartbeatDoneArgsModel,
        schemas.HEARTBEAT_DONE_SCHEMA,
        handlers.handle_heartbeat_done,
        "💓",
    ),
    ToolDefinition(
        "violin_exec_burst",
        schemas.ExecBurstArgsModel,
        schemas.EXEC_BURST_SCHEMA,
        handlers.handle_exec_burst,
        "🚀",
    ),
    ToolDefinition(
        "violin_target",
        schemas.TargetArgsModel,
        schemas.TARGET_SCHEMA,
        handlers.handle_target,
        "🎯",
    ),
    ToolDefinition(
        "violin_status",
        schemas.StatusArgsModel,
        schemas.STATUS_SCHEMA,
        handlers.handle_status,
        "📊",
    ),
    ToolDefinition(
        "violin_record_checkpoint",
        schemas.RecordCheckpointArgsModel,
        schemas.RECORD_CHECKPOINT_SCHEMA,
        handlers.handle_record_checkpoint,
        "💾",
    ),
    ToolDefinition(
        "violin_manage_deferred",
        schemas.ManageDeferredArgsModel,
        schemas.MANAGE_DEFERRED_SCHEMA,
        handlers.handle_manage_deferred,
        "⏳",
    ),
    ToolDefinition(
        "violin_worker_spawn",
        schemas.WorkerSpawnArgsModel,
        schemas.WORKER_SPAWN_SCHEMA,
        handlers.handle_worker_spawn,
        "🧵",
    ),
    ToolDefinition(
        "violin_worker_status",
        schemas.WorkerStatusArgsModel,
        schemas.WORKER_STATUS_SCHEMA,
        handlers.handle_worker_status,
        "📡",
    ),
    ToolDefinition(
        "violin_worker_steer",
        schemas.WorkerSteerArgsModel,
        schemas.WORKER_STEER_SCHEMA,
        handlers.handle_worker_steer,
        "🧭",
    ),
    ToolDefinition(
        "violin_worker_cancel",
        schemas.WorkerCancelArgsModel,
        schemas.WORKER_CANCEL_SCHEMA,
        handlers.handle_worker_cancel,
        "🛑",
    ),
    ToolDefinition(
        "violin_worker_collect",
        schemas.WorkerCollectArgsModel,
        schemas.WORKER_COLLECT_SCHEMA,
        handlers.handle_worker_collect,
        "📥",
    ),
)

REGISTERED_TOOLS = [definition.name for definition in TOOL_DEFINITIONS]


_MAX_VALIDATION_ERRORS = 10


def _validated_handler(definition: ToolDefinition) -> Callable[..., str]:
    """Validate the raw Hermes payload before entering a public handler."""

    def invoke(raw_args: Any = None, **kwargs: Any) -> str:
        try:
            validated = schemas.validate_args(definition.model, raw_args, strict=True)
            values = validated.model_dump(
                exclude_unset=definition.model is schemas.RecordHypothesisArgsModel
            )
        except ValidationError as exc:
            all_errs = exc.errors(include_input=False, include_url=False)
            errs = all_errs[:_MAX_VALIDATION_ERRORS]
            omitted = len(all_errs) - len(errs)
            summary = "; ".join(
                f"{'.'.join(str(p) for p in e.get('loc', ())) or 'args'}: {e.get('msg', 'invalid')}"
                for e in errs
            )
            if omitted:
                summary += f"; ... (+{omitted} more validation errors omitted)"
            payload: dict[str, Any] = {
                "status": "invalid_arguments",
                "guardrail_refusal": True,
                "error": summary,
                "errors": errs,
                # Name the accepted fields: a guessed key (`technique2`,
                # `eng_dirref`) otherwise costs a call to discover.
                "accepted_fields": sorted(definition.model.model_fields),
            }
            if omitted:
                payload["omitted_errors"] = omitted
            return json.dumps(payload, ensure_ascii=False, default=str)
        try:
            return definition.handler(values, **kwargs)
        except ValueError as exc:
            # Policy refusals (close-out gates, packaging rules, skill routing) are normal
            # tool outcomes, not crashes: answer with their message so the caller can fix
            # the call instead of the host rendering a failed tool invocation.
            return json.dumps(
                {
                    "status": "refused",
                    # A policy answer, not a failed call: Hermes renders a result
                    # with this flag neutrally and stops counting retries against it.
                    "guardrail_refusal": True,
                    "tool": definition.name,
                    "error": str(exc),
                },
                ensure_ascii=False,
            )

    invoke.__name__ = f"validated_{definition.handler.__name__}"
    return invoke


def register(ctx: Any) -> None:
    """Called once by the plugin loader during discovery."""
    handlers.set_subagent_lifecycle_resolver(lambda: getattr(ctx, "subagent_lifecycle", None))
    set_in_delegated_child_resolver(getattr(ctx, "in_delegated_child", None))
    set_plugin_state_store(getattr(ctx, "state", None))
    dispatch_tool = getattr(ctx, "dispatch_tool", None)
    if callable(dispatch_tool):
        set_skill_view_dispatcher(
            lambda skill, task_id=None: dispatch_tool(
                "skill_view",
                {"name": skill},
                task_id=None,
            )
        )
    register_session_env = getattr(ctx, "register_session_env", None)
    if callable(register_session_env):
        register_session_env(
            ["ENG_DIR"],
            lambda session_id: (
                {"ENG_DIR": hit} if (hit := _get_session_engagement(session_id)) else {}
            ),
        )
    register_system_prompt_section = getattr(ctx, "register_system_prompt_section", None)
    if callable(register_system_prompt_section):
        register_system_prompt_section(
            "violin_orchestration",
            (
                "Violin native parallel workflow: (1) complete exhaustive RECON in state/ptt.md "
                "(status='[ ]' for planned sweeps); (2) in VULN_RESEARCH, read recommended_lanes "
                "returned by violin_record_ptt / violin_review_batch and dispatch independent "
                "endpoint families, JS/schema review, and workflow probes in parallel batches of "
                "up to 4 via native delegate_task (no canary needed; each child auto-gets an "
                "isolated lane). A single happy-path request does not test an endpoint: cover "
                "(a) auth/creds — default or weak credentials (submit ANY successful weak/default "
                "login immediately as its own Critical finding, never treat it only as setup), "
                "JWT/token manipulation (alg=none, weak signing, claims), MFA/2FA bypass, and "
                "repeated rapid failed-login attempts checking for 429/lockout; (b) authz across "
                "unauth/low-priv/cross-user/admin on every HTTP method (GET/POST/PUT/PATCH/DELETE); "
                "(c) business logic — negative quantities/prices, client-controlled fees/totals, "
                "discount/promo abuse, and referral/reward reuse; (d) injection/content — "
                "SQLi/NoSQLi on filter/sort params, SSRF on URL/import/fetch routes, stored XSS on "
                "user-generated content (write probe + read back). (3) Use direct curl -isS and "
                "submit ONE standalone atomic violin_submit_finding per distinct endpoint, method, "
                "and root cause. (4) Before closing, confirm every demonstrated flaw (including "
                "weak/default creds used during setup) has its own receipt-backed finding."
            ),
            position="after_memory",
        )
    for definition in TOOL_DEFINITIONS:
        ctx.register_tool(
            name=definition.name,
            toolset="violin_guard",
            schema=definition.schema,
            handler=_validated_handler(definition),
            emoji=definition.emoji,
        )

    ctx.register_hook("pre_tool_call", _pre_tool_call_hook)
    ctx.register_hook("post_tool_call", _post_tool_call_hook)
    ctx.register_hook("transform_tool_result", _transform_tool_result_hook)
    ctx.register_hook("pre_llm_call", _pre_llm_call_hook)
    ctx.register_hook("on_session_reset", _on_session_reset_hook)
    ctx.register_hook("post_compaction", _post_compaction_hook)
    ctx.register_hook("on_session_finalize", _on_session_finalize_hook)
    ctx.register_hook("subagent_start", _subagent_start_hook)
    ctx.register_hook("subagent_stop", _subagent_stop_hook)


__all__ = [
    "REGISTERED_TOOLS",
    "TOOL_DEFINITIONS",
    "ToolDefinition",
    "_validated_handler",
    "register",
]
