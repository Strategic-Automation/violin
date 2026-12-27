"""Hermes runtime lifecycle and tool policy hooks."""

from __future__ import annotations

import contextlib
import json
import logging
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from . import execute_code_tracker as _ec_tracker
from . import hook_session_state as _session_state
from .core.engagement import ptt, sessions, state, storage
from .core.skills.skill_receipts import (
    advance_context_generation,
    binding_readiness,
    pin_child_binding_snapshot,
    record_binding_turn,
    record_delivery_turn,
)
from .engine import code_execution_audit
from .gates.browser_scope import (
    BROWSER_SCOPED_TOOLS,
    check_browser_post_result,
    check_browser_pre_call,
    is_browser_scoped_tool,
)
from .gates.state_write_guard import (
    _PATH_ARG_KEYS,
    _WRITE_GUARD_TOOLS,
    CHILD_WRITE_TOOLS,
    _is_valid_lane_id,
    check_child_write_protection,
    check_orchestrator_state_write,
    check_state_file_patch,
    check_state_file_write,
)
from .gates.terminal_policy import block_terminal_command
from .gates.untrusted_boundary import (
    UNTRUSTED_EXTERNAL_TOOLS,
    wrap_untrusted_payload,
    wrap_untrusted_text,
)
from .gates.untrusted_boundary import is_enabled as is_untrusted_boundary_enabled

_LOGGER = logging.getLogger(__name__)

# Re-exported module-level state references preserved for existing test contracts.
_SESSION_ENGAGEMENTS = _session_state._SESSION_ENGAGEMENTS
_SESSION_ENGAGEMENTS_LOCK = _session_state._SESSION_ENGAGEMENTS_LOCK
_MAX_SESSION_ENGAGEMENTS = _session_state._MAX_SESSION_ENGAGEMENTS
_PLUGIN_STATE_STORE: Any = None
_IN_DELEGATED_CHILD_RESOLVER: Any = None
_engagement_keys = _session_state.engagement_keys


def set_in_delegated_child_resolver(resolver: Any) -> None:
    """Bind Hermes ``ctx.in_delegated_child`` for plugins running under isolation: host."""
    global _IN_DELEGATED_CHILD_RESOLVER
    _IN_DELEGATED_CHILD_RESOLVER = resolver
    _session_state.set_in_delegated_child_resolver(resolver)


def set_plugin_state_store(store: Any) -> None:
    """Bind Hermes ``ctx.state`` for durable session-to-engagement associations."""
    global _PLUGIN_STATE_STORE
    _PLUGIN_STATE_STORE = store
    _session_state.set_plugin_state_store(store)


def _check_delegated_child(eng_dir: str, session_id: str) -> bool:
    resolver = (
        _session_state._UNSET
        if _IN_DELEGATED_CHILD_RESOLVER is None
        else _IN_DELEGATED_CHILD_RESOLVER
    )
    return _session_state.check_delegated_child(eng_dir, session_id, child_resolver=resolver)


def _get_session_engagement(session_id: object, conversation_id: object = None) -> str:
    store = _session_state._UNSET if _PLUGIN_STATE_STORE is None else _PLUGIN_STATE_STORE
    return _session_state.get_session_engagement(session_id, conversation_id, state_store=store)


_EXECUTE_CODE_RECEIPTS = _ec_tracker._EXECUTE_CODE_RECEIPTS
_EXECUTE_CODE_RECEIPTS_LOCK = _ec_tracker._EXECUTE_CODE_RECEIPTS_LOCK
_MAX_EXECUTE_CODE_RECEIPTS = _ec_tracker._MAX_EXECUTE_CODE_RECEIPTS
_EXECUTE_CODE_FINALIZED = _ec_tracker._EXECUTE_CODE_FINALIZED
_EXECUTE_CODE_AUDIT_FAILURES = _ec_tracker._EXECUTE_CODE_AUDIT_FAILURES
_MAX_EXECUTE_CODE_AUDIT_FAILURES = _ec_tracker._MAX_EXECUTE_CODE_AUDIT_FAILURES
_IN_FLIGHT_PREPARE = _ec_tracker._IN_FLIGHT_PREPARE
_evict_oldest = _ec_tracker.evict_oldest
_abandon_execute_code_receipts = _ec_tracker.abandon_session_receipts
_record_execute_code_failure = _ec_tracker.record_failure
_pop_execute_code_failure = _ec_tracker.pop_failure
_finalize_execute_code = _ec_tracker.finalize_execution

_CHILD_WRITE_TOOLS = CHILD_WRITE_TOOLS
CHILD_ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "violin_status",
        "violin_target",
        "violin_exec",
        "violin_exec_burst",
        "violin_exec_status",
        "violin_exec_cancel",
        "violin_review_batch",
        "read_file",
        "search_files",
        "web_search",
        "web_extract",
    }
) | frozenset(CHILD_WRITE_TOOLS)
_DELEGATE_CONTROL_ACTIONS = frozenset({"list", "steer", "stop", "continue"})
_MAX_CONCURRENT_CHILDREN = 4
_TICKED_TURNS: OrderedDict[tuple[str, str], None] = OrderedDict()
_TICKED_TURNS_LOCK = threading.Lock()
_MAX_TICKED_TURNS = 512
_TARGET_TOOLS = {
    "violin_exec",
    "violin_exec_burst",
}
_BROWSER_TARGET_TOOLS = BROWSER_SCOPED_TOOLS


def _max_concurrent_children(eng_dir: str) -> int:
    """Return the effective child spawn cap (default 4, or tighter scope.yaml cap).

    Raises ``ValueError`` when ``delegation.max_concurrent_children`` is invalid
    (bool, non-int, or ``<= 0``).
    """
    cap = _MAX_CONCURRENT_CHILDREN
    if not eng_dir:
        return cap
    scope_path = Path(eng_dir) / "scope" / "scope.yaml"
    if not scope_path.is_file():
        return cap
    from .core.commands.targets import read_scope_yaml

    loaded, exc = read_scope_yaml(scope_path)
    if exc is not None or not isinstance(loaded, dict):
        return cap
    delegation = loaded.get("delegation")
    if isinstance(delegation, dict) and "max_concurrent_children" in delegation:
        raw = delegation.get("max_concurrent_children")
        if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
            raise ValueError(
                f"invalid delegation.max_concurrent_children in {scope_path}: {raw!r} "
                "(expected a positive integer)"
            )
        return min(cap, raw)
    return cap


def _claim_turn_tick(session_id: str, turn_id: str, *, require_turn_id: bool) -> bool:
    """Deduplicate message ticks strictly by ``(session_id, turn_id)``."""
    sid = session_id.strip()
    tid = turn_id.strip()
    if not tid:
        return not require_turn_id
    if not sid:
        return not require_turn_id
    key = (sid, tid)
    with _TICKED_TURNS_LOCK:
        if key in _TICKED_TURNS:
            _TICKED_TURNS.move_to_end(key)
            return False
        _TICKED_TURNS[key] = None
        while len(_TICKED_TURNS) > _MAX_TICKED_TURNS:
            _TICKED_TURNS.popitem(last=False)
    return True


def _release_turn_tick(session_id: str, turn_id: str) -> None:
    """Release a claimed turn tick when ``state.tick_message`` fails."""
    sid = session_id.strip()
    tid = turn_id.strip()
    if not sid or not tid:
        return
    with _TICKED_TURNS_LOCK:
        _TICKED_TURNS.pop((sid, tid), None)


def _tick_turn_once(eng_dir: str, session_id: str, turn_id: str, *, require_turn_id: bool) -> bool:
    """Increment the engagement message count once per turn, allowing retry on failure."""
    if not _claim_turn_tick(session_id, turn_id, require_turn_id=require_turn_id):
        return False
    try:
        state.tick_message(eng_dir)
    except Exception:
        _release_turn_tick(session_id, turn_id)
        raise
    return True


def _block(message: str) -> dict[str, str]:
    return {"action": "block", "message": message}


def _quarantine(tool: str, error: str) -> str:
    return json.dumps({"status": "quarantined", "tool": tool, "error": error}, ensure_ascii=False)


def _record_session_engagement(
    session_id: object, eng_dir: object, conversation_id: object = None
) -> None:
    store = _session_state._UNSET if _PLUGIN_STATE_STORE is None else _PLUGIN_STATE_STORE
    _session_state.record_session_engagement(
        session_id,
        eng_dir,
        conversation_id,
        max_entries=_MAX_SESSION_ENGAGEMENTS,
        state_store=store,
    )


def _resolve_active_task(
    eng_dir: str, session_id: str, caller_lane: str | None = None
) -> ptt.PttTask | None:
    """Resolve the active PTT task for a session's lane."""
    lane = (
        caller_lane
        if caller_lane is not None
        else (sessions.lane_for_session(eng_dir, session_id) if session_id else state.DEFAULT_LANE)
    )
    return ptt.resolve_lane_task(eng_dir, lane)


def _check_turn_binding(tool_name: str, args: dict[str, Any], hook: dict[str, Any]) -> str | None:
    """Stop target/browser activity until an earlier-turn receipt is bound."""
    hook_session = str(hook.get("session_id") or "")
    session_id = hook_session
    eng_dir = str(
        args.get("eng_dir")
        or _get_session_engagement(session_id, hook.get("conversation_id"))
        or ""
    )
    if not eng_dir:
        return (
            f"{tool_name} needs an engagement associated through violin_status or a Violin tool "
            "before browser or target activity is allowed"
        )
    active = _resolve_active_task(eng_dir, session_id)
    if not active:
        return "target activity requires exactly one active [~] PTT task"
    if not hook_session:
        return (
            "target activity blocked: the runtime session identity is unavailable; a "
            "caller-supplied session_id is not trusted — retry through the Hermes "
            "lifecycle so the runtime supplies the session id"
        )
    binding, reason = binding_readiness(eng_dir, task_id=active.id, session_id=session_id)
    if reason:
        return f"target activity blocked: {reason}; select and prepare a routed skill first"
    api_request_id = str(hook.get("api_request_id") or "")
    receipt_request_ids = {
        str(binding.get("bound_api_request_id") or ""),
        str(binding.get("delivered_api_request_id") or ""),
    }
    receipt_request_ids.discard("")
    same_model_call = bool(api_request_id and api_request_id in receipt_request_ids)
    if not receipt_request_ids:
        turn_id = str(hook.get("turn_id") or "")
        same_model_call = bool(
            turn_id
            and turn_id
            in {
                str(binding.get("bound_turn_id") or ""),
                str(binding.get("delivered_turn_id") or ""),
            }
        )
    if same_model_call:
        return (
            "target activity is blocked in the same model call as skill delivery/binding; "
            "process the tool result and retry in the next model continuation"
        )
    return None


def _pre_execute_code(
    args: dict[str, Any],
    hook_session_id: str,
    resolved_eng_dir: str,
    kwargs: dict[str, Any],
) -> dict[str, str] | None:
    tool_call_id = str(kwargs.get("tool_call_id") or "").strip()
    if not tool_call_id:
        return _block("execute_code requires Hermes tool_call_id for receipt correlation")
    busy_error = _ec_tracker.begin_prepare(tool_call_id, hook_session_id)
    if busy_error:
        return _block(busy_error)
    caller_lane = state.DEFAULT_LANE
    inferred_phase: str | None = None
    if hook_session_id and resolved_eng_dir:
        try:
            caller_lane = sessions.lane_for_session(resolved_eng_dir, hook_session_id)
        except ValueError as exc:
            _ec_tracker.cancel_prepare(tool_call_id)
            return _block(
                f"execute_code blocked because session lineage state is corrupt or unreadable: {exc}"
            )
    if resolved_eng_dir and (Path(resolved_eng_dir) / "state" / "ptt.md").exists():
        try:
            active_task = _resolve_active_task(resolved_eng_dir, hook_session_id, caller_lane)
            inferred_phase = str(active_task.phase or "").strip() or None if active_task else None
        except Exception:
            _LOGGER.warning(
                "failed to infer active PTT phase for execute_code in %s",
                resolved_eng_dir,
                exc_info=True,
            )
    try:
        metadata, receipt = code_execution_audit.prepare_execution(
            args.get("code"),
            trusted_session_id=hook_session_id or None,
            lane_id=caller_lane,
            pre_commit_check=lambda meta, _cls: _check_turn_binding(
                "execute_code", {"eng_dir": meta["eng_dir"]}, kwargs
            ),
            inferred_eng_dir=resolved_eng_dir or None,
            inferred_phase=inferred_phase,
            inferred_session_id=hook_session_id or None,
        )
    except Exception as exc:
        _ec_tracker.cancel_prepare(tool_call_id)
        return _block(str(exc))
    receipt_session = hook_session_id or metadata["session_id"]
    cancelled_msg = _ec_tracker.finish_prepare(
        tool_call_id,
        receipt_session,
        str(receipt),
        max_receipts=_MAX_EXECUTE_CODE_RECEIPTS,
    )
    return _block(cancelled_msg) if cancelled_msg else None


def _same_dir(left: str, right: str) -> bool:
    try:
        return Path(left).resolve() == Path(right).resolve()
    except (OSError, RuntimeError, ValueError):
        return False


def _pre_tool_call_hook(
    tool_name: str | None = None, args: Any = None, **kwargs: Any
) -> dict[str, str] | None:
    """Apply the raw-terminal classifier, child-write guard, and execute-code audit gate."""
    args = args if isinstance(args, dict) else {}
    hook_session_id = str(kwargs.get("session_id") or "")
    hook_conversation_id = str(kwargs.get("conversation_id") or "")
    raw_arg_eng_dir = args.get("eng_dir")
    arg_eng_dir = str(raw_arg_eng_dir).strip() if raw_arg_eng_dir is not None else ""
    bound_eng_dir = _get_session_engagement(hook_session_id, hook_conversation_id)
    resolved_eng_dir = bound_eng_dir or arg_eng_dir
    is_child_caller: bool | None = None
    is_child_error: ValueError | None = None
    if tool_name is not None:
        try:
            is_child_caller = _check_delegated_child(resolved_eng_dir, hook_session_id)
        except ValueError as exc:
            is_child_error = exc
    is_violin_tool = bool(tool_name and tool_name.startswith("violin_"))
    if hook_session_id and is_violin_tool and is_child_error is None and not is_child_caller:
        if not bound_eng_dir and arg_eng_dir:
            _record_session_engagement(hook_session_id, arg_eng_dir, hook_conversation_id)
            state.record_session_id(arg_eng_dir, hook_session_id)
        elif bound_eng_dir:
            state.record_session_id(bound_eng_dir, hook_session_id)
    if (
        is_child_caller is True
        and bound_eng_dir
        and arg_eng_dir
        and not _same_dir(bound_eng_dir, arg_eng_dir)
    ):
        return _block(
            f"delegated child caller cannot override bound engagement directory "
            f"({bound_eng_dir!r} != {arg_eng_dir!r})"
        )
    if (
        is_child_error is not None
        and tool_name is not None
        and tool_name not in CHILD_ALLOWED_TOOLS
    ):
        _LOGGER.error(
            "blocking tool %s due to corrupt session lineage store: %s",
            tool_name,
            is_child_error,
            exc_info=True,
        )
        return _block(
            f"tool {tool_name!r} blocked because session lineage state (state/sessions.json) "
            f"is corrupt or unreadable: {is_child_error}"
        )
    if is_child_caller is True and tool_name is not None and tool_name not in CHILD_ALLOWED_TOOLS:
        return _block(
            f"delegated child tool {tool_name!r} is not allowed; permitted tools: "
            + ", ".join(sorted(CHILD_ALLOWED_TOOLS))
        )
    if tool_name == "delegate_task":
        if is_child_error is not None:
            _LOGGER.error(
                "blocking delegate_task due to corrupt session lineage store: %s",
                is_child_error,
                exc_info=True,
            )
            return _block(
                "delegate_task blocked because session lineage state (state/sessions.json) "
                f"is corrupt or unreadable: {is_child_error}"
            )
        action = str(args.get("action") or "").strip().lower()
        if action in _DELEGATE_CONTROL_ACTIONS:
            spawn_keys = [
                key
                for key in ("tasks", "goal", "context")
                if (
                    args.get(key) is not None if key == "tasks" else args.get(key) not in (None, "")
                )
            ]
            if spawn_keys:
                return _block(
                    f"delegate_task control action {action!r} cannot include spawn arguments "
                    f"({', '.join(spawn_keys)})"
                )
            return None
        tasks_arg = args.get("tasks")
        if tasks_arg is not None and not isinstance(tasks_arg, list):
            return _block(
                "delegate_task blocked: 'tasks' must be a list when provided "
                f"(got {type(tasks_arg).__name__})"
            )
        spawn_count = len(tasks_arg) if isinstance(tasks_arg, list) and tasks_arg else 1
        try:
            cap = _max_concurrent_children(resolved_eng_dir)
        except Exception as exc:
            return _block(f"delegate_task blocked due to invalid delegation concurrency cap: {exc}")
        active_count = 0
        if resolved_eng_dir:
            try:
                active_count = len(
                    sessions.list_active_children(resolved_eng_dir, parent_session_id=None)
                )
            except ValueError as exc:
                return _block(
                    "delegate_task blocked because session lineage state (state/sessions.json) "
                    f"is corrupt or unreadable: {exc}"
                )
        if active_count + spawn_count > cap:
            return _block(
                f"delegated child concurrency cap reached ({active_count}/{cap} active, "
                f"requested +{spawn_count}); wait for a lane to finish or use action in "
                "list/steer/stop/continue"
            )
        return None
    is_child_for_write = bool(is_child_caller)
    if tool_name in _WRITE_GUARD_TOOLS:
        if is_child_error is not None:
            _LOGGER.error(
                "blocking write tool %s due to corrupt session lineage store: %s",
                tool_name,
                is_child_error,
                exc_info=True,
            )
            return _block(
                "write blocked because session lineage state (state/sessions.json) "
                f"is corrupt or unreadable: {is_child_error}"
            )
        if is_child_for_write:
            lane_id = state.DEFAULT_LANE
            if resolved_eng_dir and hook_session_id:
                try:
                    lane_id = sessions.lane_for_session(resolved_eng_dir, hook_session_id)
                except Exception as exc:
                    _LOGGER.error(
                        "blocking child write %s: failed to resolve lane for %s",
                        tool_name,
                        hook_session_id,
                        exc_info=True,
                    )
                    return _block(
                        "delegated child write blocked because lane lineage could not be "
                        f"resolved fail-closed: {exc}"
                    )
            lane_phase = ""
            if resolved_eng_dir and lane_id != state.DEFAULT_LANE:
                try:
                    lane_phase = sessions.lane_phase_for_session(resolved_eng_dir, hook_session_id)
                    if not lane_phase:
                        active_task = _resolve_active_task(
                            resolved_eng_dir, hook_session_id, lane_id
                        )
                        lane_phase = str(active_task.phase or "").strip() if active_task else ""
                except Exception:
                    _LOGGER.warning(
                        "failed to resolve lane phase for child write in %s (lane=%s)",
                        resolved_eng_dir,
                        lane_id,
                        exc_info=True,
                    )
                    lane_phase = ""
            child_block = check_child_write_protection(
                tool_name,
                args,
                is_child=True,
                eng_dir=resolved_eng_dir,
                lane_id=lane_id,
                lane_phase=lane_phase,
            )
            if child_block:
                return _block(child_block)
    if tool_name in {"write_file", "create_file"}:
        if "path" in args or not any(key in args for key in _PATH_ARG_KEYS):
            write_block = check_state_file_write(args.get("path", ""), args.get("content", ""))
            if write_block:
                return _block(write_block)
        for path_key in _PATH_ARG_KEYS:
            if path_key == "path" or path_key not in args:
                continue
            write_block = check_state_file_write(args.get(path_key), args.get("content", ""))
            if write_block:
                return _block(write_block)
    if tool_name == "patch":
        patch_block = check_state_file_patch(args)
        if patch_block:
            return _block(patch_block)
    if tool_name in _WRITE_GUARD_TOOLS and not is_child_for_write:
        current_phase = ""
        if resolved_eng_dir:
            try:
                active_task = _resolve_active_task(
                    resolved_eng_dir, hook_session_id, state.DEFAULT_LANE
                )
                current_phase = str(active_task.phase or "").strip() if active_task else ""
            except Exception:
                _LOGGER.warning(
                    "failed to resolve active phase for orchestrator write in %s",
                    resolved_eng_dir,
                    exc_info=True,
                )
                current_phase = ""
            if not current_phase:
                try:
                    checkpoint = storage.read_json(
                        Path(resolved_eng_dir) / "state" / "checkpoint.json"
                    )
                    current_phase = str(checkpoint.get("phase_current") or "").strip()
                except Exception:
                    _LOGGER.warning(
                        "failed to resolve checkpoint phase for orchestrator write in %s",
                        resolved_eng_dir,
                        exc_info=True,
                    )
                    current_phase = ""
        orchestrator_block = check_orchestrator_state_write(
            tool_name,
            args,
            eng_dir=resolved_eng_dir,
            current_phase=current_phase,
        )
        if orchestrator_block:
            return _block(orchestrator_block)
    if tool_name in _TARGET_TOOLS or is_browser_scoped_tool(tool_name):
        blocked = _check_turn_binding(tool_name or "", args, kwargs)
        if blocked:
            return _block(blocked)
    if is_browser_scoped_tool(tool_name):
        browser_block = check_browser_pre_call(tool_name, args, resolved_eng_dir)
        if browser_block:
            return _block(browser_block)
    if tool_name == "execute_code":
        return _pre_execute_code(args, hook_session_id, resolved_eng_dir, kwargs)
    if tool_name != "terminal":
        return None
    message = block_terminal_command(args.get("command", ""))
    return None if message is None else _block(message)


def _post_tool_call_hook(
    tool_name: str | None = None,
    args: Any = None,
    result: Any = None,
    duration_ms: int = 0,
    **kwargs: Any,
) -> None:
    """Write the auditable execute-code source receipt after dispatch."""
    if tool_name == "execute_code":
        _finalize_execute_code(args, result, duration_ms, kwargs)
    if tool_name in {"web_search", "web_extract"}:
        session_id = str(kwargs.get("session_id") or "")
        eng_dir = _get_session_engagement(session_id, kwargs.get("conversation_id"))
        if eng_dir:
            try:
                state.record_research_attempt(eng_dir, tool_name, not bool(result is None))
            except Exception:
                _LOGGER.warning(
                    "failed to record research attempt for %s", tool_name, exc_info=True
                )

    tick_session_id = str(kwargs.get("session_id") or "")
    tick_turn_id = str(kwargs.get("turn_id") or "")
    if tick_session_id and tick_turn_id:
        tick_eng = str(
            (args.get("eng_dir") if isinstance(args, dict) else "")
            or _get_session_engagement(tick_session_id, kwargs.get("conversation_id"))
            or ""
        ).strip()
        if tick_eng:
            try:
                if not _check_delegated_child(tick_eng, tick_session_id):
                    _tick_turn_once(tick_eng, tick_session_id, tick_turn_id, require_turn_id=True)
            except Exception:
                _LOGGER.warning("post_tool_call turn tick failed", exc_info=True)

    if tool_name not in {"violin_record_ptt", "violin_review_batch"}:
        return
    args = args if isinstance(args, dict) else {}
    eng_dir = str(args.get("eng_dir") or "")
    turn_id = str(kwargs.get("turn_id") or "")
    api_request_id = str(kwargs.get("api_request_id") or "")
    if not eng_dir or (not turn_id and not api_request_id):
        return
    try:
        payload = json.loads(result) if isinstance(result, str) else result
        if not isinstance(payload, dict):
            return
        status = payload.get("status")
        skill = payload.get("skill") or {}
        delivery_id = str(skill.get("delivery_id") or "") if isinstance(skill, dict) else ""
        if status in {"ok", "skill_prepared"} and delivery_id:
            record_delivery_turn(
                eng_dir,
                delivery_id=delivery_id,
                turn_id=turn_id,
                api_request_id=api_request_id,
            )
        task_id = str(payload.get("task_id") or "")
        if status == "ok" and task_id:
            record_binding_turn(
                eng_dir,
                task_id=task_id,
                turn_id=turn_id,
                api_request_id=api_request_id,
                session_id=str(kwargs.get("session_id") or "") or None,
            )
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        _LOGGER.warning("failed to record turn binding from %s: %s", tool_name, exc)
        return


def _frame_untrusted_tool_result(
    tool_name: str, result: Any, *, browser_payload: bool = False
) -> str | None:
    """Frame string, dict, or list tool outputs while preserving valid JSON."""
    if isinstance(result, (dict, list)):
        return json.dumps(
            wrap_untrusted_payload(result, tool_name=tool_name, browser_payload=browser_payload),
            ensure_ascii=False,
        )
    if isinstance(result, str) and result:
        stripped = result.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(result)
            except (json.JSONDecodeError, ValueError):
                return wrap_untrusted_text(result, tool_name=tool_name)
            if isinstance(parsed, (dict, list)):
                return json.dumps(
                    wrap_untrusted_payload(
                        parsed, tool_name=tool_name, browser_payload=browser_payload
                    ),
                    ensure_ascii=False,
                )
        return wrap_untrusted_text(result, tool_name=tool_name)
    return None


def _transform_tool_result_hook(
    tool_name: str | None = None,
    args: Any = None,
    result: Any = None,
    duration_ms: int = 0,
    **kwargs: Any,
) -> str | None:
    """Quarantine out-of-scope browser output or audit-failed execute_code results."""
    browser_tool = is_browser_scoped_tool(tool_name)
    if browser_tool:
        browser_args = args if isinstance(args, dict) else {}
        session_id = str(kwargs.get("session_id") or "")
        browser_eng_dir = str(
            browser_args.get("eng_dir")
            or _get_session_engagement(session_id, kwargs.get("conversation_id"))
        )
        quarantine = check_browser_post_result(tool_name, result, browser_eng_dir)
        if quarantine:
            return _quarantine(str(tool_name), quarantine)
    if tool_name == "execute_code":
        tool_call_id = str(kwargs.get("tool_call_id") or "").strip()
        recorded_failure = _pop_execute_code_failure(tool_call_id)
        if recorded_failure:
            return _quarantine("execute_code", f"execute_code audit failed: {recorded_failure}")
        if tool_call_id and _ec_tracker.is_pending(tool_call_id):
            try:
                _finalize_execute_code(args, result, duration_ms, kwargs)
            except Exception as exc:
                _pop_execute_code_failure(tool_call_id)
                return _quarantine("execute_code", f"execute_code audit failed: {exc}")
    if not is_untrusted_boundary_enabled():
        return None
    if browser_tool and tool_name:
        return _frame_untrusted_tool_result(tool_name, result, browser_payload=True)
    if tool_name in UNTRUSTED_EXTERNAL_TOOLS:
        return _frame_untrusted_tool_result(tool_name, result)
    return None


def _subagent_start_hook(
    parent_session_id: Any = None,
    child_session_id: Any = None,
    **kwargs: Any,
) -> None:
    """Associate a delegated child session with its parent engagement and lineage."""
    parent = str(parent_session_id or "").strip()
    child = str(child_session_id or "").strip()
    if not parent or not child:
        _LOGGER.warning(
            "subagent_start missing session id (parent=%r, child=%r); lineage skipped",
            parent,
            child,
        )
        return
    eng_dir = str(kwargs.get("eng_dir") or "") or _get_session_engagement(
        parent, kwargs.get("conversation_id")
    )
    if not eng_dir:
        _LOGGER.warning(
            "subagent_start could not resolve eng_dir for parent=%r child=%r; lineage skipped",
            parent,
            child,
        )
        return
    subagent_id = str(kwargs.get("child_subagent_id") or "") or None
    role = str(kwargs.get("child_role") or "") or None
    raw_lane_arg = kwargs.get("lane_id") if "lane_id" in kwargs else None
    candidate_lane = raw_lane_arg if raw_lane_arg is not None else (subagent_id or child)
    lane_id = _is_valid_lane_id(candidate_lane)
    if lane_id is None:
        _LOGGER.warning(
            "subagent_start rejected invalid lane_id=%r for parent=%r child=%r",
            candidate_lane,
            parent,
            child,
        )
        return
    try:
        with state.workflow_lock(eng_dir):
            active_children = sessions.list_active_children(eng_dir, parent_session_id=None)
            already_active = any(
                str(entry.get("session_id") or "") == child for entry in active_children
            )
            if not already_active:
                cap = _max_concurrent_children(eng_dir)
                if len(active_children) >= cap:
                    _LOGGER.warning(
                        "subagent_start rejected child=%r: concurrency cap reached (%d/%d)",
                        child,
                        len(active_children),
                        cap,
                    )
                    return
            active = ptt.resolve_lane_task(eng_dir, state.DEFAULT_LANE)
            lane_phase = str(active.phase or "").strip() or None if active else None
            prior_lane = state.get_lane(eng_dir, lane_id)
            registered_new_lane = prior_lane is None or prior_lane.get("status") != "active"
            state.register_lane(
                eng_dir,
                lane_id=lane_id,
                session_id=child,
                task_id=active.id if active else None,
                role=role or "worker",
            )
            try:
                sessions.register_child_session(
                    eng_dir,
                    parent_session_id=parent,
                    child_session_id=child,
                    role=role,
                    lane_id=lane_id,
                    lane_phase=lane_phase,
                    child_subagent_id=subagent_id,
                )
            except Exception:
                if registered_new_lane:
                    with contextlib.suppress(Exception):
                        state.stop_lane(eng_dir, lane_id)
                raise
            _record_session_engagement(child, eng_dir, kwargs.get("conversation_id"))
            if active is not None:
                pin_child_binding_snapshot(
                    eng_dir,
                    parent_session_id=parent,
                    child_session_id=child,
                    task_id=active.id,
                )
    except Exception:
        _LOGGER.warning("subagent_start lineage registration failed", exc_info=True)


def _subagent_stop_hook(
    parent_session_id: Any = None,
    child_session_id: Any = None,
    **kwargs: Any,
) -> None:
    """Mark a delegated child terminal under lock without crashing on missing lineage."""
    child = str(child_session_id or "").strip()
    parent = str(parent_session_id or "").strip()
    if not child:
        return
    _abandon_execute_code_receipts(child, "subagent stopped before tool completion")
    eng_dir = (
        str(kwargs.get("eng_dir") or "")
        or _get_session_engagement(child, kwargs.get("conversation_id"))
        or _get_session_engagement(parent, kwargs.get("conversation_id"))
    )
    if not eng_dir:
        return
    try:
        with state.workflow_lock(eng_dir):
            child_lane = sessions.lane_for_session(eng_dir, child)
            sessions.mark_session_stopped(
                eng_dir, child, reason=str(kwargs.get("child_status") or "stopped")
            )
            if (
                child_lane
                and child_lane != state.DEFAULT_LANE
                and state.get_lane(eng_dir, child_lane) is not None
            ):
                state.stop_lane(eng_dir, child_lane)
    except Exception:
        _LOGGER.warning("subagent_stop lineage update failed", exc_info=True)


def _pre_llm_call_hook(
    session_id: Any = None, eng_dir: Any = None, **kwargs: Any
) -> dict[str, str] | None:
    """Lifecycle heartbeat: resolve eng_dir from session state, tick messages, surface reminders."""
    resolved_eng = str(
        eng_dir
        or _get_session_engagement(
            session_id, kwargs.get("conversation_id") or kwargs.get("parent_session_id")
        )
        or ""
    ).strip()
    if not resolved_eng:
        return None
    reminders: list[str] = []
    try:
        sid = str(session_id or "")
        is_child = _check_delegated_child(resolved_eng, sid)
        if session_id:
            _record_session_engagement(session_id, resolved_eng, kwargs.get("conversation_id"))
        if is_child:
            return None
        _tick_turn_once(
            resolved_eng,
            sid,
            str(kwargs.get("turn_id") or ""),
            require_turn_id=False,
        )
        state.record_session_id(resolved_eng, session_id)
        if _session_state.pop_compaction_reminder(sid):
            reminders.append(
                "Context compaction occurred: re-read state/checkpoint.json, state/ptt.md, "
                "and call violin_status before target execution."
            )
        pending = state.get_pending_sync(resolved_eng)
        if pending:
            reminders.append(
                f"Pending sync batch {pending.get('batch_id')} awaits violin_review_batch."
            )
        if state.has_heartbeat_pending(resolved_eng):
            reminders.append(
                "Heartbeat pending: call violin_status, review any pending batch, then call violin_heartbeat_done."
            )
    except Exception:
        _LOGGER.warning("pre_llm_call lifecycle update failed", exc_info=True)
    if reminders:
        return {"context": " ".join(reminders)}
    return None


def _post_compaction_hook(
    session_id: Any = None, old_session_id: Any = None, eng_dir: Any = None, **kwargs: Any
) -> None:
    """Hook: context compaction (auto or /compress) — advance generation and queue reminder."""
    _abandon_execute_code_receipts(old_session_id or session_id, "context compacted")
    resolved_eng = str(
        eng_dir
        or _get_session_engagement(session_id, kwargs.get("conversation_id"))
        or _get_session_engagement(old_session_id, kwargs.get("conversation_id"))
        or ""
    ).strip()
    if not resolved_eng:
        return
    try:
        if (old_session_id and _check_delegated_child(resolved_eng, str(old_session_id))) or (
            session_id and _check_delegated_child(resolved_eng, str(session_id))
        ):
            return
        advance_context_generation(resolved_eng, str(session_id or old_session_id or "compaction"))
        if session_id:
            _record_session_engagement(session_id, resolved_eng, kwargs.get("conversation_id"))
            _session_state.add_compaction_reminder(str(session_id))
    except Exception:
        _LOGGER.warning("post_compaction lifecycle update failed", exc_info=True)


def _on_session_reset_hook(session_id: Any = None, eng_dir: Any = None, **kwargs: Any) -> None:
    """Hook: session reset (/new, /reset, session key rotation; compaction uses post_compaction)."""
    old_session_id = kwargs.get("old_session_id")
    for candidate in dict.fromkeys(
        sid for sid in (str(old_session_id or "").strip(), str(session_id or "").strip()) if sid
    ):
        _abandon_execute_code_receipts(candidate, "session reset before tool completion")
    conv_id = kwargs.get("conversation_id")
    eng_dir = (
        eng_dir
        or _get_session_engagement(session_id, conv_id)
        or _get_session_engagement(old_session_id, conv_id)
    )
    if eng_dir:
        try:
            target_sid = str(session_id or old_session_id or "").strip()
            if (old_session_id and _check_delegated_child(str(eng_dir), str(old_session_id))) or (
                session_id and _check_delegated_child(str(eng_dir), str(session_id))
            ):
                return
            state.tick_message(str(eng_dir))
            advance_context_generation(str(eng_dir), target_sid or "reset")
            if session_id:
                _record_session_engagement(session_id, eng_dir, conv_id)
        except Exception:
            _LOGGER.warning("on_session_reset lifecycle update failed", exc_info=True)


def _on_session_finalize_hook(session_id: Any = None, eng_dir: Any = None, **kwargs: Any) -> None:
    """Hook: session finalize."""
    _abandon_execute_code_receipts(session_id, "session finalized before tool completion")
    eng_dir = eng_dir or _get_session_engagement(session_id, kwargs.get("conversation_id"))
    if eng_dir:
        try:
            eng_str = str(eng_dir)
            if session_id and _check_delegated_child(eng_str, str(session_id)):
                with state.workflow_lock(eng_str):
                    child_sid = str(session_id)
                    child_lane = sessions.lane_for_session(eng_str, child_sid)
                    sessions.mark_session_stopped(eng_str, child_sid, reason="finalized")
                    if (
                        child_lane
                        and child_lane != state.DEFAULT_LANE
                        and state.get_lane(eng_str, child_lane) is not None
                    ):
                        state.stop_lane(eng_str, child_lane)
                return
            pending = state.has_pending_sync(eng_str)
            if pending:
                state.set_heartbeat_pending(
                    eng_str,
                    "session finalized with a pending sync lock; run violin_review_batch",
                )
        except Exception:
            _LOGGER.warning("on_session_finalize lifecycle update failed", exc_info=True)


__all__ = [
    "CHILD_ALLOWED_TOOLS",
    "_DELEGATE_CONTROL_ACTIONS",
    "_on_session_finalize_hook",
    "_on_session_reset_hook",
    "_post_compaction_hook",
    "_post_tool_call_hook",
    "_pre_llm_call_hook",
    "_pre_tool_call_hook",
    "_subagent_start_hook",
    "_subagent_stop_hook",
    "_transform_tool_result_hook",
    "set_in_delegated_child_resolver",
]
