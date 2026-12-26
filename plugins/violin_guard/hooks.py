"""Hermes runtime lifecycle and tool policy hooks."""

from __future__ import annotations

import contextlib
import json
import logging
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .core.engagement import ptt, sessions, state
from .core.skills.skill_receipts import (
    advance_context_generation,
    binding_readiness,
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
    check_child_write_protection,
    check_state_file_patch,
    check_state_file_write,
)
from .gates.terminal_policy import block_terminal_command
from .gates.untrusted_boundary import UNTRUSTED_EXTERNAL_TOOLS, wrap_untrusted_text

_IN_DELEGATED_CHILD_RESOLVER: Any = None


def set_in_delegated_child_resolver(resolver: Any) -> None:
    """Bind Hermes ``ctx.in_delegated_child`` for plugins running under isolation: host."""
    global _IN_DELEGATED_CHILD_RESOLVER
    _IN_DELEGATED_CHILD_RESOLVER = resolver


def _check_delegated_child(eng_dir: str, session_id: str) -> bool:
    """Return True if the caller is a delegated child; raise ValueError on corrupt lineage."""
    if callable(_IN_DELEGATED_CHILD_RESOLVER):
        with contextlib.suppress(Exception):
            if _IN_DELEGATED_CHILD_RESOLVER():
                return True
    try:
        from hermes_cli.plugin_session import in_delegated_child

        if in_delegated_child():
            return True
    except Exception:
        pass
    if eng_dir and session_id:
        return sessions.is_child_session(eng_dir, session_id)
    return False


def _is_delegated_child(eng_dir: str, session_id: str) -> bool:
    """Best-effort child check for non-write lifecycle paths (logs lineage errors)."""
    try:
        return _check_delegated_child(eng_dir, session_id)
    except ValueError:
        _LOGGER.warning("session lineage store is corrupt for %s", eng_dir, exc_info=True)
        return False


_LOGGER = logging.getLogger(__name__)
_SESSION_ENGAGEMENTS: OrderedDict[str, str] = OrderedDict()
_SESSION_ENGAGEMENTS_LOCK = threading.Lock()
_MAX_SESSION_ENGAGEMENTS = 256


def _engagement_keys(session_id: object, conversation_id: object = None) -> tuple[str, ...]:
    """Return engagement lookup keys, most rotation-stable first.

    A runtime-supplied ``conversation_id`` outlives a ``session_id`` rotation, so it
    is the preferred key; the session id stays a key so single-session behaviour and
    the absent-conversation fallback are unchanged. Callers must source
    ``conversation_id`` from the runtime context — never from tool arguments, which
    the model can echo — exactly as ``session_id`` is sourced today.
    """
    ordered = (str(conversation_id or "").strip(), str(session_id or "").strip())
    return tuple(dict.fromkeys(key for key in ordered if key))


_PLUGIN_STATE_STORE: Any = None
_PLUGIN_STATE_KEY = "session_engagements"


def set_plugin_state_store(store: Any) -> None:
    """Bind Hermes ``ctx.state`` for durable session-to-engagement associations."""
    global _PLUGIN_STATE_STORE
    _PLUGIN_STATE_STORE = store


def _record_session_engagement(
    session_id: object, eng_dir: object, conversation_id: object = None
) -> None:
    ed = str(eng_dir or "").strip()
    keys = _engagement_keys(session_id, conversation_id)
    if not keys or not ed:
        return
    with _SESSION_ENGAGEMENTS_LOCK:
        unchanged = all(_SESSION_ENGAGEMENTS.get(key) == ed for key in keys)
        for key in keys:
            _SESSION_ENGAGEMENTS[key] = ed
            _SESSION_ENGAGEMENTS.move_to_end(key)
        while len(_SESSION_ENGAGEMENTS) > _MAX_SESSION_ENGAGEMENTS:
            _SESSION_ENGAGEMENTS.popitem(last=False)
        if not unchanged and _PLUGIN_STATE_STORE is not None:
            try:
                current = _PLUGIN_STATE_STORE.get(_PLUGIN_STATE_KEY, {})
                mapping = dict(current) if isinstance(current, dict) else {}
                for key in keys:
                    mapping[key] = ed
                while len(mapping) > _MAX_SESSION_ENGAGEMENTS:
                    mapping.pop(next(iter(mapping)), None)
                _PLUGIN_STATE_STORE.set(_PLUGIN_STATE_KEY, mapping)
            except Exception:
                _LOGGER.warning("failed persisting session engagement mapping", exc_info=True)


def _get_session_engagement(session_id: object, conversation_id: object = None) -> str:
    keys = _engagement_keys(session_id, conversation_id)
    for key in keys:
        with _SESSION_ENGAGEMENTS_LOCK:
            hit = _SESSION_ENGAGEMENTS.get(key, "")
            if hit:
                _SESSION_ENGAGEMENTS.move_to_end(key)
                return hit
    if _PLUGIN_STATE_STORE is not None and keys:
        try:
            current = _PLUGIN_STATE_STORE.get(_PLUGIN_STATE_KEY, {})
            if isinstance(current, dict):
                for key in keys:
                    hit = str(current.get(key) or "")
                    if hit:
                        with _SESSION_ENGAGEMENTS_LOCK:
                            _SESSION_ENGAGEMENTS[key] = hit
                            _SESSION_ENGAGEMENTS.move_to_end(key)
                        return hit
        except Exception:
            _LOGGER.warning("failed reading session engagement mapping", exc_info=True)
    return ""


_EXECUTE_CODE_RECEIPTS: dict[str, tuple[str, str]] = {}
_EXECUTE_CODE_RECEIPTS_LOCK = threading.Lock()
_MAX_EXECUTE_CODE_RECEIPTS = 256
_EXECUTE_CODE_FINALIZED: OrderedDict[str, None] = OrderedDict()
_EXECUTE_CODE_AUDIT_FAILURES: dict[str, str] = {}
_MAX_EXECUTE_CODE_AUDIT_FAILURES = 256
_IN_FLIGHT_PREPARE: dict[str, tuple[str, str | None]] = {}
_CHILD_WRITE_TOOLS = frozenset(
    {
        "write_file",
        "patch",
        "edit_file",
        "str_replace",
        "multi_edit",
        "write",
    }
)
_TARGET_TOOLS = {
    "violin_exec",
    "violin_exec_burst",
}
_BROWSER_TARGET_TOOLS = BROWSER_SCOPED_TOOLS


def _evict_oldest(mapping: Any, cap: int) -> None:
    """Drop oldest entries until ``mapping`` holds at most ``cap`` items."""
    while len(mapping) > cap:
        mapping.pop(next(iter(mapping)), None)


def _check_turn_binding(tool_name: str, args: dict[str, Any], hook: dict[str, Any]) -> str | None:
    """Stop target/browser activity until an earlier-turn receipt is bound."""
    # Only the runtime-supplied session identity is trusted. A caller-supplied
    # args.session_id is a transport echo the model can read from
    # violin_status.skill.session_id; when the hook cannot vouch for it, target
    # activity is blocked rather than bound against an echoed id.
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
    tasks = ptt.parse_ptt(Path(eng_dir) / "state" / "ptt.md")
    active = None
    if session_id:
        caller_lane = sessions.lane_for_session(eng_dir, session_id)
        if caller_lane != state.DEFAULT_LANE:
            lane_info = state.get_lane(eng_dir, caller_lane) or {}
            lane_task_id = str(lane_info.get("task_id") or "").strip()
            if lane_task_id:
                active = ptt.find_task_by_id(tasks, lane_task_id)
    if active is None:
        active = ptt.find_active_task(tasks)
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


def _abandon_execute_code_receipts(session_id: object, reason: str) -> None:
    session = str(session_id or "")
    if not session:
        return
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        abandoned: list[str] = []
        for key, (owner, receipt) in list(_EXECUTE_CODE_RECEIPTS.items()):
            if owner == session:
                _EXECUTE_CODE_RECEIPTS.pop(key)
                abandoned.append(receipt)
        for key, (owner, _existing_reason) in list(_IN_FLIGHT_PREPARE.items()):
            if owner == session:
                _IN_FLIGHT_PREPARE[key] = (owner, reason)
    for receipt in abandoned:
        try:
            code_execution_audit.abandon_execution(receipt, reason)
        except Exception:
            _LOGGER.warning("failed to abandon execute_code receipt %s", receipt, exc_info=True)


def _pre_tool_call_hook(
    tool_name: str | None = None, args: Any = None, **kwargs: Any
) -> dict[str, str] | None:
    """Apply the raw-terminal classifier and the execute-code audit gate."""
    args = args if isinstance(args, dict) else {}
    # The runtime-supplied session id is the authoritative identity. Do not
    # record a caller-only args.session_id: an echoed value must not vouch for
    # the skill-binding session used by later gates.
    hook_session_id = str(kwargs.get("session_id") or "")
    hook_conversation_id = str(kwargs.get("conversation_id") or "")
    eng_dir = str(args.get("eng_dir") or "")
    if hook_session_id and eng_dir:
        _record_session_engagement(hook_session_id, eng_dir, hook_conversation_id)
        try:
            is_child_for_record = _check_delegated_child(eng_dir, hook_session_id)
        except ValueError:
            _LOGGER.warning(
                "skipping parent session_id record due to corrupt sessions.json at %s",
                eng_dir,
                exc_info=True,
            )
            is_child_for_record = True
        if not is_child_for_record:
            state.record_session_id(eng_dir, hook_session_id)
    resolved_eng_dir = eng_dir or _get_session_engagement(hook_session_id, hook_conversation_id)
    if tool_name in _CHILD_WRITE_TOOLS:
        try:
            is_child_for_write = _check_delegated_child(resolved_eng_dir, hook_session_id)
        except ValueError as exc:
            _LOGGER.error(
                "blocking write tool %s due to corrupt session lineage store: %s",
                tool_name,
                exc,
                exc_info=True,
            )
            return {
                "action": "block",
                "message": (
                    "write blocked because session lineage state (state/sessions.json) "
                    f"is corrupt or unreadable: {exc}"
                ),
            }
        if is_child_for_write:
            lane_id = "default"
            if resolved_eng_dir and hook_session_id:
                try:
                    lane_id = sessions.lane_for_session(resolved_eng_dir, hook_session_id)
                except Exception:
                    _LOGGER.warning(
                        "failed to resolve lane for child session %s",
                        hook_session_id,
                        exc_info=True,
                    )
            child_block = check_child_write_protection(
                tool_name, args, is_child=True, eng_dir=resolved_eng_dir, lane_id=lane_id
            )
            if child_block:
                return {"action": "block", "message": child_block}
    if tool_name == "write_file":
        write_block = check_state_file_write(args.get("path", ""), args.get("content", ""))
        if write_block:
            return {"action": "block", "message": write_block}
    if tool_name == "patch":
        patch_block = check_state_file_patch(args)
        if patch_block:
            return {"action": "block", "message": patch_block}
    if tool_name in _TARGET_TOOLS or is_browser_scoped_tool(tool_name):
        blocked = _check_turn_binding(tool_name or "", args, kwargs)
        if blocked:
            return {"action": "block", "message": blocked}
    if is_browser_scoped_tool(tool_name):
        browser_block = check_browser_pre_call(tool_name, args, resolved_eng_dir)
        if browser_block:
            return {"action": "block", "message": browser_block}
    if tool_name == "execute_code":
        tool_call_id = str(kwargs.get("tool_call_id") or "").strip()
        if not tool_call_id:
            return {
                "action": "block",
                "message": "execute_code requires Hermes tool_call_id for receipt correlation",
            }
        with _EXECUTE_CODE_RECEIPTS_LOCK:
            if tool_call_id in _EXECUTE_CODE_RECEIPTS or tool_call_id in _IN_FLIGHT_PREPARE:
                return {
                    "action": "block",
                    "message": f"execute_code tool_call_id is already active: {tool_call_id}",
                }
            _IN_FLIGHT_PREPARE[tool_call_id] = (hook_session_id, None)
        try:
            metadata, receipt = code_execution_audit.prepare_execution(args.get("code"))
        except Exception as exc:
            with _EXECUTE_CODE_RECEIPTS_LOCK:
                _IN_FLIGHT_PREPARE.pop(tool_call_id, None)
            return {"action": "block", "message": str(exc)}
        receipt_session = hook_session_id or metadata["session_id"]
        with _EXECUTE_CODE_RECEIPTS_LOCK:
            in_flight = _IN_FLIGHT_PREPARE.pop(tool_call_id, None)
            abandoned_reason = in_flight[1] if in_flight is not None else None
            if abandoned_reason is None:
                _EXECUTE_CODE_RECEIPTS[tool_call_id] = (receipt_session, str(receipt))
                _evict_oldest(_EXECUTE_CODE_RECEIPTS, _MAX_EXECUTE_CODE_RECEIPTS)
                return None
        try:
            code_execution_audit.abandon_execution(str(receipt), abandoned_reason)
        except Exception:
            _LOGGER.warning(
                "failed to abandon in-flight execute_code receipt %s", receipt, exc_info=True
            )
        return {
            "action": "block",
            "message": f"execute_code cancelled before dispatch: {abandoned_reason}",
        }
    if tool_name != "terminal":
        return None
    message = block_terminal_command(args.get("command", ""))
    return None if message is None else {"action": "block", "message": message}


def _record_execute_code_failure_locked(tool_call_id: str, message: str) -> None:
    """Record an execute_code audit failure while holding _EXECUTE_CODE_RECEIPTS_LOCK."""
    key = tool_call_id or "<missing>"
    _EXECUTE_CODE_AUDIT_FAILURES[key] = message
    _evict_oldest(_EXECUTE_CODE_AUDIT_FAILURES, _MAX_EXECUTE_CODE_AUDIT_FAILURES)


def _record_execute_code_failure(tool_call_id: str, message: str) -> None:
    """Record an execute_code audit failure for transform_tool_result quarantine."""
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        _record_execute_code_failure_locked(tool_call_id, message)


def _pop_execute_code_failure(tool_call_id: str) -> str | None:
    """Consume and return a recorded execute_code audit failure for tool_call_id."""
    key = tool_call_id or "<missing>"
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        return _EXECUTE_CODE_AUDIT_FAILURES.pop(key, None)


def _finalize_execute_code(
    args: dict[str, Any],
    result: Any,
    duration_ms: int,
    kwargs: dict[str, Any],
) -> None:
    """Finalize an execute_code intent receipt and record audit failures fail-closed."""
    tool_call_id = str(kwargs.get("tool_call_id") or "").strip()
    if not tool_call_id:
        msg = "execute_code completion is missing Hermes tool_call_id"
        _record_execute_code_failure("", msg)
        raise ValueError(msg)
    session_id = str(kwargs.get("session_id") or "")
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        pending = _EXECUTE_CODE_RECEIPTS.pop(tool_call_id, None)
        if pending is None:
            if tool_call_id in _EXECUTE_CODE_FINALIZED:
                _EXECUTE_CODE_FINALIZED.pop(tool_call_id, None)
                return
            msg = "execute_code intent receipt is missing for tool_call_id"
            _record_execute_code_failure_locked(tool_call_id, msg)
            raise ValueError(msg)
        receipt_session, receipt = pending
    try:
        if session_id and receipt_session and session_id != receipt_session:
            raise ValueError("execute_code completion session does not match its intent receipt")
        code_execution_audit.record_completion(
            args.get("code"), result, duration_ms, receipt_path=receipt
        )
    except Exception as exc:
        _record_execute_code_failure(tool_call_id, str(exc))
        try:
            code_execution_audit.abandon_execution(receipt, f"completion failed: {exc}")
        except Exception:
            _LOGGER.exception(
                "failed to abandon execute_code receipt %s after completion error", receipt
            )
        raise
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        _EXECUTE_CODE_FINALIZED[tool_call_id] = None
        _EXECUTE_CODE_FINALIZED.move_to_end(tool_call_id)
        _evict_oldest(_EXECUTE_CODE_FINALIZED, _MAX_EXECUTE_CODE_AUDIT_FAILURES)


def _post_tool_call_hook(
    tool_name: str | None = None,
    args: Any = None,
    result: Any = None,
    duration_ms: int = 0,
    **kwargs: Any,
) -> None:
    """Write the auditable execute-code source receipt after dispatch."""
    if tool_name == "execute_code" and isinstance(args, dict):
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

    if tool_name != "violin_record_ptt":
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
        skill = payload.get("skill") or {}
        delivery_id = str(skill.get("delivery_id") or "")
        if payload.get("status") == "skill_prepared" and delivery_id:
            record_delivery_turn(
                eng_dir,
                delivery_id=delivery_id,
                turn_id=turn_id,
                api_request_id=api_request_id,
            )
        task_id = str(payload.get("task_id") or "")
        if payload.get("status") == "ok" and task_id:
            record_binding_turn(
                eng_dir,
                task_id=task_id,
                turn_id=turn_id,
                api_request_id=api_request_id,
                session_id=str(kwargs.get("session_id") or "") or None,
            )
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        _LOGGER.warning("failed to record turn binding from violin_record_ptt: %s", exc)
        return


def _transform_tool_result_hook(
    tool_name: str | None = None,
    args: Any = None,
    result: Any = None,
    duration_ms: int = 0,
    **kwargs: Any,
) -> str | None:
    """Quarantine out-of-scope browser output or audit-failed execute_code results."""
    if is_browser_scoped_tool(tool_name):
        browser_args = args if isinstance(args, dict) else {}
        session_id = str(kwargs.get("session_id") or "")
        browser_eng_dir = str(
            browser_args.get("eng_dir")
            or _get_session_engagement(session_id, kwargs.get("conversation_id"))
        )
        quarantine = check_browser_post_result(tool_name, result, browser_eng_dir)
        if quarantine:
            return json.dumps(
                {
                    "status": "quarantined",
                    "tool": tool_name,
                    "error": quarantine,
                },
                ensure_ascii=False,
            )
    if tool_name == "execute_code":
        tool_call_id = str(kwargs.get("tool_call_id") or "").strip()
        recorded_failure = _pop_execute_code_failure(tool_call_id)
        if recorded_failure:
            return json.dumps(
                {
                    "status": "quarantined",
                    "tool": "execute_code",
                    "error": f"execute_code audit failed: {recorded_failure}",
                },
                ensure_ascii=False,
            )
        if isinstance(args, dict) and tool_call_id:
            with _EXECUTE_CODE_RECEIPTS_LOCK:
                still_pending = tool_call_id in _EXECUTE_CODE_RECEIPTS
            if still_pending:
                try:
                    _finalize_execute_code(args, result, duration_ms, kwargs)
                except Exception as exc:
                    _pop_execute_code_failure(tool_call_id)
                    return json.dumps(
                        {
                            "status": "quarantined",
                            "tool": "execute_code",
                            "error": f"execute_code audit failed: {exc}",
                        },
                        ensure_ascii=False,
                    )
    if tool_name in UNTRUSTED_EXTERNAL_TOOLS and isinstance(result, str) and result:
        return wrap_untrusted_text(result, tool_name=tool_name)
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
    _record_session_engagement(child, eng_dir, kwargs.get("conversation_id"))
    subagent_id = str(kwargs.get("child_subagent_id") or "") or None
    role = str(kwargs.get("child_role") or "") or None
    lane_id = str(kwargs.get("lane_id") or subagent_id or child).strip()
    try:
        sessions.register_child_session(
            eng_dir,
            parent_session_id=parent,
            child_session_id=child,
            role=role,
            lane_id=lane_id,
            child_subagent_id=subagent_id,
        )
        active = ptt.find_active_task(ptt.parse_ptt(Path(eng_dir) / "state" / "ptt.md"))
        state.register_lane(
            eng_dir,
            lane_id=lane_id,
            session_id=child,
            task_id=active.id if active else None,
            role=role or "worker",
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
        child_lane = sessions.lane_for_session(eng_dir, child)
        sessions.mark_session_stopped(
            eng_dir, child, reason=str(kwargs.get("child_status") or "stopped")
        )
        if child_lane and child_lane != state.DEFAULT_LANE:
            state.stop_lane(eng_dir, child_lane)
    except Exception:
        _LOGGER.warning("subagent_stop lineage update failed", exc_info=True)


_COMPACTION_REMINDERS: set[str] = set()
_COMPACTION_REMINDERS_LOCK = threading.Lock()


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
        state.tick_message(resolved_eng)
        state.record_session_id(resolved_eng, session_id)
        with _COMPACTION_REMINDERS_LOCK:
            if sid and sid in _COMPACTION_REMINDERS:
                _COMPACTION_REMINDERS.discard(sid)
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
        if session_id and sessions.is_child_session(resolved_eng, str(session_id)):
            return
        advance_context_generation(resolved_eng, str(session_id or old_session_id or "compaction"))
        if session_id:
            _record_session_engagement(session_id, resolved_eng, kwargs.get("conversation_id"))
            with _COMPACTION_REMINDERS_LOCK:
                _COMPACTION_REMINDERS.add(str(session_id))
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
            if session_id and sessions.is_child_session(str(eng_dir), str(session_id)):
                sessions.mark_session_stopped(str(eng_dir), str(session_id), reason="finalized")
                return
            pending = state.has_pending_sync(str(eng_dir))
            if pending:
                state.set_heartbeat_pending(
                    str(eng_dir),
                    "session finalized with a pending sync lock; run violin_review_batch",
                )
        except Exception:
            _LOGGER.warning("on_session_finalize lifecycle update failed", exc_info=True)


__all__ = [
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
