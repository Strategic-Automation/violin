"""In-flight ``execute_code`` receipt correlation, eviction, and quarantine tracking."""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from typing import Any

from .engine import code_execution_audit

_LOGGER = logging.getLogger(__name__)

_EXECUTE_CODE_RECEIPTS: dict[str, tuple[str, str]] = {}
_EXECUTE_CODE_RECEIPTS_LOCK = threading.Lock()
_MAX_EXECUTE_CODE_RECEIPTS = 256
_EXECUTE_CODE_FINALIZED: OrderedDict[str, None] = OrderedDict()
_EXECUTE_CODE_AUDIT_FAILURES: dict[str, str] = {}
_MAX_EXECUTE_CODE_AUDIT_FAILURES = 256
_IN_FLIGHT_PREPARE: dict[str, tuple[str, str | None]] = {}


def evict_oldest(mapping: Any, cap: int) -> list[Any]:
    """Drop oldest entries until ``mapping`` holds at most ``cap`` items, returning values."""
    evicted: list[Any] = []
    while len(mapping) > cap:
        key = next(iter(mapping))
        evicted.append(mapping.pop(key))
    return evicted


def _safe_abandon(receipt_path: str, reason: str) -> None:
    try:
        code_execution_audit.abandon_execution(receipt_path, reason)
    except Exception:
        _LOGGER.warning("failed to abandon execute_code receipt %s", receipt_path, exc_info=True)


def abandon_session_receipts(session_id: object, reason: str) -> None:
    """Abandon all pending and in-flight ``execute_code`` receipts owned by ``session_id``."""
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
        _safe_abandon(receipt, reason)


def begin_prepare(tool_call_id: str, session_id: str) -> str | None:
    """Reserve ``tool_call_id`` for in-flight prepare, returning an error message if busy."""
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        if tool_call_id in _EXECUTE_CODE_RECEIPTS or tool_call_id in _IN_FLIGHT_PREPARE:
            return f"execute_code tool_call_id is already active: {tool_call_id}"
        _IN_FLIGHT_PREPARE[tool_call_id] = (session_id, None)
    return None


def cancel_prepare(tool_call_id: str) -> None:
    """Release an in-flight prepare reservation when preparation fails before receipt write."""
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        _IN_FLIGHT_PREPARE.pop(tool_call_id, None)


def finish_prepare(
    tool_call_id: str,
    receipt_session: str,
    receipt_path: str,
    *,
    max_receipts: int | None = None,
) -> str | None:
    """Commit a prepared receipt or abandon it if cancelled mid-prepare; abandon evictions."""
    cap = _MAX_EXECUTE_CODE_RECEIPTS if max_receipts is None else int(max_receipts)
    evicted_receipts: list[str] = []
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        in_flight = _IN_FLIGHT_PREPARE.pop(tool_call_id, None)
        abandoned_reason = in_flight[1] if in_flight is not None else None
        if abandoned_reason is None:
            _EXECUTE_CODE_RECEIPTS[tool_call_id] = (receipt_session, receipt_path)
            evicted = evict_oldest(_EXECUTE_CODE_RECEIPTS, cap)
            evicted_receipts = [str(item[1]) for item in evicted if item and item[1]]
    for evicted_path in evicted_receipts:
        _safe_abandon(evicted_path, "evicted from in-memory tracker at capacity")
    if abandoned_reason is not None:
        _safe_abandon(receipt_path, abandoned_reason)
        return f"execute_code cancelled before dispatch: {abandoned_reason}"
    return None


def _record_failure_locked(tool_call_id: str, message: str) -> None:
    key = tool_call_id or "<missing>"
    _EXECUTE_CODE_AUDIT_FAILURES[key] = message
    evict_oldest(_EXECUTE_CODE_AUDIT_FAILURES, _MAX_EXECUTE_CODE_AUDIT_FAILURES)


def record_failure(tool_call_id: str, message: str) -> None:
    """Record an ``execute_code`` audit failure for ``transform_tool_result`` quarantine."""
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        _record_failure_locked(tool_call_id, message)


def pop_failure(tool_call_id: str) -> str | None:
    """Consume and return a recorded ``execute_code`` audit failure for ``tool_call_id``."""
    key = tool_call_id or "<missing>"
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        return _EXECUTE_CODE_AUDIT_FAILURES.pop(key, None)


def is_pending(tool_call_id: str) -> bool:
    """Return True if ``tool_call_id`` still holds an un-finalized intent receipt."""
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        return tool_call_id in _EXECUTE_CODE_RECEIPTS


def finalize_execution(
    args: Any,
    result: Any,
    duration_ms: int,
    kwargs: dict[str, Any],
) -> None:
    """Finalize an ``execute_code`` intent receipt and record audit failures fail-closed."""
    tool_call_id = str(kwargs.get("tool_call_id") or "").strip()
    if not tool_call_id:
        msg = "execute_code completion is missing Hermes tool_call_id"
        record_failure("", msg)
        raise ValueError(msg)
    session_id = str(kwargs.get("session_id") or "")
    with _EXECUTE_CODE_RECEIPTS_LOCK:
        pending = _EXECUTE_CODE_RECEIPTS.pop(tool_call_id, None)
        if pending is None:
            if tool_call_id in _EXECUTE_CODE_FINALIZED:
                _EXECUTE_CODE_FINALIZED.pop(tool_call_id, None)
                return
            msg = "execute_code intent receipt is missing for tool_call_id"
            _record_failure_locked(tool_call_id, msg)
            raise ValueError(msg)
        receipt_session, receipt = pending
    try:
        if not isinstance(args, dict):
            raise ValueError("execute_code completion arguments must be a dict")
        if session_id and receipt_session and session_id != receipt_session:
            raise ValueError("execute_code completion session does not match its intent receipt")
        code_execution_audit.record_completion(
            args.get("code"), result, duration_ms, receipt_path=receipt
        )
    except Exception as exc:
        record_failure(tool_call_id, str(exc))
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
        evict_oldest(_EXECUTE_CODE_FINALIZED, _MAX_EXECUTE_CODE_AUDIT_FAILURES)
