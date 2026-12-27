"""Locked session-lineage registry for parent/child subagent sessions.

Child subagent sessions (spawned lanes) record their lineage here so the hook
layer can resolve a child session's parent, lane, and terminal status without
holding cross-engagement state in memory. The registry is a single per-engagement
locked JSON document at ``state/sessions.json`` (schema v1).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import state, storage

_FILE_NAME = "sessions.json"
_SCHEMA_VERSION = 1

_STATUS_ACTIVE = "active"
_STATUS_STOPPED = "stopped"

__all__ = [
    "get_session",
    "is_child_session",
    "lane_for_session",
    "lane_phase_for_session",
    "list_active_children",
    "load_sessions",
    "mark_session_stopped",
    "parent_of",
    "register_child_session",
]


def _now() -> str:
    return state.timestamp()


def _path(eng_dir: str | Path) -> Path:
    return state.resolve_eng_dir(eng_dir) / "state" / _FILE_NAME


def _empty() -> dict[str, Any]:
    return {"schema_version": _SCHEMA_VERSION, "sessions": {}}


def _clean(value: str | None, field: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise ValueError(f"{field} is required")
    return cleaned


def _valid_entry(session_id: str, entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    if str(entry.get("session_id") or "") != str(session_id):
        return False
    parent = entry.get("parent_session_id")
    return parent is None or isinstance(parent, str)


def _load(path: Path) -> dict[str, Any]:
    """Load valid lineage state; fail closed on malformed or incompatible documents."""

    if not path.exists():
        return _empty()
    try:
        raw = storage.read_json(path)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"session lineage store is unreadable or corrupt: {path}") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != _SCHEMA_VERSION:
        raise ValueError(f"session lineage store has invalid schema_version: {path}")
    sessions = raw.get("sessions")
    if not isinstance(sessions, dict):
        raise ValueError(f"session lineage store is missing sessions mapping: {path}")
    if not all(_valid_entry(session_id, entry) for session_id, entry in sessions.items()):
        raise ValueError(f"session lineage store contains malformed session entries: {path}")
    return raw


def _mutate(eng_dir: str | Path, mutation: Callable[[dict[str, Any]], Any]) -> Any:
    path = _path(eng_dir)
    state.ensure_dir(path.parent)
    with state.lock_file(path):
        data = _load(path)
        result = mutation(data)
        state.atomic_json(path, data)
        return result


def _is_ancestor(sessions: dict[str, Any], candidate: str, node: str) -> bool:
    """Whether ``candidate`` is ``node`` itself or one of its ancestors."""

    seen: set[str] = set()
    current = str(node or "")
    while current and current not in seen:
        if current == candidate:
            return True
        seen.add(current)
        entry = sessions.get(current)
        if not isinstance(entry, dict):
            return False
        current = str(entry.get("parent_session_id") or "")
    return False


def register_child_session(
    eng_dir: str | Path,
    *,
    parent_session_id: str,
    child_session_id: str,
    lane_id: str | None = None,
    lane_phase: str | None = None,
    role: str | None = None,
    child_subagent_id: str | None = None,
) -> dict[str, Any]:
    """Register (idempotently) a child session under its parent.

    Validates non-empty ids, refuses self-parenting and circular lineage, and is
    safe under the file lock. Lineage fields (``parent_session_id``, ``lane_id``,
    and ``lane_phase``) are immutable once set. Re-registering an existing child
    with matching lineage updates mutable fields without clobbering a terminal
    status.
    """

    parent = _clean(parent_session_id, "parent_session_id")
    child = _clean(child_session_id, "child_session_id")
    if parent == child:
        raise ValueError("a session cannot be its own parent")

    clean_lane_id = (str(lane_id).strip() or None) if lane_id is not None else None
    clean_lane_phase = (str(lane_phase).strip() or None) if lane_phase is not None else None
    clean_role = (str(role).strip() or None) if role is not None else None
    clean_subagent_id = (
        (str(child_subagent_id).strip() or None) if child_subagent_id is not None else None
    )

    def register(data: dict[str, Any]) -> dict[str, Any]:
        sessions = data["sessions"]
        if _is_ancestor(sessions, child, parent):
            raise ValueError("circular session lineage is not allowed")
        now = _now()
        entry = sessions.get(child)
        if not isinstance(entry, dict):
            entry = {
                "session_id": child,
                "parent_session_id": parent,
                "role": clean_role,
                "lane_id": clean_lane_id,
                "lane_phase": clean_lane_phase,
                "status": _STATUS_ACTIVE,
                "started_at": now,
                "stopped_at": None,
                "child_subagent_id": clean_subagent_id,
            }
            sessions[child] = entry
        else:
            existing_parent = str(entry.get("parent_session_id") or "").strip() or None
            if existing_parent is not None and parent != existing_parent:
                raise ValueError(
                    "parent_session_id is immutable once set "
                    f"(existing={existing_parent!r}, requested={parent!r})"
                )
            existing_lane = str(entry.get("lane_id") or "").strip() or None
            if (
                existing_lane is not None
                and clean_lane_id is not None
                and clean_lane_id != existing_lane
            ):
                raise ValueError(
                    "lane_id is immutable once set "
                    f"(existing={existing_lane!r}, requested={clean_lane_id!r})"
                )
            existing_phase = str(entry.get("lane_phase") or "").strip() or None
            if (
                existing_phase is not None
                and clean_lane_phase is not None
                and clean_lane_phase != existing_phase
            ):
                raise ValueError(
                    "lane_phase is immutable once set "
                    f"(existing={existing_phase!r}, requested={clean_lane_phase!r})"
                )
            if existing_parent is None:
                entry["parent_session_id"] = parent
            if role is not None:
                entry["role"] = clean_role
            if existing_lane is None and clean_lane_id is not None:
                entry["lane_id"] = clean_lane_id
            if existing_phase is None and clean_lane_phase is not None:
                entry["lane_phase"] = clean_lane_phase
            else:
                entry.setdefault("lane_phase", None)
            if child_subagent_id is not None:
                entry["child_subagent_id"] = clean_subagent_id
            entry.setdefault("started_at", now)
            entry.setdefault("status", _STATUS_ACTIVE)
            entry.setdefault("stopped_at", None)
        return dict(entry)

    return _mutate(eng_dir, register)


def load_sessions(eng_dir: str | Path) -> dict[str, dict[str, Any]]:
    """Return the ``child_session_id -> entry`` map, failing closed on corruption."""

    data = _load(_path(eng_dir))
    sessions = data.get("sessions")
    if not isinstance(sessions, dict):
        return {}
    return {str(key): value for key, value in sessions.items() if isinstance(value, dict)}


def get_session(eng_dir: str | Path, session_id: str) -> dict[str, Any] | None:
    """Return a registered session entry, or ``None`` when unknown."""

    sid = str(session_id or "").strip()
    if not sid:
        return None
    data = _load(_path(eng_dir))
    entry = data["sessions"].get(sid)
    return dict(entry) if isinstance(entry, dict) else None


def parent_of(eng_dir: str | Path, session_id: str) -> str | None:
    """Return the parent session id for a child session, or ``None``."""

    entry = get_session(eng_dir, session_id)
    if not entry:
        return None
    parent = str(entry.get("parent_session_id") or "").strip()
    return parent or None


def is_child_session(eng_dir: str | Path, session_id: str) -> bool:
    """Whether the session is a registered child of some parent."""

    return parent_of(eng_dir, session_id) is not None


def lane_for_session(eng_dir: str | Path, session_id: str) -> str:
    """Return the session's lane id, defaulting to ``"default"``.

    Non-child sessions, sessions without a parent, and children with no recorded
    lane all resolve to ``"default"``.
    """

    entry = get_session(eng_dir, session_id)
    if not entry:
        return "default"
    if not str(entry.get("parent_session_id") or "").strip():
        return "default"
    lane = str(entry.get("lane_id") or "").strip()
    return lane or "default"


def lane_phase_for_session(eng_dir: str | Path, session_id: str) -> str:
    """Return the child session's immutable lane phase, or ``""`` when unset."""

    entry = get_session(eng_dir, session_id)
    if not entry:
        return ""
    if not str(entry.get("parent_session_id") or "").strip():
        return ""
    return str(entry.get("lane_phase") or "").strip()


def mark_session_stopped(
    eng_dir: str | Path, session_id: str, *, reason: str | None = None
) -> dict[str, Any] | None:
    """Mark a session terminal under the lock.

    Returns the updated entry, or ``None`` for an unknown/missing session without
    crashing the caller.
    """

    sid = str(session_id or "").strip()
    if not sid:
        return None

    def stop(data: dict[str, Any]) -> dict[str, Any] | None:
        entry = data["sessions"].get(sid)
        if not isinstance(entry, dict):
            return None
        entry["status"] = _STATUS_STOPPED
        if not entry.get("stopped_at"):
            entry["stopped_at"] = _now()
        if reason is not None:
            clean_reason = str(reason).strip()
            if clean_reason:
                entry["stop_reason"] = clean_reason
        return dict(entry)

    return _mutate(eng_dir, stop)


def list_active_children(
    eng_dir: str | Path, parent_session_id: str | None = None
) -> list[dict[str, Any]]:
    """List active child sessions, optionally scoped to one parent."""

    data = _load(_path(eng_dir))
    parent_filter = str(parent_session_id).strip() if parent_session_id is not None else None
    children: list[dict[str, Any]] = []
    for entry in data["sessions"].values():
        if not isinstance(entry, dict):
            continue
        if str(entry.get("status") or "") != _STATUS_ACTIVE:
            continue
        parent = str(entry.get("parent_session_id") or "").strip()
        if not parent:
            continue
        if parent_filter is not None and parent != parent_filter:
            continue
        children.append(dict(entry))
    children.sort(key=lambda item: str(item.get("started_at") or ""))
    return children
