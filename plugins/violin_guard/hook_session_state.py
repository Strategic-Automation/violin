"""Session-to-engagement state, delegated-child resolution, and compaction reminders."""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from typing import Any

from .core.engagement import sessions

_LOGGER = logging.getLogger(__name__)

_SESSION_ENGAGEMENTS: OrderedDict[str, str] = OrderedDict()
_SESSION_ENGAGEMENTS_LOCK = threading.Lock()
_MAX_SESSION_ENGAGEMENTS = 256

_PLUGIN_STATE_STORE: Any = None
_PLUGIN_STATE_KEY = "session_engagements"
_IN_DELEGATED_CHILD_RESOLVER: Any = None

_COMPACTION_REMINDERS: set[str] = set()
_COMPACTION_REMINDERS_LOCK = threading.Lock()
_UNSET: Any = object()


def set_in_delegated_child_resolver(resolver: Any) -> None:
    """Bind Hermes ``ctx.in_delegated_child`` for plugins running under isolation: host."""
    global _IN_DELEGATED_CHILD_RESOLVER
    _IN_DELEGATED_CHILD_RESOLVER = resolver


def set_plugin_state_store(store: Any) -> None:
    """Bind Hermes ``ctx.state`` for durable session-to-engagement associations."""
    global _PLUGIN_STATE_STORE
    _PLUGIN_STATE_STORE = store


def check_delegated_child(eng_dir: str, session_id: str, *, child_resolver: Any = _UNSET) -> bool:
    """Return True if the caller is a delegated child; raise ValueError on corrupt lineage."""
    resolver = _IN_DELEGATED_CHILD_RESOLVER if child_resolver is _UNSET else child_resolver
    if callable(resolver):
        try:
            if resolver():
                return True
        except Exception:
            _LOGGER.warning("delegated child resolver raised; continuing fallback", exc_info=True)
    try:
        from hermes_cli.plugin_session import in_delegated_child

        if in_delegated_child():
            return True
    except ImportError:
        pass
    except Exception:
        _LOGGER.warning("hermes in_delegated_child check failed", exc_info=True)
    if eng_dir and session_id:
        return sessions.is_child_session(eng_dir, session_id)
    return False


def engagement_keys(session_id: object, conversation_id: object = None) -> tuple[str, ...]:
    """Return engagement lookup keys, most rotation-stable first.

    A runtime-supplied ``conversation_id`` outlives a ``session_id`` rotation, so it
    is the preferred key; the session id stays a key so single-session behavior and
    the absent-conversation fallback are unchanged. Callers must source
    ``conversation_id`` from the runtime context — never from tool arguments.
    """
    ordered = (str(conversation_id or "").strip(), str(session_id or "").strip())
    return tuple(dict.fromkeys(key for key in ordered if key))


def record_session_engagement(
    session_id: object,
    eng_dir: object,
    conversation_id: object = None,
    *,
    max_entries: int | None = None,
    state_store: Any = _UNSET,
) -> None:
    """Record a session/conversation -> engagement mapping under lock and optional state store."""
    ed = str(eng_dir or "").strip()
    keys = engagement_keys(session_id, conversation_id)
    if not keys or not ed:
        return
    cap = _MAX_SESSION_ENGAGEMENTS if max_entries is None else int(max_entries)
    store = _PLUGIN_STATE_STORE if state_store is _UNSET else state_store
    with _SESSION_ENGAGEMENTS_LOCK:
        unchanged = all(_SESSION_ENGAGEMENTS.get(key) == ed for key in keys)
        for key in keys:
            _SESSION_ENGAGEMENTS[key] = ed
            _SESSION_ENGAGEMENTS.move_to_end(key)
        while len(_SESSION_ENGAGEMENTS) > cap:
            _SESSION_ENGAGEMENTS.popitem(last=False)
        if not unchanged and store is not None:
            try:
                current = store.get(_PLUGIN_STATE_KEY, {})
                mapping = dict(current) if isinstance(current, dict) else {}
                for key in keys:
                    mapping[key] = ed
                while len(mapping) > cap:
                    mapping.pop(next(iter(mapping)), None)
                store.set(_PLUGIN_STATE_KEY, mapping)
            except Exception:
                _LOGGER.warning("failed persisting session engagement mapping", exc_info=True)


def get_session_engagement(
    session_id: object,
    conversation_id: object = None,
    *,
    state_store: Any = _UNSET,
) -> str:
    """Resolve an engagement directory from the in-memory cache or durable plugin state store."""
    keys = engagement_keys(session_id, conversation_id)
    for key in keys:
        with _SESSION_ENGAGEMENTS_LOCK:
            hit = _SESSION_ENGAGEMENTS.get(key, "")
            if hit:
                _SESSION_ENGAGEMENTS.move_to_end(key)
                return hit
    store = _PLUGIN_STATE_STORE if state_store is _UNSET else state_store
    if store is not None and keys:
        try:
            current = store.get(_PLUGIN_STATE_KEY, {})
            if isinstance(current, dict):
                for key in keys:
                    hit = str(current.get(key) or "")
                    if hit:
                        with _SESSION_ENGAGEMENTS_LOCK:
                            _SESSION_ENGAGEMENTS[key] = hit
                            _SESSION_ENGAGEMENTS.move_to_end(key)
                            while len(_SESSION_ENGAGEMENTS) > _MAX_SESSION_ENGAGEMENTS:
                                _SESSION_ENGAGEMENTS.popitem(last=False)
                        return hit
        except Exception:
            _LOGGER.warning("failed reading session engagement mapping", exc_info=True)
    return ""


def add_compaction_reminder(session_id: str) -> None:
    """Queue a one-shot context-compaction reminder for ``session_id``."""
    with _COMPACTION_REMINDERS_LOCK:
        _COMPACTION_REMINDERS.add(session_id)


def pop_compaction_reminder(session_id: str) -> bool:
    """Consume a queued compaction reminder for ``session_id``, returning True if present."""
    if not session_id:
        return False
    with _COMPACTION_REMINDERS_LOCK:
        if session_id in _COMPACTION_REMINDERS:
            _COMPACTION_REMINDERS.discard(session_id)
            return True
    return False
