"""Locked JSON storage helpers for skill delivery receipts."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ...core.engagement import state

_FILE_NAME = "skills.json"
_SCHEMA_VERSION = 4
_MAX_DELIVERIES = 200
_MAX_BINDINGS = 200
_MAX_CONTEXTS = 200
_PREPARING_TTL_SECONDS = 300


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def skill_content_digest(content: str) -> str:
    """Return the SHA-256 digest of the exact UTF-8 skill text returned by Hermes."""

    return _digest(content)


def _is_sha256_digest(value: str | None) -> bool:
    if not isinstance(value, str) or len(value) != 71 or not value.startswith("sha256:"):
        return False
    return all(character in "0123456789abcdef" for character in value[7:])


def _preparing_expired(entry: dict[str, Any]) -> bool:
    value = str(entry.get("expires_at") or "").strip()
    if value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")) <= datetime.now(UTC)
        except ValueError:
            return True
    updated = str(entry.get("updated_at") or entry.get("created_at") or "").strip()
    if not updated:
        return True
    try:
        started = datetime.fromisoformat(updated.replace("Z", "+00:00"))
    except ValueError:
        return True
    return (datetime.now(UTC) - started).total_seconds() >= _PREPARING_TTL_SECONDS


def _preparing_expires_at() -> str:
    return (
        (datetime.now(UTC) + timedelta(seconds=_PREPARING_TTL_SECONDS))
        .isoformat()
        .replace("+00:00", "Z")
    )


def _path(eng_dir: str | Path) -> Path:
    return state.resolve_eng_dir(eng_dir) / "state" / _FILE_NAME


def _empty(session_id: str = "", generation: int = 0) -> dict[str, Any]:
    cleaned = str(session_id or "")
    return {
        "schema_version": _SCHEMA_VERSION,
        "context": {"session_id": cleaned, "generation": generation},
        "contexts": (
            {
                cleaned: {
                    "generation": int(generation),
                    "parent_session_id": None,
                    "updated_at": _now(),
                }
            }
            if cleaned
            else {}
        ),
        "deliveries": {},
        "bindings": {},
        "view_reservations": {},
    }


def _valid_context_entry(entry: Any) -> bool:
    """One per-session context is a dict carrying a non-negative int generation."""

    if not isinstance(entry, dict):
        return False
    generation = entry.get("generation", 0)
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
        return False
    parent = entry.get("parent_session_id")
    return parent is None or isinstance(parent, str)


def _load(path: Path) -> tuple[dict[str, Any], bool]:
    """Load valid receipt state; recover malformed/old documents fail-closed."""

    if not path.exists():
        return _empty(), False
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _empty(), True
    if not isinstance(raw, dict) or raw.get("schema_version") != _SCHEMA_VERSION:
        return _empty(), True
    if not isinstance(raw.get("context"), dict) or not isinstance(raw.get("deliveries"), dict):
        return _empty(), True
    contexts = raw.get("contexts")
    if not isinstance(contexts, dict):
        return _empty(), True
    if not all(_valid_context_entry(entry) for entry in contexts.values()):
        return _empty(), True
    raw.setdefault("bindings", {})
    raw.setdefault("view_reservations", {})
    return raw, False


def _mutate(eng_dir: str | Path, mutation: Callable[[dict[str, Any]], Any]) -> Any:
    path = _path(eng_dir)
    state.ensure_dir(path.parent)
    with state.lock_file(path):
        data, recovered = _load(path)
        if recovered:
            data["recovered_at"] = _now()
        result = mutation(data)
        _prune(data)
        state.atomic_json(path, data)
        return result


def _context(
    data: dict[str, Any], session_id: str, parent_session_id: str | None = None
) -> tuple[str, int]:
    """Return ``(session_id, generation)`` for this session's own context.

    Generation is tracked per session so one session's reset never invalidates
    another session's deliveries or bindings. The legacy single ``context``
    pointer is kept in sync (and a generation advanced directly through it is
    folded back into the owning session) for callers that still read it.
    """

    session_id = str(session_id or "")
    contexts = data.get("contexts")
    if not isinstance(contexts, dict):
        contexts = {}
        data["contexts"] = contexts
    legacy = data.get("context")
    if not isinstance(legacy, dict):
        legacy = {"session_id": "", "generation": 0}
        data["context"] = legacy

    entry = contexts.get(session_id)
    if not isinstance(entry, dict):
        entry = {
            "generation": 0,
            "parent_session_id": parent_session_id,
            "updated_at": _now(),
        }
        contexts[session_id] = entry
    else:
        if parent_session_id and not entry.get("parent_session_id"):
            entry["parent_session_id"] = parent_session_id
        entry.setdefault("parent_session_id", None)
        generation_value = entry.get("generation")
        if isinstance(generation_value, bool) or not isinstance(generation_value, int):
            entry["generation"] = 0

    # Reconcile a direct legacy advance (``advance_context_generation`` mutates
    # ``data["context"]["generation"]``) so this session's generation tracks it.
    legacy_session = str(legacy.get("session_id") or "")
    legacy_generation = legacy.get("generation")
    if (
        legacy_session == session_id
        and isinstance(legacy_generation, int)
        and not isinstance(legacy_generation, bool)
        and legacy_generation > int(entry.get("generation") or 0)
    ):
        entry["generation"] = legacy_generation

    generation = int(entry.get("generation") or 0)
    legacy["session_id"] = session_id
    legacy["generation"] = generation
    return session_id, generation


def _get_session_generation(data: dict[str, Any], session_id: str) -> int | None:
    """Return this session's recorded generation, or ``None`` when unknown."""

    contexts = data.get("contexts")
    if not isinstance(contexts, dict):
        return None
    entry = contexts.get(str(session_id or ""))
    if not isinstance(entry, dict):
        return None
    generation = entry.get("generation")
    if isinstance(generation, bool) or not isinstance(generation, int):
        return None
    return generation


def _advance_session_generation(data: dict[str, Any], session_id: str) -> int:
    """Bump exactly one session's generation, leaving every other session intact."""

    session_id = str(session_id or "")
    _context(data, session_id)
    contexts = data["contexts"]
    entry = contexts[session_id]
    entry["generation"] = int(entry.get("generation") or 0) + 1
    entry["updated_at"] = _now()
    data["context"]["generation"] = entry["generation"]
    return entry["generation"]


def _delivery_key(session_id: str, generation: int, skill: str, content_digest: str) -> str:
    return _digest(f"{session_id}\0{generation}\0{skill}\0{content_digest}")


def _prune(data: dict[str, Any]) -> None:
    """Bound every unbounded map in the receipt document.

    Runs after each mutation (and inline on delivery prepare): expired in-flight
    view reservations are dropped, and old bindings/contexts are capped so no map
    can grow without limit across a long engagement.
    """
    _prune_deliveries(data)
    _prune_view_reservations(data)
    _prune_bindings(data)
    _prune_contexts(data)


def _prune_deliveries(data: dict[str, Any]) -> None:
    deliveries = data["deliveries"]
    if len(deliveries) <= _MAX_DELIVERIES:
        return
    bound = {str(binding.get("delivery_id") or "") for binding in data["bindings"].values()}
    removable = sorted(
        (entry for entry in deliveries.values() if entry.get("id") not in bound),
        key=lambda entry: str(entry.get("updated_at") or ""),
    )
    for entry in removable[: max(0, len(deliveries) - _MAX_DELIVERIES)]:
        deliveries.pop(entry["id"], None)


def _prune_view_reservations(data: dict[str, Any]) -> None:
    """Drop expired in-flight view reservations so they cannot accumulate."""

    reservations = data.get("view_reservations")
    if not isinstance(reservations, dict):
        return
    for key in [key for key, entry in reservations.items() if _preparing_expired(entry)]:
        reservations.pop(key, None)


def _prune_bindings(data: dict[str, Any]) -> None:
    """Cap the bindings map, keeping the most recently bound entries."""

    bindings = data.get("bindings")
    if not isinstance(bindings, dict) or len(bindings) <= _MAX_BINDINGS:
        return
    ordered = sorted(bindings.items(), key=lambda item: str(item[1].get("bound_at") or ""))
    for task_id, _ in ordered[: len(bindings) - _MAX_BINDINGS]:
        bindings.pop(task_id, None)


def _prune_contexts(data: dict[str, Any]) -> None:
    """Cap the per-session contexts map, dropping the least recently touched."""

    contexts = data.get("contexts")
    if not isinstance(contexts, dict) or len(contexts) <= _MAX_CONTEXTS:
        return
    ordered = sorted(
        contexts.items(),
        key=lambda item: str(item[1].get("updated_at") or "") if isinstance(item[1], dict) else "",
    )
    for session_id, _ in ordered[: len(contexts) - _MAX_CONTEXTS]:
        contexts.pop(session_id, None)
