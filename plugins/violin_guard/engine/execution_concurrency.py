"""Engagement-wide target execution concurrency limiter.

Bounds how many target-touching executions run at once for one engagement. Slot
reservations live in a locked per-engagement JSON document at
``state/target-slots.json``; stale slots are reaped by inspecting the owning
process with ``psutil`` (and by rejecting PID reuse via ``pid_create_time``).

Pre-spawn reservations (``pid`` unset) are held alive only within a short
pending-spawn TTL so a crashed launcher cannot permanently wedge a slot.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import psutil

from ..core.engagement import state
from .execution_support import PID_CREATE_TIME_TOLERANCE, _process_create_time

_FILE_NAME = "target-slots.json"
_SCHEMA_VERSION = 1

DEFAULT_MAX_CONCURRENT_TARGET_EXECS = 3
MAX_ALLOWED_CONCURRENT_TARGET_EXECS = 32

_PENDING_SPAWN_TTL_SECONDS = 60.0
_PID_CREATE_TIME_TOLERANCE = PID_CREATE_TIME_TOLERANCE
_LOGGER = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_MAX_CONCURRENT_TARGET_EXECS",
    "MAX_ALLOWED_CONCURRENT_TARGET_EXECS",
    "SlotLimitError",
    "acquire_slot",
    "active_slots",
    "attach_slot_process",
    "read_max_concurrent_target_execs",
    "release_slot",
    "slot_guard",
]


class SlotLimitError(RuntimeError):
    """Raised when acquiring a target slot would exceed the concurrency limit."""

    code = "concurrency_limit_reached"

    def __init__(self, *, active_count: int, limit: int, target: str) -> None:
        self.active_count = int(active_count)
        self.limit = int(limit)
        self.target = str(target)
        super().__init__(
            f"target concurrency limit reached ({self.active_count}/{self.limit}) "
            f"for {self.target!r}"
        )


def _now() -> str:
    return state.timestamp()


def _path(eng_dir: str | Path) -> Path:
    return state.resolve_eng_dir(eng_dir) / "state" / _FILE_NAME


def _empty() -> dict[str, Any]:
    return {"schema_version": _SCHEMA_VERSION, "slots": {}}


def _clean(value: str | None, field: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise ValueError(f"{field} is required")
    return cleaned


# --------------------------------------------------------------------------- #
# Scope configuration
# --------------------------------------------------------------------------- #


def read_max_concurrent_target_execs(eng_dir: str | Path) -> int:
    """Read ``execution.max_concurrent_target_execs`` from ``scope.yaml`` fail-closed.

    A missing key or section returns the default; an invalid type (bool/str/float),
    a non-positive value, or a value above the hard bound raises ``ValueError``.
    """

    scope_path = state.resolve_eng_dir(eng_dir) / "scope" / "scope.yaml"
    if not scope_path.is_file():
        return DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    from ..core.commands.targets import read_scope_yaml

    loaded, exc = read_scope_yaml(scope_path)
    if exc is not None:
        raise ValueError(f"invalid scope.yaml: {exc}") from exc
    if loaded is None:
        return DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    if not isinstance(loaded, dict):
        raise ValueError("scope.yaml root must be a mapping")
    execution = loaded.get("execution")
    if execution is None:
        return DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    if not isinstance(execution, dict):
        raise ValueError("scope.execution must be a mapping")
    if "max_concurrent_target_execs" not in execution:
        return DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    value = execution.get("max_concurrent_target_execs")
    if value is None:
        return DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            "execution.max_concurrent_target_execs must be a positive integer "
            f"(got {type(value).__name__})"
        )
    if value <= 0:
        raise ValueError("execution.max_concurrent_target_execs must be greater than 0")
    if value > MAX_ALLOWED_CONCURRENT_TARGET_EXECS:
        raise ValueError(
            "execution.max_concurrent_target_execs must not exceed "
            f"{MAX_ALLOWED_CONCURRENT_TARGET_EXECS}"
        )
    return value


# --------------------------------------------------------------------------- #
# Process liveness
# --------------------------------------------------------------------------- #


def _pid_is_alive(pid: int | None, expected_create_time: float | None) -> bool:
    """Whether ``pid`` names a live process matching the expected create time."""

    if not pid:
        return False
    try:
        process = psutil.Process(int(pid))
        create_time = process.create_time()
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return False
    except psutil.AccessDenied:
        # Cannot inspect the process; assume it is alive so we never free a slot
        # that might still be running.
        return True
    if expected_create_time is not None:
        try:
            expected = float(expected_create_time)
        except (TypeError, ValueError):
            return False
        if abs(create_time - expected) > _PID_CREATE_TIME_TOLERANCE:
            # PID reuse: the process now holding this pid is not our execution.
            return False
    return True


def _parse_iso(value: Any) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _slot_is_alive(slot: dict[str, Any], *, now: float | None = None) -> bool:
    pid = slot.get("pid")
    if not pid:
        # Pre-spawn reservation: alive only within the pending-spawn TTL.
        acquired = _parse_iso(slot.get("acquired_at"))
        if acquired is None:
            return False
        base = now if now is not None else time.time()
        return (base - acquired) <= _PENDING_SPAWN_TTL_SECONDS
    return _pid_is_alive(pid, slot.get("pid_create_time"))


def _create_time(pid: int | None) -> float | None:
    if not pid:
        return None
    try:
        return _process_create_time(psutil.Process(int(pid)))
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        return None


def _reap_slots(data: dict[str, Any], *, now: float | None = None) -> None:
    slots = data["slots"]
    for execution_id in [
        execution_id for execution_id, slot in slots.items() if not _slot_is_alive(slot, now=now)
    ]:
        slots.pop(execution_id, None)


# --------------------------------------------------------------------------- #
# Locked storage
# --------------------------------------------------------------------------- #


def _load(path: Path, empty: dict[str, Any], container_key: str) -> tuple[dict[str, Any], bool]:
    if not path.exists():
        return empty, False
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return json.loads(json.dumps(empty)), True
    if not isinstance(raw, dict) or raw.get("schema_version") != _SCHEMA_VERSION:
        return json.loads(json.dumps(empty)), True
    if not isinstance(raw.get(container_key), dict):
        return json.loads(json.dumps(empty)), True
    return raw, False


def _mutate(eng_dir: str | Path, mutation: Callable[[dict[str, Any]], Any]) -> Any:
    path = _path(eng_dir)
    state.ensure_dir(path.parent)
    with state.lock_file(path):
        data, recovered = _load(path, _empty(), "slots")
        if recovered:
            _LOGGER.warning("recovered corrupt target-slots state at %s", path)
            data["recovered_at"] = _now()
        result = mutation(data)
        state.atomic_json(path, data)
        return result


# --------------------------------------------------------------------------- #
# Slot lifecycle
# --------------------------------------------------------------------------- #


def acquire_slot(
    eng_dir: str | Path,
    *,
    execution_id: str,
    target: str,
    lane_id: str = "default",
    pid: int | None = None,
    pid_create_time: float | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Reserve a slot under the lock, reaping stale slots first.

    Raises ``SlotLimitError`` (without mutating) when the effective limit is
    already reached, and ``ValueError`` for a duplicate ``execution_id``.
    """

    eid = _clean(execution_id, "execution_id")
    clean_target = _clean(target, "target")

    def acquire(data: dict[str, Any]) -> dict[str, Any]:
        _reap_slots(data)
        slots = data["slots"]
        if eid in slots:
            raise ValueError(f"execution_id already holds a slot: {eid}")
        effective_limit = (
            int(limit) if limit is not None else read_max_concurrent_target_execs(eng_dir)
        )
        if len(slots) >= effective_limit:
            raise SlotLimitError(
                active_count=len(slots), limit=effective_limit, target=clean_target
            )
        resolved_create_time = pid_create_time
        if pid and resolved_create_time is None:
            resolved_create_time = _create_time(pid)
        slot = {
            "execution_id": eid,
            "pid": int(pid) if pid else None,
            "pid_create_time": (
                float(resolved_create_time) if resolved_create_time is not None else None
            ),
            "lane_id": (str(lane_id).strip() or "default"),
            "target": clean_target,
            "acquired_at": _now(),
        }
        slots[eid] = slot
        return dict(slot)

    return _mutate(eng_dir, acquire)


def attach_slot_process(
    eng_dir: str | Path,
    *,
    execution_id: str,
    pid: int,
    pid_create_time: float | None = None,
) -> dict[str, Any] | None:
    """Attach a spawned process to a reservation, deriving its create time.

    Returns the updated slot, or ``None`` when the reservation no longer exists.
    """

    eid = _clean(execution_id, "execution_id")
    resolved_pid = int(pid)

    def attach(data: dict[str, Any]) -> dict[str, Any] | None:
        _reap_slots(data)
        slot = data["slots"].get(eid)
        if not isinstance(slot, dict):
            return None
        created = pid_create_time if pid_create_time is not None else _create_time(resolved_pid)
        slot["pid"] = resolved_pid
        if created is not None:
            slot["pid_create_time"] = float(created)
        return dict(slot)

    return _mutate(eng_dir, attach)


def release_slot(eng_dir: str | Path, execution_id: str) -> bool:
    """Remove a slot idempotently; returns whether a slot was removed."""

    eid = str(execution_id or "").strip()

    def release(data: dict[str, Any]) -> bool:
        if not eid:
            return False
        return data["slots"].pop(eid, None) is not None

    return _mutate(eng_dir, release)


def active_slots(eng_dir: str | Path, *, reap: bool = True) -> list[dict[str, Any]]:
    """Return current slots, optionally reaping stale ones first."""

    if reap:

        def collect(data: dict[str, Any]) -> list[dict[str, Any]]:
            _reap_slots(data)
            return sorted(
                (dict(slot) for slot in data["slots"].values()),
                key=lambda slot: str(slot.get("acquired_at") or ""),
            )

        return _mutate(eng_dir, collect)

    data, _ = _load(_path(eng_dir), _empty(), "slots")
    return sorted(
        (dict(slot) for slot in data["slots"].values()),
        key=lambda slot: str(slot.get("acquired_at") or ""),
    )


class _SlotLease:
    """Handle yielded by :func:`slot_guard`, allowing an explicit ``detach``."""

    def __init__(self, eng_dir: str | Path, slot: dict[str, Any]) -> None:
        self._eng_dir = eng_dir
        self.slot = slot
        self.execution_id = str(slot.get("execution_id") or "")
        self.detached = False

    def detach(self) -> None:
        """Keep the slot after the ``with`` block for background execution."""

        self.detached = True

    def release(self) -> bool:
        return release_slot(self._eng_dir, self.execution_id)


@contextmanager
def slot_guard(
    eng_dir: str | Path,
    *,
    execution_id: str,
    target: str,
    lane_id: str = "default",
    pid: int | None = None,
    pid_create_time: float | None = None,
    limit: int | None = None,
) -> Iterator[_SlotLease]:
    """Acquire a slot for the duration of the block, releasing it on exit.

    Releases on both normal and exception exits. A caller that hands the work to
    background execution calls ``lease.detach()`` inside the block to keep the
    slot and own its release.
    """

    slot = acquire_slot(
        eng_dir,
        execution_id=execution_id,
        target=target,
        lane_id=lane_id,
        pid=pid,
        pid_create_time=pid_create_time,
        limit=limit,
    )
    lease = _SlotLease(eng_dir, slot)
    try:
        yield lease
    finally:
        if not lease.detached:
            release_slot(eng_dir, lease.execution_id)
