"""Atomic operations on versioned engagement runtime state.

Every operation accepts an optional keyword-only ``lane_id`` (default
``"default"``). The default lane maps onto the v1-compatible top-level
``RuntimeState.sync`` partition and is byte-for-byte unchanged; non-default
lanes operate on ``RuntimeState.lanes[lane_id].sync``. Global command counts,
execution ids, and the heartbeat cadence always aggregate across all lanes.
"""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any

from ..runtime_state import (
    ExecutionAccount,
    HeartbeatState,
    LaneState,
    LastCheck,
    PendingBatch,
    PendingCommand,
    RebindAuditEntry,
    Reservation,
    RuntimeState,
    SyncState,
    load_runtime_state,
    timestamp,
)
from .phases import canonical_phase_key, normalize_phase, suppresses_heartbeat
from .storage import _state_dir, atomic_json, lock_file

DEFAULT_SYNC_CREDIT = 5
COMMAND_INTERVAL = 50
DEFAULT_LANE = "default"
_RUNTIME_FILE = "runtime.json"
PHASE_SYNC_CREDIT = {
    "RECON": 10,
    "TESTING": 15,
    "POST_EXPLOITATION": 20,
}


def _runtime_path(eng_dir: str | Path) -> Path:
    return _state_dir(eng_dir) / _RUNTIME_FILE


def _read_runtime(eng_dir: str | Path) -> RuntimeState:
    path = _runtime_path(eng_dir)
    with lock_file(path):
        return load_runtime_state(path)


def _mutate_runtime(eng_dir: str | Path, mutation) -> Any:
    path = _runtime_path(eng_dir)
    with lock_file(path):
        runtime = load_runtime_state(path)
        result = mutation(runtime)
        # Revalidate the full document so nested mutations cannot bypass the
        # typed persistence boundary. The replacement is one atomic commit.
        validated = RuntimeState.model_validate(runtime.model_dump(mode="json"), strict=True)
        atomic_json(path, validated.model_dump(mode="json"))
        return result


def normalize_lane(lane_id: str | None) -> str:
    """Normalize a lane id, mapping blank/None onto the implicit default lane."""
    return str(lane_id or "").strip() or DEFAULT_LANE


def _lane_sync(runtime: RuntimeState, lane_id: str) -> SyncState | None:
    """Return the lane's sync partition, or ``None`` when an unregistered lane."""
    lane = normalize_lane(lane_id)
    if lane == DEFAULT_LANE:
        return runtime.sync
    entry = runtime.lanes.get(lane)
    return entry.sync if entry is not None else None


def _require_lane_sync(runtime: RuntimeState, lane_id: str) -> SyncState:
    """Return the lane's sync partition, rejecting an unregistered lane."""
    sync = _lane_sync(runtime, lane_id)
    if sync is None:
        raise ValueError(
            f"lane {normalize_lane(lane_id)!r} is not registered; "
            "start a delegated lane via delegate_task before running commands"
        )
    return sync


def _lane_or_create_sync(runtime: RuntimeState, lane_id: str) -> SyncState:
    """Return the lane's sync partition, creating the lane entry on first use."""
    lane = normalize_lane(lane_id)
    if lane == DEFAULT_LANE:
        return runtime.sync
    entry = runtime.lanes.get(lane)
    if entry is None:
        entry = LaneState(lane_id=lane)
        runtime.lanes[lane] = entry
    return entry.sync


def sync_credit_limit(phase: str | None = None) -> int:
    key = canonical_phase_key(phase)
    return PHASE_SYNC_CREDIT.get(key, DEFAULT_SYNC_CREDIT)


def sync_credit_remaining(
    eng_dir: str | Path, phase: str | None = None, *, lane_id: str = DEFAULT_LANE
) -> int:
    sync = _lane_sync(_read_runtime(eng_dir), lane_id)
    if sync is None:
        return max(0, sync_credit_limit(phase))
    credit = sync.credit
    return max(0, credit if credit is not None else sync_credit_limit(phase))


def reserve_sync_credit(
    eng_dir: str | Path, phase: str, count: int, *, lane_id: str = DEFAULT_LANE
) -> str:
    """Atomically reserve credit for a burst before any command starts."""
    if count < 1:
        raise ValueError("a sync reservation must contain at least one command")

    def reserve(runtime: RuntimeState) -> str:
        sync = _lane_or_create_sync(runtime, lane_id)
        current = sync.credit
        credit = max(0, current if current is not None else sync_credit_limit(phase))
        if credit < count:
            hint = (
                f" (review pending batch {sync.pending.batch_id} with violin_review_batch to refresh credit)"
                if sync.pending is not None
                else ""
            )
            raise ValueError(
                f"insufficient sync credit for burst: need {count}, have {credit} "
                f"(can run <= {credit} command(s) now){hint}"
            )
        if sync.reservations:
            raise ValueError(
                "sync reservation still awaiting execution accounting; recover it before another burst"
            )
        reservation_id = f"burst-{uuid.uuid4().hex}"
        sync.credit = credit - count
        sync.reservations[reservation_id] = Reservation(
            phase=phase, remaining=count, created_at=timestamp()
        )
        return reservation_id

    return _mutate_runtime(eng_dir, reserve)


def release_reserved_sync_credit(
    eng_dir: str | Path,
    reservation_id: str,
    *,
    unstarted_count: int | None = None,
    lane_id: str = DEFAULT_LANE,
) -> int:
    """Refund unstarted commands while retaining slots awaiting launch accounting."""
    if unstarted_count is not None and unstarted_count < 0:
        raise ValueError("unstarted_count must be nonnegative")

    def release(runtime: RuntimeState) -> int:
        sync = _lane_sync(runtime, lane_id)
        if sync is None:
            return 0
        reservation = sync.reservations.get(reservation_id)
        if reservation is not None:
            refund = (
                reservation.remaining
                if unstarted_count is None
                else min(unstarted_count, reservation.remaining)
            )
            remaining = reservation.remaining - refund
            if remaining:
                sync.reservations[reservation_id] = reservation.model_copy(
                    update={"remaining": remaining}
                )
            else:
                del sync.reservations[reservation_id]
            sync.credit = (sync.credit or 0) + refund
        return max(0, sync.credit or 0)

    return _mutate_runtime(eng_dir, release)


def has_reserved_sync_credit(eng_dir: str | Path, *, lane_id: str = DEFAULT_LANE) -> bool:
    sync = _lane_sync(_read_runtime(eng_dir), lane_id)
    return bool(sync.reservations) if sync is not None else False


def commit_execution_start(
    eng_dir: str | Path,
    command: str,
    command_phase: str,
    ptt_task_id: str,
    execution_id: str,
    sync_reservation: str | None = None,
    *,
    lane_id: str = DEFAULT_LANE,
) -> tuple[int, bool, int, bool]:
    """Atomically account one launched execution once in the versioned runtime document.

    Command counting, execution-id de-duplication, and the ``COMMAND_INTERVAL``
    heartbeat always aggregate across every lane; only the per-lane sync window
    and pending batch are partitioned.
    """
    if not execution_id:
        raise ValueError("execution accounting requires an execution_id")
    if not ptt_task_id:
        raise ValueError("pending execution requires a captured active PTT task")

    phase_enum = normalize_phase(command_phase)

    def account(runtime: RuntimeState) -> tuple[int, bool, int, bool]:
        sync = _lane_or_create_sync(runtime, lane_id)
        prior = sync.execution_accounts.get(execution_id)
        if prior is None:
            consumed = False
            if sync_reservation:
                reservation = sync.reservations.get(sync_reservation)
                if reservation is None or reservation.remaining < 1:
                    raise ValueError("sync reservation is missing or exhausted")
                if reservation.remaining == 1:
                    del sync.reservations[sync_reservation]
                else:
                    sync.reservations[sync_reservation] = reservation.model_copy(
                        update={"remaining": reservation.remaining - 1}
                    )
                remaining = max(0, sync.credit or 0)
                consumed = True
            else:
                if sync.reservations:
                    raise ValueError("sync reservation still awaiting execution accounting")
                credit = sync.credit
                remaining = max(
                    0,
                    (credit if credit is not None else sync_credit_limit(command_phase)) - 1,
                )
                sync.credit = remaining

            pending = sync.pending
            commands = list(pending.commands) if pending else []
            commands.append(
                PendingCommand(
                    command=command,
                    phase=command_phase,
                    execution_id=execution_id,
                )
            )
            sync.pending = PendingBatch(
                batch_id=pending.batch_id if pending else str(uuid.uuid4()),
                commands=commands,
                phase=command_phase,
                created_at=pending.created_at if pending else timestamp(),
                ptt_task_id=(
                    pending.ptt_task_id if pending and pending.ptt_task_id else ptt_task_id
                ),
                ptt_reviewed=False,
                credit_limit=(
                    pending.credit_limit
                    if pending and pending.credit_limit
                    else sync_credit_limit(command_phase)
                ),
            )
            sync.execution_accounts[execution_id] = ExecutionAccount(
                command=command,
                phase=command_phase,
                reserved=consumed,
                accounted_at=timestamp(),
            )
        else:
            remaining = max(0, sync.credit or 0)
            consumed = prior.reserved

        counted = execution_id not in runtime.counts.execution_ids
        if counted:
            runtime.counts.commands += 1
            runtime.counts.execution_ids.append(execution_id)
            runtime.counts.last_check = LastCheck(
                command=command,
                phase=command_phase,
                at=timestamp(),
                execution_id=execution_id,
            )
        count = runtime.counts.commands
        if counted and count % COMMAND_INTERVAL == 0 and not suppresses_heartbeat(phase_enum):
            runtime.heartbeat = HeartbeatState(
                pending=True,
                reason=f"Reached {count} executed target commands. Review engagement files for drift.",
                created_at=timestamp(),
            )
        return remaining, consumed, count, counted

    return _mutate_runtime(eng_dir, account)


def clear_pending_sync(eng_dir: str | Path, *, lane_id: str = DEFAULT_LANE) -> None:
    def clear(runtime: RuntimeState) -> None:
        sync = _require_lane_sync(runtime, lane_id)
        if sync.reservations:
            raise ValueError("sync reservation still awaiting execution accounting")
        if normalize_lane(lane_id) != DEFAULT_LANE and sync.pending is None:
            raise ValueError(f"lane {normalize_lane(lane_id)!r} has no pending execution batch")
        sync.pending = None
        sync.credit = None

    _mutate_runtime(eng_dir, clear)


def has_pending_sync(eng_dir: str | Path, *, lane_id: str = DEFAULT_LANE) -> bool:
    sync = _lane_sync(_read_runtime(eng_dir), lane_id)
    return sync is not None and sync.pending is not None


def get_pending_sync(eng_dir: str | Path, *, lane_id: str = DEFAULT_LANE) -> dict[str, Any] | None:
    sync = _lane_sync(_read_runtime(eng_dir), lane_id)
    pending = sync.pending if sync is not None else None
    return pending.model_dump(mode="json", exclude_none=True) if pending else None


def rebind_pending_sync(
    eng_dir: str | Path,
    *,
    expected_batch_id: str,
    current_task_id: str,
    replacement_task_id: str,
    note: str,
    lane_id: str = DEFAULT_LANE,
) -> dict[str, Any]:
    """Rebind a completed pending batch without certifying its PTT review.

    The batch must belong to the caller's ``lane_id``; a mismatched or
    unregistered lane has no pending batch and is rejected.
    """

    def rebind(runtime: RuntimeState) -> dict[str, Any]:
        sync = _lane_sync(runtime, lane_id)
        if sync is None:
            raise ValueError(f"lane {normalize_lane(lane_id)!r} has no pending execution batch")
        pending = sync.pending
        if pending is None:
            raise ValueError("no pending execution batch")
        if pending.batch_id != expected_batch_id:
            raise ValueError(
                f"stale batch id {expected_batch_id!r}; current pending batch is {pending.batch_id!r}"
            )
        if pending.ptt_task_id != current_task_id:
            raise ValueError(
                f"current task {current_task_id!r} does not match batch task {pending.ptt_task_id!r}"
            )
        if current_task_id == replacement_task_id:
            raise ValueError("replacement task must differ from the current batch task")
        entry = RebindAuditEntry(
            timestamp=timestamp(),
            batch_id=pending.batch_id,
            old_task_id=current_task_id,
            new_task_id=replacement_task_id,
            note=note.strip(),
        )
        sync.rebind_audit.append(entry)
        sync.pending = pending.model_copy(
            update={
                "ptt_task_id": replacement_task_id,
                "ptt_reviewed": False,
                "ptt_note": None,
                "ptt_reviewed_at": None,
            }
        )
        return entry.model_dump(mode="json")

    return _mutate_runtime(eng_dir, rebind)


def register_lane(
    eng_dir: str | Path,
    *,
    lane_id: str,
    session_id: str = "",
    task_id: str | None = None,
    role: str = "worker",
) -> dict[str, Any]:
    """Register (idempotently) a non-default concurrent lane partition."""
    lane = normalize_lane(lane_id)
    if lane == DEFAULT_LANE:
        raise ValueError("the default lane is implicit and cannot be registered")

    def register(runtime: RuntimeState) -> dict[str, Any]:
        existing = runtime.lanes.get(lane)
        now = timestamp()
        if existing is None:
            entry = LaneState(
                lane_id=lane,
                session_id=session_id,
                task_id=task_id,
                role=role,
                status="active",
                updated_at=now,
            )
        else:
            if (
                existing.status == "active"
                and existing.session_id
                and session_id
                and existing.session_id != session_id
            ):
                raise ValueError(
                    f"active lane {lane!r} is already owned by session {existing.session_id!r}; "
                    f"cannot reassign to {session_id!r}"
                )
            entry = existing.model_copy(
                update={
                    "session_id": session_id or existing.session_id,
                    "task_id": task_id if task_id is not None else existing.task_id,
                    "role": role or existing.role,
                    "status": "active",
                    "updated_at": now,
                }
            )
        runtime.lanes[lane] = entry
        return entry.model_dump(mode="json")

    return _mutate_runtime(eng_dir, register)


def stop_lane(eng_dir: str | Path, lane_id: str) -> dict[str, Any]:
    """Mark a registered lane terminal, preserving its sync partition."""
    lane = normalize_lane(lane_id)

    def stop(runtime: RuntimeState) -> dict[str, Any]:
        entry = runtime.lanes.get(lane)
        if entry is None:
            raise ValueError(f"lane {lane!r} is not registered")
        entry = entry.model_copy(update={"status": "stopped", "updated_at": timestamp()})
        runtime.lanes[lane] = entry
        return entry.model_dump(mode="json")

    return _mutate_runtime(eng_dir, stop)


def get_lane(eng_dir: str | Path, lane_id: str) -> dict[str, Any] | None:
    """Return a registered lane's state, or ``None`` when unknown."""
    entry = _read_runtime(eng_dir).lanes.get(normalize_lane(lane_id))
    return entry.model_dump(mode="json") if entry is not None else None


def list_active_lanes(eng_dir: str | Path) -> list[dict[str, Any]]:
    """List registered lanes that are still active, ordered by lane id."""
    runtime = _read_runtime(eng_dir)
    lanes = [
        entry.model_dump(mode="json")
        for entry in runtime.lanes.values()
        if entry.status == "active"
    ]
    lanes.sort(key=lambda item: str(item.get("lane_id") or ""))
    return lanes


def set_heartbeat_pending(eng_dir: str | Path, reason: str) -> None:
    def mark(runtime: RuntimeState) -> None:
        runtime.heartbeat = HeartbeatState(pending=True, reason=reason, created_at=timestamp())

    _mutate_runtime(eng_dir, mark)


def clear_heartbeat_pending(eng_dir: str | Path) -> None:
    def clear(runtime: RuntimeState) -> None:
        runtime.heartbeat.pending = False
        runtime.heartbeat.reason = None

    _mutate_runtime(eng_dir, clear)


def has_heartbeat_pending(eng_dir: str | Path) -> bool:
    return _read_runtime(eng_dir).heartbeat.pending


def get_heartbeat_reason(eng_dir: str | Path) -> str | None:
    return _read_runtime(eng_dir).heartbeat.reason


def read_counts(eng_dir: str | Path) -> dict[str, int]:
    counts = _read_runtime(eng_dir).counts
    return {"commands": counts.commands, "messages": counts.messages}


def tick_message(eng_dir: str | Path) -> int:
    def tick(runtime: RuntimeState) -> int:
        runtime.counts.messages += 1
        return runtime.counts.messages

    for attempt in range(3):
        try:
            return _mutate_runtime(eng_dir, tick)
        except OSError:
            if attempt == 2:
                raise
            time.sleep(0.02 * (attempt + 1))
    raise RuntimeError("unreachable")
