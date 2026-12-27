"""Phase and history validation shared by pending-batch review and rebinding."""

from __future__ import annotations

from typing import Any

from ..core.engagement import ptt, sessions, state
from ..core.evidence.history import history_contains
from .base import _running_background_command


def resolve_lane_id(args: dict[str, Any], kwargs: dict[str, Any]) -> str:
    """Resolve the caller's lane strictly from trusted runtime ``kwargs``.

    Never trusts model-controlled ``args["lane_id"]`` so a child session cannot
    impersonate the default or another worker's lane.
    """
    if isinstance(kwargs, dict):
        if kwargs.get("lane_id") is not None:
            value = str(kwargs.get("lane_id")).strip()
            if value:
                return value
        trusted_session = str(kwargs.get("session_id") or "").strip()
        eng_dir = str((args or {}).get("eng_dir") or "").strip()
        if trusted_session and eng_dir:
            return sessions.lane_for_session(eng_dir, trusted_session)
    return state.DEFAULT_LANE


def owned_active_tasks(
    eng_dir: str, task_id: str, *, tasks: list[ptt.PttTask] | None = None
) -> set[str] | None:
    """Task ids a review/rebind may legitimately leave active across concurrent lanes."""
    lanes = state.list_active_lanes(eng_dir)
    if not lanes:
        return None
    owned = {str(lane.get("task_id") or "") for lane in lanes if lane.get("task_id")}
    owned.add(task_id)
    default_task = ptt.resolve_lane_task(eng_dir, state.DEFAULT_LANE, tasks=tasks)
    if default_task is not None:
        owned.add(default_task.id)
    return owned


def validate_pending_phases(task: ptt.PttTask, pending: dict[str, Any], *, task_label: str) -> None:
    """Reject incompatible command phases with the caller's existing task label."""
    phases = {
        str(item.get("phase") or pending.get("phase") or "")
        for item in pending.get("commands") or []
    } - {""}
    incompatible = sorted(phase for phase in phases if not ptt.task_matches_phase(task, phase))
    if incompatible:
        raise ValueError(
            f"{task_label} {task.id!r} is not phase-compatible with " + ", ".join(incompatible)
        )


def validate_pending_history(
    eng_dir: str,
    pending: dict[str, Any],
    *,
    allow_running_background: bool = False,
    wait_hint: str = "wait for execution completion before review",
) -> None:
    """Ensure every pending command is recorded in exact history."""
    for item in pending.get("commands") or []:
        command = str(item.get("command") or "") if isinstance(item, dict) else str(item or "")
        if command and not history_contains(eng_dir, command):
            if allow_running_background and _running_background_command(eng_dir, command):
                continue
            raise ValueError(f"pending command not yet in exact history: {command!r}; {wait_hint}")
