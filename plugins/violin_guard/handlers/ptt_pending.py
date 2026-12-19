"""Phase compatibility shared by pending-batch review and rebinding."""

from __future__ import annotations

from typing import Any

from ..core.engagement import ptt, state


def resolve_lane_id(args: dict[str, Any], kwargs: dict[str, Any]) -> str:
    """Resolve the caller's lane, preferring trusted ``kwargs`` over request args."""
    for source in (kwargs, args):
        if isinstance(source, dict) and source.get("lane_id") is not None:
            value = str(source.get("lane_id")).strip()
            if value:
                return value
    return state.DEFAULT_LANE


def owned_active_tasks(eng_dir: str, task_id: str) -> set[str] | None:
    """Task ids a review/rebind may legitimately leave active across concurrent lanes."""
    lanes = state.list_active_lanes(eng_dir)
    if not lanes:
        return None
    owned = {str(lane.get("task_id") or "") for lane in lanes if lane.get("task_id")}
    owned.add(task_id)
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
