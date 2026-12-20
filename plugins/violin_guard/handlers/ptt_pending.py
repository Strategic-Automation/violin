"""Phase and history validation shared by pending-batch review and rebinding."""

from __future__ import annotations

from typing import Any

from ..core.engagement import ptt
from ..core.evidence.history import history_contains
from .base import _running_background_command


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
