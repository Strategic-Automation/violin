"""Engagement continuity checkpoint tool handler."""

from __future__ import annotations

from ..core.engagement import continuity
from .base import _json, _serialize_errors


@_serialize_errors
def handle_record_checkpoint(args: dict, **kwargs) -> str:
    """Persist an authoritative continuity checkpoint and phase summary."""
    result = continuity.record_checkpoint(
        args.get("eng_dir", ""),
        summary=args.get("summary", ""),
        open_items=args.get("open_items") or [],
        next_action=args.get("next_action", ""),
        completed_highlights=args.get("completed_highlights") or [],
        expected_phase=args.get("expected_phase") or "",
        expected_task_id=args.get("expected_task_id") or "",
        expected_revision=args.get("expected_revision"),
    )
    extra = {"active_lanes": result["active_lanes"]} if result.get("active_lanes") else {}
    return _json(
        "ok",
        revision=result["revision"],
        phase_current=result["phase_current"],
        active_task_id=result["active_task_id"],
        engagement_state=result["engagement_state"],
        checkpoint_path=result["checkpoint_path"],
        summary_path=result["summary_path"],
        **extra,
    )
