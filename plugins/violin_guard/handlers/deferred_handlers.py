"""Deferred testing tool handler."""

from __future__ import annotations

from typing import Any

from ..core.engagement import deferred
from .base import _json, _serialize_errors


@_serialize_errors
def handle_manage_deferred(args: dict[str, Any], **kwargs: Any) -> str:
    """Record, reactivate, resolve, or list deferred testing records."""
    eng_dir = str(args.get("eng_dir") or "").strip()
    if not eng_dir:
        raise ValueError("eng_dir is required")

    action = str(args.get("action") or "").strip().upper()
    if action == "RECORD":
        record = deferred.record_deferred(
            eng_dir,
            reason=str(args.get("reason") or ""),
            activate_when=args.get("activate_when") or {},
            evidence=list(args.get("evidence") or []),
            coverage_key=str(args.get("coverage_key") or ""),
            hypothesis_id=str(args.get("hypothesis_id") or ""),
            task_id=str(args.get("task_id") or ""),
            origin_phase=str(args.get("origin_phase") or ""),
            origin_task_id=str(args.get("origin_task_id") or ""),
            target_phase=str(args.get("target_phase") or ""),
            required_authorization=str(args.get("required_authorization") or ""),
        )
        return _json(
            "ok",
            action="RECORD",
            record=record,
            summary=deferred.deferred_status_summary(eng_dir),
        )

    if action == "REACTIVATE":
        outcome = deferred.reactivate_deferred(
            eng_dir,
            deferred_id=str(args.get("id") or ""),
            capability=str(args.get("capability") or ""),
            target=str(args.get("target") or ""),
            evidence=list(args.get("evidence") or []),
            detail=str(args.get("detail") or ""),
        )
        return _json(
            "ok",
            action="REACTIVATE",
            **outcome,
            summary=deferred.deferred_status_summary(eng_dir),
        )

    if action == "RESOLVE":
        record = deferred.resolve_deferred(
            eng_dir,
            deferred_id=str(args.get("id") or ""),
            resolution_outcome=str(args.get("resolution_outcome") or ""),
            resolution_evidence=list(args.get("resolution_evidence") or []),
        )
        return _json(
            "ok",
            action="RESOLVE",
            record=record,
            summary=deferred.deferred_status_summary(eng_dir),
        )

    if action == "LIST":
        items = deferred.list_deferred(
            eng_dir,
            status=args.get("status"),
            capability=args.get("capability"),
            deferred_id=str(args.get("id") or ""),
        )
        return _json(
            "ok",
            action="LIST",
            items=items,
            summary=deferred.deferred_status_summary(eng_dir),
        )

    raise ValueError(
        f"unsupported action {action!r}; expected RECORD, REACTIVATE, RESOLVE, or LIST"
    )


__all__ = ["handle_manage_deferred"]
