"""Record handlers for coverage and methodology dispositions."""

from __future__ import annotations

from ..core.engagement import dispositions
from .base import _json, _serialize_errors


@_serialize_errors
def handle_record_dispositions(args, **kwargs):
    """Record or update 1-25 coverage matrix or methodology gate dispositions."""
    document = str(args.get("document") or "")
    rejected: list[dict] = []
    updated = dispositions.record_dispositions(
        args.get("eng_dir", ""),
        document=document,
        entries=args.get("entries"),
        allow_partial=bool(args.get("allow_partial", False)),
        rejected_out=rejected,
    )
    extra = {"rejected": rejected} if rejected else {}
    return _json("ok", document=document, updated=updated, **extra)
