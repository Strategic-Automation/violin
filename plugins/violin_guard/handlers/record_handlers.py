"""Record handlers for coverage and methodology dispositions."""

from __future__ import annotations

from ..core.engagement import dispositions
from .base import _json, _serialize_errors


@_serialize_errors
def handle_record_dispositions(args, **kwargs):
    """Record or update 1-25 coverage matrix or methodology gate dispositions."""
    document = str(args["document"])
    updated = dispositions.record_dispositions(
        args["eng_dir"],
        document=document,
        entries=args["entries"],
    )
    return _json("ok", document=document, updated=updated)
