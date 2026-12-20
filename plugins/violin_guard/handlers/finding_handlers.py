"""Generic receipt-backed finding submission handler."""

from __future__ import annotations

from ..core.evidence import findings
from .base import _json, _serialize_errors


@_serialize_errors
def handle_submit_finding(args: dict, **kwargs) -> str:
    result = findings.submit_finding(
        args["eng_dir"],
        title=args["title"],
        severity=args["severity"],
        summary=args["summary"],
        receipt_paths=args["receipt_paths"],
        evidence_paths=args.get("evidence_paths") or [],
        supersedes=args.get("supersedes"),
    )
    warnings = list(result.get("warnings") or [])
    bundling = list(result.get("bundling_warnings") or [])
    # Sealed files a cited receipt no longer authenticates. Per-file semantics
    # keep the finding valid on its intact evidence, but the stale paths are
    # reported so the operator sees which sealed artifacts went stale.
    stale_evidence = list(result.get("stale_evidence") or [])
    extra: dict[str, object] = {}
    if bundling:
        extra["bundling_warnings"] = bundling
        extra["atomic_hint"] = (
            "Possible bundled finding detected. Split into one standalone "
            "violin_submit_finding call per distinct endpoint, HTTP method, "
            "parameter, or root cause before closing REPORTING."
        )
    return _json(
        "ok",
        finding_id=result["finding_id"],
        status=result["status"],
        claim_validation="not_assessed",
        duplicate=result["duplicate"],
        updated_existing=bool(result["duplicate"]),
        match_basis=result.get("match_basis") or "",
        previous_title=result.get("previous_title") or "",
        receipt_validation=result["receipt_validation"],
        stale_evidence=stale_evidence,
        stale_evidence_count=len(stale_evidence),
        evidence_complete=not warnings,
        warnings=warnings,
        **extra,
    )
