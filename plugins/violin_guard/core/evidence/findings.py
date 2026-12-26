"""Receipt-backed structured findings and deterministic report rendering."""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from ...core import schemas
from ...core.engagement import state
from ...core.evidence import receipt_integrity
from ..results import GuardResult
from . import finding_reports
from .finding_fingerprint import compute_finding_fingerprint

FINDINGS_PATH = Path("evidence/findings.jsonl")


class _ReadableFindingRecord(schemas.FindingRecordModel):
    """Read v1 records written before the caps; never use this model for new writes."""

    receipt_paths: list[str] = Field(..., min_length=1)
    evidence_paths: list[str] = Field(default_factory=list)


def _store_path(engagement: Path) -> Path:
    return engagement / FINDINGS_PATH


def _identity(title: str) -> str:
    """Fallback finding identity when a deterministic fingerprint is unavailable.

    The evidence set is deliberately not part of the identity, so attaching a
    stronger proof to a claim updates that claim instead of filing a second one.
    """
    return title.strip().casefold()


def _record_fingerprint(title: str, summary: str, stored_fp: str = "") -> str:
    if stored_fp:
        return stored_fp
    return compute_finding_fingerprint(title=title, summary=summary)


_SLASH_METHODS_RE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*/\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b",
    re.IGNORECASE,
)
_TITLE_PATH_RE = re.compile(r"(?<![A-Za-z0-9._-])/(?:[A-Za-z0-9._~{}-]+/)+[A-Za-z0-9._~{}-]*")
_PLURAL_SURFACE_RE = re.compile(r"\b(?:parameters|params|endpoints|routes)\b", re.IGNORECASE)
_COMMA_AND_LIST_RE = re.compile(
    r"\b[A-Za-z0-9_-]+,\s+[A-Za-z0-9_-]+(?:,\s*[A-Za-z0-9_-]+)*,?\s+and\s+[A-Za-z0-9_-]+\b"
)
_SLASH_PAREN_RE = re.compile(r"\([a-z0-9_-]+/[a-z0-9_-]+(?:/[a-z0-9_-]+)*(?:\s+[^)]*)?\)")
_CONJOINED_AFTER_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9._-])/(?:[A-Za-z0-9._~{}-]+/)+[A-Za-z0-9._~{}-]+\s+(?:and|&)\s+"
    r"(?!via\b|in\b|on\b|to\b|the\b|a\b|an\b|when\b|with\b|is\b|are\b|allows?\b|"
    r"exposes?\b|returns?\b|grants?\b|leads?\b|enables?\b|results?\b|discloses?\b|"
    r"bypasses?\b|accepted?\b|accessible\b|unauthenticated\b|missing\b)[A-Za-z0-9._~{}-]+",
    re.IGNORECASE,
)


def _is_credential_pair(match_text: str) -> bool:
    """A bare ``(user/pass)`` pair names one credential, not multiple surfaces."""
    inner = match_text[1:-1].strip()
    if not inner or any(ch.isspace() for ch in inner):
        return False
    parts = inner.split("/")
    return len(parts) == 2 and bool(parts[0]) and parts[0].casefold() == parts[1].casefold()


def bundling_warnings(title: str) -> list[str]:
    """Flag generic signs that a finding title bundles multiple distinct flaws."""
    text = (title or "").strip()
    if not text:
        return []
    found: list[str] = []
    if _SLASH_METHODS_RE.search(text):
        found.append("title combines multiple HTTP methods")
    paths = list(dict.fromkeys(m.rstrip("/").lower() for m in _TITLE_PATH_RE.findall(text)))
    if len(paths) >= 2:
        found.append(f"title names {len(paths)} distinct paths ({', '.join(paths[:4])})")
    elif _CONJOINED_AFTER_PATH_RE.search(text):
        found.append("title conjoins a path with a second endpoint or sibling surface")
    slash_paren = [
        match.group(0)
        for match in _SLASH_PAREN_RE.finditer(text)
        if not _is_credential_pair(match.group(0))
    ]
    if slash_paren:
        found.append(
            "title groups multiple slash-separated items in parentheses "
            f"({', '.join(slash_paren[:3])})"
        )
    if _PLURAL_SURFACE_RE.search(text):
        found.append("title uses plural target surface nouns (parameters/params/endpoints/routes)")
    if _COMMA_AND_LIST_RE.search(text):
        found.append("title lists three or more items together")
    return found


def _load_findings_unlocked(
    engagement: Path, *, include_retracted: bool = False
) -> list[dict[str, Any]]:
    """Load canonical finding records without acquiring the store lock."""
    path = _store_path(engagement)
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{FINDINGS_PATH}:{line_number}: invalid JSON") from exc
        try:
            record = _ReadableFindingRecord.model_validate(value).model_dump()
        except ValueError as exc:
            raise ValueError(f"{FINDINGS_PATH}:{line_number}: invalid finding record") from exc
        if record.get("status") == "retracted":
            if include_retracted:
                records.append(record)
            continue
        identity = _identity(str(record.get("title") or ""))
        fp = _record_fingerprint(
            str(record.get("title") or ""),
            str(record.get("summary") or ""),
            str(record.get("fingerprint") or ""),
        )
        if identity in seen or (fp and fp in seen):
            continue  # a duplicate written before the store became one record per vulnerability
        seen.add(identity)
        if fp:
            seen.add(fp)
        records.append(record)
    return records


def load_findings(eng_dir: str | Path, *, include_retracted: bool = False) -> list[dict[str, Any]]:
    """Load one canonical record per active vulnerability (or all with ``include_retracted``)."""
    engagement = state.resolve_eng_dir(eng_dir)
    path = _store_path(engagement)
    if not path.is_file():
        return []
    with state.lock_file(path):
        return _load_findings_unlocked(engagement, include_retracted=include_retracted)


def _next_finding_id(records: list[dict[str, Any]]) -> str:
    numbers = [
        int(value.removeprefix("FIND-"))
        for record in records
        if (value := str(record.get("finding_id") or "")).startswith("FIND-")
        and value.removeprefix("FIND-").isdigit()
    ]
    return f"FIND-{max(numbers, default=0) + 1:03d}"


def _stale_evidence_error(paths: Collection[str]) -> ValueError:
    """Explain that cited evidence no longer matches the receipt that sealed it."""
    return ValueError(
        f"has changed evidence: {', '.join(paths)} no longer matches the digest "
        "in this receipt (the bytes changed, the file was removed, or it is not a "
        "regular file). Existing signatures are preserved; re-run the probe to "
        "produce evidence and a receipt that authenticate the current bytes."
    )


def _resolve_receipt(
    engagement: Path, receipt_path: str
) -> tuple[dict[str, Any], receipt_integrity.EvidenceState] | None:
    """Read and verify the runtime receipt at ``receipt_path``.

    Returns ``None`` when the path does not name a regular execution JSON file
    beneath ``evidence/executions``; read/verify errors from a valid-looking
    path propagate to the caller.
    """
    try:
        candidate = state.resolve_confined_path(
            engagement,
            receipt_path,
            subdir="evidence/executions",
            reject_symlinks=True,
            require_regular_file=True,
        )
    except state.ConfinedPathError:
        return None
    if candidate.suffix.lower() != ".json":
        return None
    receipt = state.read_json(candidate)
    evidence = receipt_integrity.verify_runtime_receipt(receipt, engagement)
    return receipt, evidence


def verify_finding_receipt(
    engagement: Path, receipt_path: str
) -> tuple[dict[str, Any], receipt_integrity.EvidenceState]:
    """Verify a finding's execution receipt is confined, reviewable, and authentic."""
    resolved = _resolve_receipt(engagement, receipt_path)
    if resolved is None:
        raise ValueError("receipt_paths must name execution JSON files beneath evidence/executions")
    receipt, evidence = resolved
    if receipt.get("status") not in receipt_integrity.REVIEWABLE_RECEIPT_STATUSES:
        raise ValueError(f"receipt did not execute to a reviewable result: {receipt_path}")
    if receipt.get("exit_code") is None:
        raise ValueError(f"receipt has no exit status: {receipt_path}")
    if not evidence.authenticated:
        if evidence.stale:
            raise _stale_evidence_error(evidence.stale)
        raise ValueError(f"receipt contains no authenticated evidence: {receipt_path}")
    return receipt, evidence


_verified_receipt = verify_finding_receipt


def _find_sealing_receipts(engagement: Path, normalized: str, limit: int = 3) -> list[str]:
    """Return up to ``limit`` execution receipts that currently seal ``normalized``."""
    receipt_root = engagement / "evidence" / "executions"
    if not receipt_root.is_dir():
        return []
    matches: list[str] = []
    for candidate in sorted(receipt_root.glob("*.json")):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            receipt = state.read_json(candidate)
            evidence = receipt_integrity.verify_runtime_receipt(receipt, engagement)
        except (OSError, ValueError):
            continue
        authenticated = {path.relative_to(engagement).as_posix() for path in evidence.authenticated}
        if normalized in authenticated:
            matches.append(candidate.relative_to(engagement).as_posix())
            if len(matches) >= limit:
                break
    return matches


def _verified_evidence_files(
    engagement: Path,
    evidence_paths: list[str],
    authenticated_paths: set[str],
    stale_paths: Collection[str] = (),
) -> list[str]:
    """Resolve decisive-evidence files authenticated by the cited receipts."""
    valid: list[str] = []
    unbound: list[str] = []
    evidence_root = (engagement / "evidence").resolve()
    receipt_root = (evidence_root / "executions").resolve()
    for value in dict.fromkeys(evidence_paths):
        try:
            candidate = state.resolve_confined_path(
                engagement,
                value,
                subdir="evidence",
                reject_symlinks=True,
                require_regular_file=True,
                require_nonempty=True,
            )
        except state.ConfinedPathError as exc:
            raise ValueError("evidence_paths must name non-empty files beneath evidence/") from exc
        if candidate.is_relative_to(receipt_root) and candidate.suffix.lower() == ".json":
            raise ValueError(
                "execution receipts are not decisive evidence; cite them via receipt_paths"
            )
        normalized = candidate.relative_to(engagement).as_posix()
        if normalized not in authenticated_paths:
            if normalized in stale_paths:
                raise _stale_evidence_error([normalized])
            sealers = _find_sealing_receipts(engagement, normalized)
            hint = (
                f" (sealed by: {', '.join(sealers)} — add the sealing receipt path to receipt_paths)"
                if sealers
                else " (include the receipt that sealed this file)"
            )
            unbound.append(f"{normalized!r}{hint}")
            continue
        valid.append(normalized)
    if unbound:
        raise ValueError(
            "evidence_paths must be authenticated by an execution receipt cited in "
            f"receipt_paths; unbound evidence: {'; '.join(unbound)}"
        )
    return valid


_STATUS_LINE_RE = re.compile(rb"HTTP/\d[\x20-\x7e]*", re.I)
_HEADER_LINE_RE = re.compile(rb"[A-Za-z][A-Za-z0-9-]*:[ \t]*\S")
_LABEL_LINE_RE = re.compile(rb"^\s*={2,}.*={2,}\s*$", re.M)


def _head_has_http_bytes(head: bytes) -> bool:
    """True when decisive HTTP response bytes follow the last status line.

    Status-only captures (e.g. a probe closed with ``grep '^HTTP'``) prove the
    request happened but carry no response content: after the last status line
    there are only further status lines, ``=== label ===`` echo markers, and
    whitespace. Real proof shows a header line (``name: value``) or body bytes.
    """
    matches = list(_STATUS_LINE_RE.finditer(head))
    if not matches:
        return False
    tail = head[matches[-1].end() :]
    if _HEADER_LINE_RE.search(tail):
        return True
    cleaned = _LABEL_LINE_RE.sub(b"", tail)
    cleaned = _STATUS_LINE_RE.sub(b"", cleaned)
    return bool(re.sub(rb"[\s\x00-\x1f]+", b"", cleaned))


def _proof_byte_warnings(
    engagement: Path,
    verified_paths: list[str],
    saved_evidence: list[str],
) -> list[str]:
    """Warn (never block) when a finding's proof chain lacks HTTP response bytes.

    A receipt whose stdout shows only status lines proves the request happened
    but carries no response content. Attaching the saved probe file via
    ``evidence_paths`` restores the decisive bytes to the proof chain.
    """
    has_status_line = False
    for relative in [*verified_paths, *saved_evidence]:
        path = engagement / relative
        try:
            with path.open("rb") as handle:
                head = handle.read(4096)
        except OSError:
            continue
        if _head_has_http_bytes(head):
            return []
        if _STATUS_LINE_RE.search(head):
            has_status_line = True
    lead = (
        "finding proof carries status codes but no literal HTTP response/status "
        "line or headers; status-only output does not establish the claim."
        if has_status_line
        else "finding proof carries no literal HTTP response/status line or headers; "
        "status-only output does not establish the claim."
    )
    return [
        f"{lead} This warning does not block submission. Attach an authenticated "
        "saved response file via evidence_paths, or make one decisive curl -isS "
        "request through violin_exec and cite its receipt. Automatic -i capture "
        "applies only to supported shell HTTP clients, not arbitrary Python or "
        "other scripts."
    ]


def submit_finding(
    eng_dir: str | Path,
    *,
    title: str,
    severity: str,
    summary: str,
    receipt_paths: list[str],
    evidence_paths: list[str] | None = None,
    supersedes: str | None = None,
    status: Literal["validated", "retracted"] = "validated",
) -> dict[str, Any]:
    """Persist one engagement finding (or receipt-backed retraction) with authenticated evidence."""
    retracting = status == "retracted"
    if retracting and not supersedes:
        raise ValueError("status='retracted' requires supersedes='FIND-NNN'")
    if not retracting:
        bundling = bundling_warnings(title)
        if bundling:
            raise ValueError(
                "Bundled finding rejected — submit one standalone violin_submit_finding call "
                "per distinct endpoint, HTTP method, parameter, or root cause: "
                + "; ".join(bundling)
            )
    engagement = state.resolve_eng_dir(eng_dir)
    normalized_receipts = list(
        dict.fromkeys(value.strip() for value in receipt_paths if value.strip())
    )
    verified_paths: list[str] = []
    stale_paths: set[str] = set()
    execution_ids: list[str] = []
    for receipt_path in normalized_receipts:
        receipt, evidence = verify_finding_receipt(engagement, receipt_path)
        execution_ids.append(str(receipt.get("execution_id") or ""))
        verified_paths.extend(
            path.relative_to(engagement).as_posix() for path in evidence.authenticated
        )
        stale_paths.update(evidence.stale)

    evidence_paths = list(evidence_paths or [])
    if not evidence_paths and verified_paths:
        # Derive authenticated evidence directly from receipts so callers cannot drift.
        evidence_paths = list(dict.fromkeys(verified_paths))
    saved_evidence = _verified_evidence_files(
        engagement,
        evidence_paths,
        set(verified_paths),
        stale_paths,
    )

    store = _store_path(engagement)
    with state.workflow_lock(engagement), state.lock_file(store):
        records = _load_findings_unlocked(engagement, include_retracted=True)
        fingerprint = compute_finding_fingerprint(title=title, summary=summary)
        match_basis = ""
        index = None
        if supersedes:
            for position, stored in enumerate(records):
                if str(stored.get("finding_id") or "") == supersedes:
                    index, match_basis = position, "supersedes"
                    break
            if index is None:
                raise ValueError(
                    f"supersedes target {supersedes!r} was not found "
                    "(check evidence/findings.jsonl; identical or matching-fingerprint entries are merged on load)"
                )
            if retracting and records[index].get("status") == "retracted":
                raise ValueError(f"finding {supersedes!r} is already retracted")
            if not retracting:
                for position, stored in enumerate(records):
                    if position == index or stored.get("status") == "retracted":
                        continue
                    stored_title = str(stored.get("title") or "")
                    stored_fp = _record_fingerprint(
                        stored_title,
                        str(stored.get("summary") or ""),
                        str(stored.get("fingerprint") or ""),
                    )
                    if _identity(stored_title) == _identity(title) or (
                        fingerprint and stored_fp == fingerprint
                    ):
                        other_id = str(stored.get("finding_id") or "")
                        raise ValueError(
                            f"cannot supersede {supersedes!r}: title/fingerprint conflicts with "
                            f"existing finding {other_id!r}"
                        )
        if index is None:
            for position, stored in enumerate(records):
                if stored.get("status") == "retracted":
                    continue
                if _identity(str(stored.get("title") or "")) == _identity(title):
                    index, match_basis = position, "title"
                    break
                stored_fp = _record_fingerprint(
                    str(stored.get("title") or ""),
                    str(stored.get("summary") or ""),
                    str(stored.get("fingerprint") or ""),
                )
                if fingerprint and stored_fp == fingerprint:
                    index, match_basis = position, "fingerprint"
                    break
        previous = records[index] if index is not None else {}
        replacing = match_basis == "supersedes"
        record = {
            "schema_version": 1,
            "finding_id": previous.get("finding_id") or _next_finding_id(records),
            "title": title.strip(),
            "severity": severity,
            "summary": summary.strip(),
            "status": status,
            "receipt_paths": (
                normalized_receipts
                if replacing
                else list(dict.fromkeys([*previous.get("receipt_paths", ()), *normalized_receipts]))
            ),
            "evidence_paths": (
                saved_evidence
                if replacing
                else list(dict.fromkeys([*previous.get("evidence_paths", ()), *saved_evidence]))
            ),
            "execution_ids": (
                execution_ids
                if replacing
                else list(dict.fromkeys([*previous.get("execution_ids", ()), *execution_ids]))
            ),
            "created_at": previous.get("created_at") or datetime.now(UTC).isoformat(),
            "engagement_id": engagement.name,
            "fingerprint": fingerprint
            if replacing
            else (previous.get("fingerprint") or fingerprint),
        }
        record = schemas.FindingRecordModel.model_validate(record).model_dump()
        if index is None:
            records.append(record)
        else:
            records[index] = record
        state.ensure_dir(store.parent)
        state.atomic_text(
            store,
            "".join(
                json.dumps(stored, ensure_ascii=False, sort_keys=True) + "\n" for stored in records
            ),
        )
        return {
            **record,
            "duplicate": index is not None,
            "match_basis": match_basis,
            "previous_title": str(previous.get("title") or "") if index is not None else "",
            "receipt_validation": "verified",
            # Sealed files a cited receipt can no longer vouch for (bytes changed,
            # removed, or replaced). Authentication is per file, so these never
            # block a finding that rests on intact evidence — but closeout and the
            # verification response surface them instead of hiding the staleness.
            "stale_evidence": sorted(stale_paths),
            "warnings": _proof_byte_warnings(engagement, verified_paths, record["evidence_paths"]),
        }


def generate_findings_yaml(eng_dir: str | Path, *, force: bool = False) -> Path:
    engagement = state.resolve_eng_dir(eng_dir)
    return finding_reports.generate_findings_yaml(
        engagement, load_findings(engagement), force=force
    )


def generate_report_md(eng_dir: str | Path, *, target: str, force: bool = False) -> Path:
    engagement = state.resolve_eng_dir(eng_dir)
    return finding_reports.generate_report_md(
        engagement, load_findings(engagement), target=target, force=force
    )


def _collect_stale_evidence(engagement: Path, records: list[dict[str, Any]]) -> list[str]:
    """Verify cited receipts when signing is active and return sorted stale sealed paths."""
    if receipt_integrity.receipt_signing_diagnostic() is not None:
        return []
    seen_receipts: set[str] = set()
    stale: set[str] = set()
    for record in records:
        for receipt_path in record.get("receipt_paths") or ():
            normalized = str(receipt_path).strip()
            if not normalized or normalized in seen_receipts:
                continue
            seen_receipts.add(normalized)
            resolved = _resolve_receipt(engagement, normalized)
            if resolved is None:
                continue
            _, evidence = resolved
            stale.update(evidence.stale)
    return sorted(stale)


def generate_closeout(eng_dir: str | Path, *, target: str, force: bool = False) -> GuardResult:
    """Generate both closeout artifacts with the existing CLI result contract."""
    result = GuardResult()
    try:
        engagement = state.resolve_eng_dir(eng_dir)
        records = load_findings(engagement)
        # Verify active runtime receipts before writing closeout outputs.
        stale_paths = _collect_stale_evidence(engagement, records)
        yaml_path = finding_reports.generate_findings_yaml(engagement, records, force=force)
        report_path = finding_reports.generate_report_md(
            engagement, records, target=target, force=force
        )
    except (OSError, ValueError) as exc:
        result.add_error(str(exc))
        return result
    result.add_info(f"wrote {yaml_path}")
    result.add_info(f"wrote {report_path}")
    if stale_paths:
        result.add_info(f"stale_evidence_count={len(stale_paths)} ({', '.join(stale_paths)})")
    return result


__all__ = [
    "generate_closeout",
    "FINDINGS_PATH",
    "generate_findings_yaml",
    "generate_report_md",
    "load_findings",
    "submit_finding",
    "verify_finding_receipt",
]
