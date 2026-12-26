"""Batch validation and atomic persistence for coverage and methodology dispositions."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from ..schema_base import MAX_RECORD_BATCH_SIZE
from . import state
from .depth_profiles import (
    expand_coverage_obligations,
    load_assessment_depth,
    required_methodology_gates,
)
from .disposition_policy import (
    disposition_entry_errors,
    evidence_reference_path_errors,
)

__all__ = ["record_dispositions"]

_DOCUMENT_TARGETS: dict[str, tuple[Path, str]] = {
    "coverage": (Path("state") / "coverage-matrix.yaml", "coverage"),
    "methodology": (Path("state") / "methodology-gates.yaml", "gates"),
}


def _load_disposition_mapping(
    doc_path: Path, section_key: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load an existing disposition YAML document and its flat section mapping."""
    if doc_path.is_dir():
        raise ValueError(f"{doc_path.name} is a directory, expected a YAML file")
    if not doc_path.exists():
        return {}, {}
    try:
        parsed = yaml.safe_load(doc_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML in {doc_path.name}: {exc}") from exc
    if parsed is None:
        doc_data: dict[str, Any] = {}
    elif isinstance(parsed, dict):
        doc_data = dict(parsed)
    else:
        raise ValueError(f"{doc_path.name} must contain a YAML mapping")

    raw_section = doc_data.get(section_key)
    if raw_section is None:
        entries: dict[str, Any] = {}
    elif isinstance(raw_section, dict):
        entries = dict(raw_section)
    else:
        raise ValueError(f"{doc_path.name} must contain a '{section_key}:' mapping")
    return doc_data, entries


def _accepted_keys(eng_path: Path, document: str, existing_entries: dict[str, Any]) -> set[str]:
    """Return the canonical lowercased keys accepted for ``document``."""
    existing_keys = {str(key).strip().lower() for key in existing_entries if str(key).strip()}
    if document == "methodology":
        depth = load_assessment_depth(eng_path)
        return set(required_methodology_gates(depth)) | existing_keys

    scope_path = eng_path / "scope" / "scope.yaml"
    scope_data: dict[str, Any] = {}
    if scope_path.is_file():
        try:
            loaded = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ValueError(f"invalid YAML in scope.yaml: {exc}") from exc
        if isinstance(loaded, dict):
            scope_data = loaded
    expansion = expand_coverage_obligations(eng_path, scope_data)
    obligations = set(expansion.obligation_keys)
    return obligations if obligations else existing_keys


def _normalize_entry_payload(item: dict[str, Any], status: str, reason: str) -> dict[str, Any]:
    """Build the stored YAML mapping for a single disposition entry."""
    payload: dict[str, Any] = {"status": status, "evidence_or_reason": reason}
    raw_disposition = item.get("result_disposition")
    if raw_disposition is not None:
        cleaned_disp = str(raw_disposition).strip().lower()
        if cleaned_disp:
            payload["result_disposition"] = cleaned_disp
    raw_confidence = item.get("negative_confidence")
    if raw_confidence is not None:
        if hasattr(raw_confidence, "model_dump"):
            payload["negative_confidence"] = raw_confidence.model_dump()
        elif isinstance(raw_confidence, dict):
            payload["negative_confidence"] = dict(raw_confidence)
        else:
            payload["negative_confidence"] = raw_confidence
    return payload


def _validate_batch(
    eng_path: Path,
    document: str,
    entries: Sequence[dict[str, Any]],
    accepted_keys: set[str],
    *,
    require_corroboration: bool = False,
    allow_partial: bool = False,
) -> tuple[list[tuple[int, str, dict[str, Any]]], list[dict[str, Any]]]:
    """Validate batch items, rejecting all on error unless ``allow_partial`` is set."""
    seen_keys: dict[str, int] = {}
    validated: list[tuple[int, str, dict[str, Any]]] = []
    rejected: list[dict[str, Any]] = []
    errors: list[str] = []

    def _reject(index: int, key: str, message: str) -> None:
        errors.append(message)
        rejected.append({"index": index, "key": key, "error": message})

    for index, item in enumerate(entries):
        if not isinstance(item, dict):
            _reject(index, "", f"entries[{index}]: expected an object")
            continue
        raw_key = str(item.get("key") or "")
        normalized_key = raw_key.strip().lower()
        if not normalized_key:
            _reject(
                index, raw_key, f"entries[{index}] ({raw_key!r}): disposition key must not be empty"
            )
            continue
        if normalized_key in seen_keys:
            first_index = seen_keys[normalized_key]
            _reject(
                index,
                normalized_key,
                f"entries[{index}] ({normalized_key!r}): duplicate disposition key in batch "
                f"(already provided at entries[{first_index}])",
            )
            continue
        seen_keys[normalized_key] = index

        if normalized_key not in accepted_keys:
            accepted_display = (
                ", ".join(sorted(accepted_keys)) if accepted_keys else "(none declared)"
            )
            _reject(
                index,
                normalized_key,
                f"entries[{index}] ({normalized_key!r}): unknown {document} key; "
                f"accepted keys: {accepted_display}",
            )
            continue

        status = str(item.get("status") or "").strip().lower()
        reason = str(item.get("evidence_or_reason") or "").strip()
        # Non-pending entries are path-checked inside disposition_entry_errors;
        # pending entries skip that call, so validate their evidence path here.
        if status == "pending" and reason:
            path_errors = evidence_reference_path_errors(normalized_key, reason, eng_path)
            if path_errors:
                _reject(
                    index,
                    normalized_key,
                    f"entries[{index}] ({normalized_key!r}): {path_errors[0]}",
                )
                continue

        entry_payload = _normalize_entry_payload(item, status, reason)
        if status != "pending":
            entry_errors = disposition_entry_errors(
                normalized_key,
                entry_payload,
                eng_dir=eng_path,
                require_corroboration=require_corroboration,
            )
            if entry_errors:
                _reject(
                    index,
                    normalized_key,
                    f"entries[{index}] ({normalized_key!r}): {'; '.join(entry_errors)}",
                )
                continue

        validated.append((index, normalized_key, entry_payload))

    def _format_errors() -> str:
        joined = "; ".join(errors)
        if "negative_confidence" in joined or "result_disposition" in joined:
            joined += (
                ' — template for result_disposition="negative": '
                '{"control_check": "...", "alternate_input_check": "...", '
                '"negative_evidence": "evidence/...", "scope_confirmed": true}'
            )
        return joined

    if errors and not allow_partial:
        raise ValueError(_format_errors())
    if errors and not validated:
        raise ValueError(_format_errors())
    return validated, rejected


def record_dispositions(
    eng_dir: str | Path,
    *,
    document: str,
    entries: Sequence[dict[str, Any]],
    allow_partial: bool = False,
    rejected_out: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Validate and atomically persist 1-25 coverage or methodology dispositions."""
    if document not in _DOCUMENT_TARGETS:
        raise ValueError(f"unsupported disposition document: {document!r}")
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)) or not entries:
        raise ValueError("entries must contain at least one disposition")
    if len(entries) > MAX_RECORD_BATCH_SIZE:
        raise ValueError(f"entries batch supports at most {MAX_RECORD_BATCH_SIZE} items")

    eng_path = state.require_existing_eng_dir(eng_dir)

    rel_path, section_key = _DOCUMENT_TARGETS[document]
    doc_path = eng_path / rel_path

    with state.workflow_lock(eng_path), state.lock_file(doc_path):
        doc_data, existing_entries = _load_disposition_mapping(doc_path, section_key)
        depth = load_assessment_depth(eng_path)
        accepted_keys = _accepted_keys(eng_path, document, existing_entries)
        validated, rejected = _validate_batch(
            eng_path,
            document,
            entries,
            accepted_keys,
            require_corroboration=(depth == "deep"),
            allow_partial=allow_partial,
        )
        if rejected_out is not None:
            rejected_out.extend(rejected)

        incoming = {key: payload for _, key, payload in validated}
        applied: set[str] = set()
        merged: dict[str, Any] = {}
        for existing_key, existing_value in existing_entries.items():
            normalized_existing = str(existing_key).strip().lower()
            if normalized_existing in incoming:
                if normalized_existing not in applied:
                    merged[normalized_existing] = incoming[normalized_existing]
                    applied.add(normalized_existing)
            else:
                merged[existing_key] = existing_value

        for _, key, _ in validated:
            if key not in applied:
                merged[key] = incoming[key]
                applied.add(key)

        doc_data[section_key] = merged
        rendered = yaml.safe_dump(
            doc_data,
            sort_keys=False,
            default_flow_style=False,
            allow_unicode=True,
        )
        state.atomic_text(doc_path, rendered)

    return [
        {"index": index, "key": key, "status": payload["status"]}
        for index, key, payload in validated
    ]
