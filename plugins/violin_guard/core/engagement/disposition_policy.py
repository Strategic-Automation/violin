"""Pure disposition and obligation rules shared by gates and scoring."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .component_inventory import discover_component_obligations
from .service_inventory import (
    credential_obligations,
    discover_business_logic_obligations,
    discover_service_obligations,
)

__all__ = [
    "EXPECTED_METHODOLOGY_GATES",
    "DispositionEvaluation",
    "collect_coverage_obligations",
    "disposition_entry_errors",
    "evaluate_dispositions",
    "evaluate_negative_confidence",
    "evidence_reference_path_errors",
]

_CANONICAL_EVIDENCE_REFERENCE = re.compile(r"evidence/|FIND-\d+|H-\d+", re.IGNORECASE)
_DEFERRED_REFERENCE = re.compile(r"\bDEF-(\d{3,})\b", re.IGNORECASE)
_EVIDENCE_PATH_TOKEN_RE = re.compile(
    r"[^\s'\"()\[\]<>,;]*evidence[/\\][^\s'\"()\[\]<>,;]*",
    re.IGNORECASE,
)
_VALID_RESULT_DISPOSITIONS = frozenset({"positive", "negative", "inconclusive", "failed"})
_VALID_CORROBORATIONS = frozenset(
    {"second-technique", "manual-probe", "protocol-validation", "not-required"}
)
_NEGATIVE_CONFIDENCE_FIELDS = frozenset(
    {
        "target_reached",
        "checks_loaded",
        "meaningful_observations",
        "corroboration",
        "broad_automated_scan",
        "warnings_present",
        "parser_ok",
        "timed_out_or_cancelled",
    }
)
EXPECTED_METHODOLOGY_GATES = frozenset(
    {
        "information-gathering",
        "configuration-deployment",
        "authentication-session",
        "authorization",
        "input-validation",
        "error-handling",
        "cryptography",
        "business-logic",
        "client-side",
        "api-testing",
    }
)


@dataclass(frozen=True)
class DispositionEvaluation:
    """The policy result for a disposition mapping, without filesystem concerns."""

    entry_errors: tuple[str, ...]
    missing_obligations: tuple[str, ...]
    unrecognized_entries: tuple[str, ...]
    missing_required_names: tuple[str, ...]
    completed: int
    total: int

    @property
    def complete(self) -> bool:
        return bool(self.total) and not (
            self.entry_errors
            or self.missing_obligations
            or self.unrecognized_entries
            or self.missing_required_names
        )


def _extract_evidence_tokens(reason: str) -> list[str]:
    """Extract path-like tokens referencing ``evidence/`` from disposition prose."""
    tokens: list[str] = []
    for match in _EVIDENCE_PATH_TOKEN_RE.finditer(reason):
        token = match.group(0).strip("'\"()[]<>,;:")
        if not (token == ".." or token.endswith("/..") or token.endswith("\\..")):
            token = token.rstrip(".")
        if token:
            tokens.append(token)
    return tokens


def evidence_reference_path_errors(name: str, reason: str, eng_dir: Path) -> tuple[str, ...]:
    """Reject ``evidence/`` path references that escape the engagement directory."""
    normalized_name = str(name).strip().lower()
    eng_root = Path(eng_dir).resolve()
    evidence_root = (eng_root / "evidence").resolve()
    for token in _extract_evidence_tokens(reason):
        normalized = token.replace("\\", "/")
        if (
            Path(token).is_absolute()
            or Path(normalized).is_absolute()
            or normalized.startswith("/")
            or (len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha())
        ):
            return (f"{normalized_name} (evidence path must be engagement-relative: {token})",)
        candidate = (eng_root / Path(normalized)).resolve()
        if not candidate.is_relative_to(eng_root) or not candidate.is_relative_to(evidence_root):
            return (
                f"{normalized_name} (evidence path escapes engagement evidence directory: {token})",
            )
    return ()


def _coerce_bool_flag(conf: dict[str, Any], key: str, default: bool) -> bool | None:
    """Return a strict boolean flag value or None when a non-boolean value was supplied."""
    if key not in conf:
        return default
    value = conf[key]
    return value if isinstance(value, bool) else None


def evaluate_negative_confidence(
    name: str,
    *,
    result_disposition: str | None = None,
    negative_confidence: Any = None,
    require_corroboration: bool = False,
) -> tuple[str, ...]:
    """Validate negative/zero-finding confidence gates fail-closed.

    Simple dispositions without ``result_disposition``/``negative_confidence`` and
    ``positive`` results return no errors. ``inconclusive`` and ``failed`` results
    always fail closed so an incomplete probe cannot close a coverage obligation
    as clean.
    """
    normalized_name = str(name).strip().lower() or "entry"
    disp: str | None = None
    if result_disposition is not None:
        candidate = str(result_disposition).strip().lower()
        if candidate:
            if candidate not in _VALID_RESULT_DISPOSITIONS:
                return (
                    f"{normalized_name} (invalid result_disposition {result_disposition!r}; "
                    "expected positive, negative, inconclusive, or failed)",
                )
            disp = candidate

    conf: dict[str, Any] | None = None
    if negative_confidence is not None:
        if hasattr(negative_confidence, "model_dump"):
            conf = negative_confidence.model_dump()
        elif isinstance(negative_confidence, dict):
            conf = dict(negative_confidence)
        else:
            return (f"{normalized_name} (negative_confidence must be a mapping)",)

    errors: list[str] = []
    if disp in {"inconclusive", "failed"}:
        errors.append(
            f"{normalized_name} (result_disposition is {disp!r}; cannot close coverage as clean — "
            "fix reachability, auth, or template loading, or run a complementary probe before closing)"
        )

    if disp == "negative" or conf is not None:
        if conf is None:
            errors.append(
                f"{normalized_name} (result_disposition 'negative' requires negative_confidence "
                "confirming target_reached, checks_loaded, and meaningful_observations; supply that "
                "checklist when this batch's negative result is the whole basis for closing. If the "
                "batch also produced positive results, dispose it 'positive' — or 'inconclusive' — "
                "and record the negative sub-result in the review note instead; template: "
                '{"target_reached": true, "checks_loaded": true, "meaningful_observations": true})'
            )
            return tuple(errors)

        unknown_fields = sorted(set(conf) - _NEGATIVE_CONFIDENCE_FIELDS)
        if unknown_fields:
            errors.append(
                f"{normalized_name} (unknown negative_confidence field(s): "
                f"{', '.join(unknown_fields)})"
            )

        if _coerce_bool_flag(conf, "target_reached", False) is not True:
            errors.append(
                f"{normalized_name} (target_reached is false; unreachable target, DNS/routing, "
                "or auth failure — fix reachability/auth and rerun before closing)"
            )
        if _coerce_bool_flag(conf, "checks_loaded", False) is not True:
            errors.append(
                f"{normalized_name} (checks_loaded is false; scanner templates/rules/checks "
                "did not load — verify checks/templates and rerun)"
            )
        if _coerce_bool_flag(conf, "meaningful_observations", False) is not True:
            errors.append(
                f"{normalized_name} (meaningful_observations is false; empty output with no "
                "probe evidence — inspect saved bytes or run a targeted probe)"
            )
        if _coerce_bool_flag(conf, "timed_out_or_cancelled", False) is not False:
            errors.append(
                f"{normalized_name} (timed_out_or_cancelled is true; probe timed out or was "
                "cancelled — narrow scope or retry with background/timeout)"
            )
        if _coerce_bool_flag(conf, "parser_ok", True) is not True:
            errors.append(
                f"{normalized_name} (parser_ok is false; malformed or unparsed scanner output "
                "— fix parser/output format before closing)"
            )
        if _coerce_bool_flag(conf, "warnings_present", False) is not False:
            errors.append(
                f"{normalized_name} (warnings_present is true; warnings/errors appeared in "
                "scanner output — resolve warnings or corroborate manually)"
            )

        broad_scan = _coerce_bool_flag(conf, "broad_automated_scan", False)
        if broad_scan is None:
            errors.append(f"{normalized_name} (broad_automated_scan must be a boolean)")
        raw_corroboration = conf.get("corroboration")
        corroboration = (
            "not-required" if raw_corroboration is None else str(raw_corroboration).strip().lower()
        )
        if corroboration not in _VALID_CORROBORATIONS:
            errors.append(
                f"{normalized_name} (invalid corroboration {raw_corroboration!r}; expected one of "
                f"{', '.join(sorted(_VALID_CORROBORATIONS))})"
            )
        elif ((broad_scan is True) or require_corroboration) and corroboration == "not-required":
            errors.append(
                f"{normalized_name} (broad zero-finding automated scan requires independent "
                "corroboration: second-technique, manual-probe, or protocol-validation)"
            )

    return tuple(errors)


def disposition_entry_errors(
    name: str,
    entry: Any,
    *,
    eng_dir: Path | None = None,
    require_corroboration: bool = False,
) -> tuple[str, ...]:
    """Return the domain violations for one coverage or methodology disposition."""

    normalized_name = str(name).strip().lower()
    if not isinstance(entry, dict):
        return (f"{normalized_name} (must be a mapping with status and evidence_or_reason)",)

    status = str(entry.get("status") or "").strip().lower()
    reason = str(entry.get("evidence_or_reason") or "").strip()
    if eng_dir is not None and reason:
        path_errors = evidence_reference_path_errors(normalized_name, reason, eng_dir)
        if path_errors:
            return path_errors
    if status == "pending":
        return (
            f"{normalized_name} (status is pending; complete with evidence before closing; "
            "status in {tested, not_applicable, blocked} + reason)",
        )
    if status not in {"tested", "not_applicable", "blocked", "deferred"} or not reason:
        return (
            f"{normalized_name} (status in {{tested, not_applicable, blocked, deferred}} + reason)",
        )
    if status == "deferred":
        def_match = _DEFERRED_REFERENCE.search(reason)
        if not def_match:
            return (f"{normalized_name} (deferred without DEF-NNN reference)",)
        if eng_dir is not None:
            from .deferred import get_deferred

            def_id = f"DEF-{int(def_match.group(1)):03d}"
            try:
                record = get_deferred(eng_dir, def_id)
            except ValueError as exc:
                return (f"{normalized_name} ({exc})",)
            if record is None:
                return (f"{normalized_name} (deferred references unknown record {def_id})",)
            rec_status = str(record.get("status") or "")
            if rec_status == "reactivated":
                queued = record.get("queued_task_id") or "queued task"
                return (
                    f"{normalized_name} (deferred record {def_id} was reactivated into {queued}; "
                    "execute and update disposition to tested, not_applicable, or blocked)",
                )
            if rec_status == "resolved":
                return (
                    f"{normalized_name} (deferred record {def_id} is already resolved; "
                    "update disposition to tested, not_applicable, or blocked)",
                )
            if rec_status == "blocked":
                return (
                    f"{normalized_name} (deferred record {def_id} is blocked by scope/ROE; "
                    "update disposition to blocked with guard/ROE reference)",
                )
        return ()
    if status == "not_applicable" and "evidence/" not in reason:
        return (f"{normalized_name} (not_applicable without evidence file)",)
    if status == "blocked" and "guard" not in reason.lower():
        return (f"{normalized_name} (blocked without guard reference)",)
    if status == "tested" and not _CANONICAL_EVIDENCE_REFERENCE.search(reason):
        return (f"{normalized_name} (tested without evidence/FIND/hypothesis reference)",)
    if normalized_name.startswith("component:") and status == "tested":
        disp = str(entry.get("result_disposition") or "").strip().lower()
        if not disp:
            return (
                f"{normalized_name} (component marked tested requires result_disposition "
                "'positive' or 'negative' with negative_confidence confirming the component "
                "was exercised — not merely access-gated or reachable; if not tested, mark "
                "status='deferred' with DEF-NNN)",
            )
    return evaluate_negative_confidence(
        normalized_name,
        result_disposition=entry.get("result_disposition"),
        negative_confidence=entry.get("negative_confidence"),
        require_corroboration=require_corroboration,
    )


def evaluate_dispositions(
    entries: Any,
    *,
    obligations: list[Any] | tuple[Any, ...] = (),
    required_names: set[str] | frozenset[str] = frozenset(),
    eng_dir: Path | None = None,
    require_corroboration: bool = False,
) -> DispositionEvaluation:
    """Evaluate a flat disposition mapping against its applicable domain rules.

    Coverage keys must equal a normalized obligation. Evidence text explains the
    disposition but cannot establish the identity of a coverage obligation.
    """

    if not isinstance(entries, dict):
        return DispositionEvaluation(
            entry_errors=(),
            missing_obligations=tuple(
                str(item).strip().lower() for item in obligations if str(item).strip()
            ),
            unrecognized_entries=(),
            missing_required_names=tuple(sorted(name.strip().lower() for name in required_names)),
            completed=0,
            total=0,
        )

    normalized_obligations = tuple(
        dict.fromkeys(str(item).strip().lower() for item in obligations if str(item).strip())
    )
    normalized_required = {
        str(name).strip().lower() for name in required_names if str(name).strip()
    }
    normalized_names = {str(name).strip().lower() for name in entries}
    missing_required_names = tuple(sorted(normalized_required - normalized_names))

    entry_errors: list[str] = []
    unrecognized_entries: list[str] = []
    invalid_entries: set[str] = set()
    valid_names: set[str] = set()
    for name, entry in entries.items():
        normalized_name = str(name).strip().lower()
        cell_errors = disposition_entry_errors(
            name,
            entry,
            eng_dir=eng_dir,
            require_corroboration=require_corroboration,
        )
        entry_errors.extend(cell_errors)
        if cell_errors:
            invalid_entries.add(normalized_name)
        if normalized_obligations and normalized_name not in normalized_obligations:
            unrecognized_entries.append(
                f"{name} (unrecognised obligation key; accepted keys: "
                f"{', '.join(sorted(normalized_obligations))})"
            )
            invalid_entries.add(normalized_name)
        if not cell_errors:
            valid_names.add(normalized_name)

    missing_obligations = tuple(
        obligation for obligation in normalized_obligations if obligation not in valid_names
    )
    if normalized_obligations:
        completed = sum(obligation in valid_names for obligation in normalized_obligations)
        total = len(normalized_obligations) + len(invalid_entries)
    else:
        valid_count = sum(
            not disposition_entry_errors(
                name,
                entry,
                eng_dir=eng_dir,
                require_corroboration=require_corroboration,
            )
            for name, entry in entries.items()
        )
        if normalized_required:
            completed = sum(name in valid_names for name in normalized_required) + sum(
                name not in normalized_required and name in valid_names for name in normalized_names
            )
            total = len(normalized_required) + len(normalized_names - normalized_required)
        else:
            completed = valid_count
            total = len(entries)

    return DispositionEvaluation(
        entry_errors=tuple(entry_errors),
        missing_obligations=missing_obligations,
        unrecognized_entries=tuple(unrecognized_entries),
        missing_required_names=missing_required_names,
        completed=completed,
        total=total,
    )


def collect_coverage_obligations(
    scope_data: Any, *, engagement: str | Path | None = None
) -> tuple[str, ...]:
    """Return all canonical lowercased coverage obligations for an engagement.

    Combines declared ``engagement.coverage_obligations``, scope-supplied
    ``credential:<username>@<host>`` obligations, and (when ``engagement`` is
    provided) dynamically discovered ``service:`` and ``business-logic:``
    obligations from ``state/service-inventory.jsonl``.
    """
    declared: list[str] = []
    if isinstance(scope_data, Mapping):
        engagement_section = scope_data.get("engagement")
        raw_declared = (
            engagement_section.get("coverage_obligations")
            if isinstance(engagement_section, Mapping)
            else None
        )
        if isinstance(raw_declared, list):
            declared = [str(item).strip() for item in raw_declared if str(item).strip()]

    items: list[str] = [
        *declared,
        *credential_obligations(scope_data if isinstance(scope_data, Mapping) else None),
    ]
    if engagement is not None:
        items.extend(discover_service_obligations(engagement))
        items.extend(discover_business_logic_obligations(engagement))
        items.extend(discover_component_obligations(engagement))

    deduped = dict.fromkeys(item.strip().lower() for item in items if str(item).strip())
    return tuple(deduped)
