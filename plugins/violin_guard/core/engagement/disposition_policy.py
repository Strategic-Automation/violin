"""Pure disposition and obligation rules shared by gates and scoring."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_CANONICAL_EVIDENCE_REFERENCE = re.compile(r"evidence/|FIND-\d+|H-\d+", re.IGNORECASE)
_EVIDENCE_PATH_TOKEN_RE = re.compile(
    r"[^\s'\"()\[\]<>,;]*evidence[/\\][^\s'\"()\[\]<>,;]*",
    re.IGNORECASE,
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


def disposition_entry_errors(
    name: str, entry: Any, *, eng_dir: Path | None = None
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
    if status not in {"tested", "not_applicable", "blocked"} or not reason:
        return (f"{normalized_name} (status in {{tested, not_applicable, blocked}} + reason)",)
    if status == "not_applicable" and "evidence/" not in reason:
        return (f"{normalized_name} (not_applicable without evidence file)",)
    if status == "blocked" and "guard" not in reason.lower():
        return (f"{normalized_name} (blocked without guard reference)",)
    if status == "tested" and not _CANONICAL_EVIDENCE_REFERENCE.search(reason):
        return (f"{normalized_name} (tested without evidence/FIND/hypothesis reference)",)
    return ()


def evaluate_dispositions(
    entries: Any,
    *,
    obligations: list[Any] | tuple[Any, ...] = (),
    required_names: set[str] | frozenset[str] = frozenset(),
    eng_dir: Path | None = None,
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
        cell_errors = disposition_entry_errors(name, entry, eng_dir=eng_dir)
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
            not disposition_entry_errors(name, entry, eng_dir=eng_dir)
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
