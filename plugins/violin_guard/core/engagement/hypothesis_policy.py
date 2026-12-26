"""Stored-XSS and ``not_implemented`` rejection policy heuristics for hypotheses."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .hypothesis_record import Hypothesis

__all__ = [
    "has_rendered_sink_confirmation",
    "is_stored_xss_candidate",
    "is_untested_not_implemented_rejection",
    "not_implemented_rejection_close_warnings",
    "stored_xss_rejection_errors",
]

_XSS_VULN_CLASSES = frozenset({"xss", "cross-site-scripting", "stored-xss"})
_STORED_XSS_RE = re.compile(
    r"(?:\b(?:stored|persistent|second[- ]order)\b.{0,40}\b(?:xss|cross[- ]site[- ]scripting)\b"
    r"|\b(?:xss|cross[- ]site[- ]scripting)\b.{0,40}\b(?:stored|persistent|second[- ]order)\b"
    r"|\bstored[-_ ]xss\b)",
    re.IGNORECASE,
)
_REFLECTED_ONLY_RE = re.compile(
    r"(?:\breflected[- ]only\b"
    r"|\bonly\s+(?:checked|tested|probed|inspected)\s+(?:the\s+)?(?:reflected|post|put|submission)\b"
    r"|\bwithout\s+(?:checking|verifying|confirming|inspecting)\s+(?:the\s+)?(?:rendered|render|dom|html)\s+(?:sink|view|output|page)\b"
    r"|\bno\s+(?:rendered|render)[- ](?:sink|view|html|dom)\s+(?:check|confirmation|verification)\b)",
    re.IGNORECASE,
)
_INPUT_SUBMISSION_RE = re.compile(
    r"(?:\b(?:post|put|patch)\b|\b(?:submit|submitted|stored|saved|created)\b"
    r"|<script|<svg|<img|\bon(?:error|load)\s*=|\b(?:marker|payload)\b|-d\s|--data\b|--json\b|\b201\b)",
    re.IGNORECASE,
)
_ABSENT_FEATURE_RE = re.compile(
    r"(?:\b404\b|\bnot\s+found\b|\bnot\s+implemented\b|\bendpoint\s+does\s+not\s+exist\b)",
    re.IGNORECASE,
)
_RENDERED_SINK_CONFIRMATION_RE = re.compile(
    r"(?:\brendered[- ]sink\b|\brender[- ]sink\b"
    r"|\bsink[- ](?:check|checked|confirm\w*|verif\w*|inspect\w*)\b"
    r"|\bconfirm(?:ed|ing)?\s+(?:the\s+)?(?:rendered|render)\s+(?:html|dom|output|view|page|context|sink)\b"
    r"|\brendered\s+(?:html|dom|output|page|view|template|context|body|sink)\b"
    r"|\b(?:html|dom)\s+sink\b"
    r"|\b(?:escaped|encoded|sanitized)\s+(?:in|at)\s+(?:the\s+)?(?:rendered|html|dom|template|view|sink)\b"
    r"|\b(?:fetched|loaded|visited|requested|inspected|checked)\b.{0,50}\b(?:rendered|render|dom|html\s+(?:page|view|body)|viewing\s+principal|principal\s+b)\b"
    r"|\b(?:browser|playwright|chromium|puppeteer|selenium)\b.{0,50}\b(?:render\w*|dom|sink|escap\w*|encod\w*|execut\w*|xss)\b)",
    re.IGNORECASE,
)


def _joined_text(fields: Mapping[str, Any], keys: tuple[str, ...]) -> str:
    parts: list[str] = []
    for key in keys:
        val = fields.get(key)
        if isinstance(val, (list, tuple)):
            parts.extend(str(item) for item in val if item)
        elif val:
            parts.append(str(val))
    return " ".join(parts)


def is_stored_xss_candidate(fields: Mapping[str, Any]) -> bool:
    """Return True when hypothesis or review fields describe a stored-XSS candidate."""
    raw_class = (
        str(fields.get("vuln_class") or "").strip().lower().replace("_", "-").replace(" ", "-")
    )
    if raw_class and raw_class not in _XSS_VULN_CLASSES:
        return False
    if raw_class == "stored-xss":
        return True
    text = _joined_text(
        fields,
        (
            "title",
            "vuln_class",
            "rationale",
            "data_flow",
            "cheapest_test",
            "entry_point",
            "candidate_source",
            "test_command",
            "test_response",
            "rejection_reason",
            "note",
            "outcome",
            "technique",
        ),
    )
    return bool(_STORED_XSS_RE.search(text))


def has_rendered_sink_confirmation(fields: Mapping[str, Any]) -> bool:
    """Return True when fields document an explicit rendered-sink confirmation check."""
    text = _joined_text(
        fields,
        (
            "test_command",
            "test_response",
            "rejection_reason",
            "evidence",
            "runtime_evidence",
            "note",
            "outcome",
            "technique",
            "evidence_paths",
        ),
    )
    if _REFLECTED_ONLY_RE.search(text):
        return False
    return bool(_RENDERED_SINK_CONFIRMATION_RE.search(text))


def stored_xss_rejection_errors(fields: Mapping[str, Any]) -> list[str]:
    """Block rejecting/closing a stored-XSS candidate without rendered-sink confirmation."""
    if not is_stored_xss_candidate(fields):
        return []
    verification_status = str(fields.get("verification_status") or "").strip().lower()
    test_response = str(fields.get("test_response") or "")
    probe_text = _joined_text(
        fields,
        ("test_command", "test_response", "rejection_reason", "data_flow", "note", "outcome"),
    )
    if verification_status == "not_implemented" and (
        not _INPUT_SUBMISSION_RE.search(probe_text)
        or (
            _ABSENT_FEATURE_RE.search(test_response)
            and not re.search(r"\b(?:200|201)\b", test_response)
        )
    ):
        return []
    if not has_rendered_sink_confirmation(fields):
        return [
            "stored-XSS rejection/closeout requires an explicit rendered-sink confirmation check "
            "(load the rendered HTML/view/DOM as a viewing principal and confirm encoding or "
            "non-execution at the rendered sink); a reflected-only or submission-only probe "
            "cannot close stored-XSS testing. If no browser/renderer is available, keep "
            "status='Candidate' and defer with violin_manage_deferred(hypothesis_id=...) so "
            "VULN_RESEARCH can close cleanly."
        ]
    return []


def is_untested_not_implemented_rejection(item: Hypothesis) -> bool:
    """Return True when a not_implemented rejection lacks a real test command or evidence."""
    if item.canonical_status() != "Rejected":
        return False
    if item.verification_status.strip().lower() != "not_implemented":
        return False
    command = item.test_command.strip().lower()
    evidence_cited = bool((item.runtime_evidence or item.evidence or "").strip())
    return (
        command in {"", "n/a", "na", "none", "-"} or command.startswith("n/a") or not evidence_cited
    )


def not_implemented_rejection_close_warnings(item: Hypothesis) -> list[str]:
    """Return actionable close-gate warnings for an incomplete not_implemented rejection."""
    if not is_untested_not_implemented_rejection(item):
        return []
    gaps: list[str] = []
    command = item.test_command.strip().lower()
    if command in {"", "n/a", "na", "none", "-"} or command.startswith("n/a"):
        gaps.append("a concrete test_command (not a placeholder like 'N/A')")
    if not (item.runtime_evidence or item.evidence or "").strip():
        gaps.append("runtime_evidence (or evidence)")
    if not item.cheapest_test.strip():
        gaps.append("cheapest_test")
    missing = ", ".join(gaps)
    return [
        f"H-{item.id} is Rejected with verification_status='not_implemented' but is missing "
        f"{missing}; VULN_RESEARCH cannot close until this is updated or the hypothesis is kept active."
    ]
