"""Canonical hypothesis records, identifiers, and Markdown fields."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

# Canonical states
CANONICAL_STATES = ("Candidate", "Likely", "Validated", "Rejected")
LEGACY_ALIASES = {
    "Researching": "Candidate",
    "Verified": "Validated",
}

FIELD_NAMES = {
    "status": "status",
    "phase": "phase",
    "service": "service",
    "port": "port",
    "target": "target",
    "vuln class": "vuln_class",
    "rationale": "rationale",
    "evidence": "evidence",
    "cve research": "cve_research",
    "exploit research": "exploit_research",
    "test command": "test_command",
    "test response": "test_response",
    "verification status": "verification_status",
    "rejection reason": "rejection_reason",
    "candidate source": "candidate_source",
    "entry point": "entry_point",
    "data flow": "data_flow",
    "source evidence": "source_evidence",
    "runtime evidence": "runtime_evidence",
    "updated": "updated",
    "confidence": "confidence",
    "timebox": "timebox",
    "cheapest test": "cheapest_test",
    "kill criteria": "kill_criteria",
    "next step": "next_step",
}


_MARKDOWN_FIELDS: tuple[tuple[str, str], ...] = (
    ("Confidence", "confidence"),
    ("Timebox", "timebox"),
    ("Cheapest test", "cheapest_test"),
    ("Phase", "phase"),
    ("Service", "service"),
    ("Port", "port"),
    ("Target", "target"),
    ("Vuln Class", "vuln_class"),
    ("Rationale", "rationale"),
    ("Evidence", "evidence"),
    ("CVE Research", "cve_research"),
    ("Exploit Research", "exploit_research"),
    ("Test Command", "test_command"),
    ("Test Response", "test_response"),
    ("Verification Status", "verification_status"),
    ("Kill criteria", "kill_criteria"),
    ("Rejection Reason", "rejection_reason"),
    ("Next step", "next_step"),
    ("Candidate Source", "candidate_source"),
    ("Entry Point", "entry_point"),
    ("Data Flow", "data_flow"),
    ("Source Evidence", "source_evidence"),
    ("Runtime Evidence", "runtime_evidence"),
)


@dataclass
class Hypothesis:
    id: str
    title: str
    status: str = "Candidate"
    confidence: str = ""
    timebox: str = ""
    cheapest_test: str = ""
    phase: str = ""
    service: str = ""
    port: str = ""
    target: str = ""
    vuln_class: str = ""
    rationale: str = ""
    evidence: str = ""
    cve_research: str = ""
    exploit_research: str = ""
    test_command: str = ""
    test_response: str = ""
    verification_status: str = ""
    kill_criteria: str = ""
    rejection_reason: str = ""
    next_step: str = ""
    candidate_source: str = ""
    entry_point: str = ""
    data_flow: str = ""
    source_evidence: str = ""
    runtime_evidence: str = ""
    updated: str = ""

    def canonical_status(self) -> str:
        return LEGACY_ALIASES.get(self.status, self.status)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.canonical_status()
        return data

    def to_markdown(self) -> str:
        now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M")
        lines = [f"### H-{self.id}: {self.title}", f"- **Status:** {self.canonical_status()}"]
        for label, attr in _MARKDOWN_FIELDS:
            value = getattr(self, attr)
            if value:
                lines.append(f"- **{label}:** {value}")
        lines.append(f"- **Updated:** {self.updated or now}")
        return "\n".join(lines) + "\n"


def normalize_hypothesis_status(status: str) -> str:
    """Normalize a status token, tolerating a trailing confidence/source suffix.

    Agents legitimately write "Validated (conf 0.9)" or "Validated (stored raw;
    render context confirmed)". Canonical matching must key on the leading state
    token so those rows still read as Validated/Rejected/Candidate/Likely.
    """
    value = status.strip()
    # Cut any parenthetical annotation: "Validated (conf 0.9)" -> "Validated".
    head = value.split("(", 1)[0].strip()
    if head:
        value = head
    return LEGACY_ALIASES.get(value, value)


def normalize_hypothesis_id(value: Any) -> str:
    """Accept user-facing H-001 forms but persist the canonical numeric ID."""

    normalized = str(value or "").strip()
    while normalized.upper().startswith("H-"):
        normalized = normalized[2:].strip()
    if not normalized:
        return ""
    if not normalized.isdigit():
        raise ValueError(
            "hypothesis id must be numeric or in the form H-001 (e.g. H-100, 100); "
            "use the next free H-NNN for new hypotheses"
        )
    return normalized.zfill(3)
