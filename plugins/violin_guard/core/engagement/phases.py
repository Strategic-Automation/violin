"""Phase enumeration and phase-gate logic.

Phases: SCOPING, RECON, VULN_RESEARCH, EXPLOITATION, POST_EXPLOITATION,
PRIVESC, FLAGS, REPORTING, RETROSPECTIVE.

Pure functions — no subprocess.
"""

from __future__ import annotations

from enum import StrEnum


class Phase(StrEnum):
    SCOPING = "SCOPING"
    RECON = "RECON"
    VULN_RESEARCH = "VULN_RESEARCH"
    EXPLOITATION = "EXPLOITATION"
    POST_EXPLOITATION = "POST_EXPLOITATION"
    PRIVESC = "PRIVESC"
    FLAGS = "FLAGS"
    REPORTING = "REPORTING"
    RETROSPECTIVE = "RETROSPECTIVE"


__all__ = [
    "Phase",
    "canonical_phase_key",
    "normalize_phase",
    "requires_hypothesis",
    "suppresses_heartbeat",
]


# Unified lookup: canonical enum names + aliases, all normalized to
# UPPER_UNDERSCORE so the caller only needs one dict hit.
_PHASE_LOOKUP: dict[str, Phase] = {phase.value: phase for phase in Phase}
_PHASE_LOOKUP.update(
    {
        "VULN_RESEARCH": Phase.VULN_RESEARCH,
        "VULN RESEARCH": Phase.VULN_RESEARCH,
        "POST_EXPLOITATION": Phase.POST_EXPLOITATION,
        "PRIVESC": Phase.PRIVESC,
        "PRIVATE_ESC": Phase.PRIVESC,
        "FLAG": Phase.FLAGS,
        "CAPTURE_FLAGS": Phase.FLAGS,
    }
)


def canonical_phase_key(phase_name: str | None) -> str:
    """Collapse any phase spelling to its canonical UPPER_UNDERSCORE key.

    Blank input yields ``""``; known aliases map to the enum's canonical value
    (e.g. ``"flag"`` -> ``"FLAGS"``); unknown names keep their normalized form.
    """
    raw = str(phase_name or "").strip()
    if not raw:
        return ""
    key = raw.upper().replace("-", "_").replace(" ", "_")
    phase = _PHASE_LOOKUP.get(key)
    return phase.value if phase is not None else key


def normalize_phase(phase_name: str) -> Phase:
    """Normalize a phase string to a Phase enum, accepting aliases."""
    key = canonical_phase_key(phase_name)
    phase = _PHASE_LOOKUP.get(key)
    if phase is not None:
        return phase
    raise ValueError(f"unknown phase: {phase_name}")


def requires_hypothesis(phase: Phase) -> bool:
    """Return True if the phase requires active hypotheses."""
    return phase in (
        Phase.VULN_RESEARCH,
        Phase.EXPLOITATION,
        Phase.POST_EXPLOITATION,
        Phase.PRIVESC,
        Phase.FLAGS,
    )


def suppresses_heartbeat(phase: Phase) -> bool:
    """Return True if heartbeat is suppressed in this phase."""
    return phase in (
        Phase.VULN_RESEARCH,
        Phase.EXPLOITATION,
        Phase.POST_EXPLOITATION,
        Phase.PRIVESC,
        Phase.FLAGS,
    )
