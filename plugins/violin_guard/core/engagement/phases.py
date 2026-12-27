"""Phase enumeration and phase-gate logic.

Phases: SCOPING, RECON, TESTING, POST_EXPLOITATION, REPORTING.

Pure functions — no subprocess.
"""

from __future__ import annotations

from enum import StrEnum


class Phase(StrEnum):
    SCOPING = "SCOPING"
    RECON = "RECON"
    TESTING = "TESTING"
    POST_EXPLOITATION = "POST_EXPLOITATION"
    REPORTING = "REPORTING"


__all__ = [
    "Phase",
    "canonical_phase_key",
    "normalize_phase",
    "requires_hypothesis",
    "suppresses_heartbeat",
]


# Canonical enum names only, normalized to UPPER_UNDERSCORE.
_PHASE_LOOKUP: dict[str, Phase] = {phase.value: phase for phase in Phase}


def canonical_phase_key(phase_name: str | None) -> str:
    """Collapse any phase spelling to its canonical UPPER_UNDERSCORE key.

    Blank input yields ``""``; known enum names map to their canonical value
    (e.g. ``"post-exploitation"`` -> ``"POST_EXPLOITATION"``); unknown names keep
    their normalized form.
    """
    raw = str(phase_name or "").strip()
    if not raw:
        return ""
    key = raw.upper().replace("-", "_").replace(" ", "_")
    phase = _PHASE_LOOKUP.get(key)
    return phase.value if phase is not None else key


def normalize_phase(phase_name: str) -> Phase:
    """Normalize a phase string to a Phase enum, rejecting unknown names."""
    key = canonical_phase_key(phase_name)
    phase = _PHASE_LOOKUP.get(key)
    if phase is not None:
        return phase
    raise ValueError(f"unknown phase: {phase_name}")


def requires_hypothesis(phase: Phase) -> bool:
    """Return True if the phase requires active hypotheses."""
    return phase in (Phase.TESTING, Phase.POST_EXPLOITATION)


def suppresses_heartbeat(phase: Phase) -> bool:
    """Return True if heartbeat is suppressed in this phase."""
    return phase in (Phase.TESTING, Phase.POST_EXPLOITATION)
