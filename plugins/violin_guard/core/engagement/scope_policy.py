"""Canonical scope phase-action mappings and ROE action normalization."""

from __future__ import annotations

import re

from .phases import Phase

__all__ = [
    "ACTION_PHASES",
    "PHASE_ACTIONS",
    "action_key",
    "normalize_action",
]

PHASE_ACTIONS: dict[Phase, frozenset[str]] = {
    Phase.SCOPING: frozenset({"scope", "scoping"}),
    Phase.RECON: frozenset(
        {
            "recon",
            "discovery",
            "host port discovery",
            "host-port-discovery",
            "banner grabbing",
            "banner-grabbing",
            "version detection",
            "version-detection",
            "scanning",
            "enumeration",
        }
    ),
    Phase.VULN_RESEARCH: frozenset(
        {
            "vulnerability research",
            "vulnerability-research",
            "vuln-research",
            "research",
            "cve-research",
            "exploitdb",
        }
    ),
    Phase.EXPLOITATION: frozenset(
        {
            "exploitation",
            "exploit validation",
            "exploit-validation",
            "poc",
            "poc validation",
            "poc-validation",
        }
    ),
    Phase.POST_EXPLOITATION: frozenset({"post-exploitation", "post exploitation"}),
    Phase.PRIVESC: frozenset({"privilege escalation", "privilege-escalation", "privesc"}),
    Phase.FLAGS: frozenset({"flags", "flag capture", "flag-capture"}),
    Phase.REPORTING: frozenset({"report", "reporting"}),
    Phase.RETROSPECTIVE: frozenset({"retrospective"}),
}


def normalize_action(value: object) -> str:
    """Normalize an ROE action string for case- and punctuation-insensitive matching."""
    return " ".join(
        str(value).strip().lower().replace("_", " ").replace("/", " ").replace("-", " ").split()
    )


def action_key(value: object) -> str:
    """Normalize one exact action alias while stripping trailing parenthetical qualifiers."""
    raw = str(value).strip()
    while re.search(r"\s*\([^()]*\)\s*$", raw):
        raw = re.sub(r"\s*\([^()]*\)\s*$", "", raw).strip()
    return normalize_action(raw)


ACTION_PHASES: dict[str, Phase] = {
    action_key(alias): phase for phase, aliases in PHASE_ACTIONS.items() for alias in aliases
}
