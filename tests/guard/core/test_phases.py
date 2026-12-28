import pytest

from plugins.violin_guard.core.engagement.phases import (
    Phase,
    canonical_phase_key,
    normalize_phase,
    requires_hypothesis,
    suppresses_heartbeat,
)
from plugins.violin_guard.core.engagement.runtime import sync_credit_limit


def test_five_phase_enum_and_zero_legacy_aliases() -> None:
    assert [p.value for p in Phase] == [
        "SCOPING",
        "RECON",
        "TESTING",
        "POST_EXPLOITATION",
        "REPORTING",
    ]
    for legacy in (
        "VULN_RESEARCH",
        "VULN RESEARCH",
        "EXPLOITATION",
        "PRIVESC",
        "PRIVATE_ESC",
        "FLAGS",
        "FLAG",
        "CAPTURE_FLAGS",
        "RETROSPECTIVE",
    ):
        with pytest.raises(ValueError, match="unknown phase"):
            normalize_phase(legacy)


def test_phase_policies_and_sync_credits() -> None:
    assert requires_hypothesis(Phase.TESTING) is True
    assert requires_hypothesis(Phase.POST_EXPLOITATION) is True
    assert requires_hypothesis(Phase.RECON) is False
    assert suppresses_heartbeat(Phase.TESTING) is True
    assert sync_credit_limit("RECON") == 10
    assert sync_credit_limit("TESTING") == 15
    assert sync_credit_limit("POST_EXPLOITATION") == 20


def test_canonical_phase_key_normalizes_separators_only() -> None:
    assert canonical_phase_key("testing") == "TESTING"
    assert canonical_phase_key("  post-exploitation ") == "POST_EXPLOITATION"
    assert canonical_phase_key("post exploitation") == "POST_EXPLOITATION"
    assert canonical_phase_key("flag") == "FLAG"
    assert canonical_phase_key("custom-phase") == "CUSTOM_PHASE"
    assert canonical_phase_key("") == ""
    assert canonical_phase_key(None) == ""


def test_normalize_phase_accepts_space_and_hyphen_separators() -> None:
    assert normalize_phase("testing") is Phase.TESTING
    assert normalize_phase("post exploitation") is Phase.POST_EXPLOITATION
    assert normalize_phase("post-exploitation") is Phase.POST_EXPLOITATION
