from plugins.violin_guard.core.engagement.phases import Phase, canonical_phase_key, normalize_phase


def test_canonical_phase_key_normalizes_separators_and_aliases() -> None:
    assert canonical_phase_key("vuln-research") == "VULN_RESEARCH"
    assert canonical_phase_key("VULN RESEARCH") == "VULN_RESEARCH"
    assert canonical_phase_key("  post-exploitation ") == "POST_EXPLOITATION"
    assert canonical_phase_key("post exploitation") == "POST_EXPLOITATION"
    assert canonical_phase_key("flag") == "FLAGS"
    assert canonical_phase_key("custom-phase") == "CUSTOM_PHASE"
    assert canonical_phase_key("") == ""
    assert canonical_phase_key(None) == ""


def test_normalize_phase_accepts_space_and_hyphen_aliases() -> None:
    assert normalize_phase("vuln-research") is Phase.VULN_RESEARCH
    assert normalize_phase("post exploitation") is Phase.POST_EXPLOITATION
