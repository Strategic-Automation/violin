"""Coverage-close errors must stay actionable and bounded in size.

A gate message is prompt text: every failed close attempt costs tokens in the
agent's context. Listing every undispositioned obligation verbatim produced a
single multi-hundred-word line, so the detailed sample is bounded and the
remainder summarised. The remaining *keys* are still enumerated in full: an
agent that can only see three of six required keys has to guess the rest and
burns a failed close attempt per guess, which costs far more context than the
key names do.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit

OBLIGATIONS = (
    "GET /api/v1/auth/login",
    "POST /api/v1/auth/login",
    "GET /api/v1/cart",
    "POST /api/v1/cart/items",
    "GET /api/v1/orders",
    "POST /api/v1/orders/checkout",
)


def _engagement(tmp_path: Path) -> Path:
    engagement = tmp_path / "engagement"
    assert bootstrap.init_engagement(engagement, host="10.10.10.10") == 0
    scope = engagement / "scope" / "scope.yaml"
    obligations = "".join(f"    - {item}\n" for item in OBLIGATIONS)
    scope.write_text(
        scope.read_text(encoding="utf-8")
        + "\nengagement:\n  audit_mode: true\n  coverage_obligations:\n"
        + obligations,
        encoding="utf-8",
    )
    matrix = engagement / "state" / "coverage-matrix.yaml"
    matrix.write_text(
        "coverage:\n  rate_limits:\n    status: tested\n"
        "    evidence_or_reason: 'evidence/recon/probe.txt'\n",
        encoding="utf-8",
    )
    return engagement


def test_coverage_close_error_bounds_enumerated_obligations(tmp_path: Path) -> None:
    engagement = _engagement(tmp_path)
    with pytest.raises(ValueError) as failure:
        _validate_phase_exit(engagement, "PT-030", "[x]")

    message = str(failure.value)
    assert "no coverage-matrix cell" in message
    assert message.count("(no coverage-matrix cell)") <= 3, message
    assert re.search(r"\+\d+ more", message), message


def test_coverage_close_error_enumerates_every_missing_key(tmp_path: Path) -> None:
    """Every missing key is named up front, so one close attempt can satisfy the gate."""
    engagement = _engagement(tmp_path)
    with pytest.raises(ValueError) as failure:
        _validate_phase_exit(engagement, "PT-030", "[x]")

    message = str(failure.value)
    assert f"all {len(OBLIGATIONS)} missing keys:" in message, message
    for obligation in OBLIGATIONS:
        assert obligation.lower() in message, obligation


def test_coverage_close_error_stays_within_token_budget(tmp_path: Path) -> None:
    engagement = _engagement(tmp_path)
    with pytest.raises(ValueError) as failure:
        _validate_phase_exit(engagement, "PT-030", "[x]")

    message = str(failure.value)
    assert len(message) <= 1200, len(message)
    # The detail sample stays bounded; only the key list is exhaustive.
    assert message.count("(no coverage-matrix cell)") <= 3, message
    assert re.search(r"\+\d+ more", message), message


def test_coverage_close_error_keeps_the_exact_key_rule(tmp_path: Path) -> None:
    engagement = _engagement(tmp_path)
    with pytest.raises(ValueError) as failure:
        _validate_phase_exit(engagement, "PT-030", "[x]")

    message = str(failure.value)
    assert "EXACT lowercased obligation strings" in message
    assert "First missing:" in message


def test_invalid_existing_coverage_cells_are_reported_once(tmp_path: Path) -> None:
    engagement = _engagement(tmp_path)
    cells = "".join(f"  '{item.lower()}': {{status: pending}}\n" for item in OBLIGATIONS)
    (engagement / "state" / "coverage-matrix.yaml").write_text(
        "coverage:\n" + cells, encoding="utf-8"
    )
    with pytest.raises(ValueError) as failure:
        _validate_phase_exit(engagement, "PT-030", "[x]")

    message = str(failure.value)
    assert "no coverage-matrix cell" not in message
    assert "First missing:" not in message
    assert "+3 more" in message
    assert "status in {tested, not_applicable, blocked} + reason" in message
