"""Review preserves the command-phase compatibility rules."""

from pathlib import Path

import pytest

from plugins.violin_guard.handlers.ptt_review import _validate_review_ptt_state


@pytest.mark.parametrize(
    "task_phase,pending,error_phases",
    [
        ("RECON", {"commands": [{"phase": "RECON"}]}, ""),
        ("RECON", {"phase": "RECON", "commands": [{}]}, ""),
        ("RECON", {"commands": [{}]}, ""),
        ("RECON", {"phase": "TESTING", "commands": []}, ""),
        ("POST_EXPLOITATION", {"commands": [{"phase": "POST_EXPLOITATION"}]}, ""),
        ("RECON", {"phase": "TESTING", "commands": [{}]}, "TESTING"),
        (
            "RECON",
            {
                "commands": [
                    {"phase": "TESTING"},
                    {"phase": "POST_EXPLOITATION"},
                    {"phase": "POST_EXPLOITATION"},
                ]
            },
            "POST_EXPLOITATION, TESTING",
        ),
    ],
)
def test_pending_phase_decisions(tmp_path: Path, task_phase, pending, error_phases):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    path = state_dir / "ptt.md"
    path.write_text(
        f"## Phase: {task_phase}\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Active | |\n"
        "| PT-002 | [x] | Previous | |\n",
        encoding="utf-8",
    )
    before = path.read_bytes()

    if error_phases:
        with pytest.raises(ValueError) as exc:
            _validate_review_ptt_state(str(tmp_path), "PT-001", "[~]", "batch", pending)
        assert str(exc.value) == f"batch task 'PT-001' is not phase-compatible with {error_phases}"
    else:
        _validate_review_ptt_state(str(tmp_path), "PT-001", "[~]", "batch", pending)
    assert path.read_bytes() == before


def test_already_recorded_review_preserves_idempotent_phase_bypass(tmp_path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    path = state_dir / "ptt.md"
    path.write_text(
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [x] | Done | [reviewed-batch:batch] |\n",
        encoding="utf-8",
    )
    _, _, already_recorded = _validate_review_ptt_state(
        str(tmp_path), "PT-001", "[x]", "batch", {"commands": [{"phase": "TESTING"}]}
    )
    assert already_recorded is True
