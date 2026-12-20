"""Regression coverage for bootstrap state seeding (#270) and the
hypotheses-board diagnostics + fail-closed state writes (#221).
"""

from __future__ import annotations

import json
from pathlib import Path

from plugins.violin_guard.core.engagement import bootstrap, hypotheses
from plugins.violin_guard.gates import command, state_write_guard
from plugins.violin_guard.gates.command import Phase

_CANONICAL_BOARD = (
    "## Active Theories\n\n### H-001: One\n- **Target:** 10.0.0.1\n- **Status:** Candidate\n"
)


# --------------------------------------------------------------------------- #
# #270 — bootstrap state initialization
# --------------------------------------------------------------------------- #


def test_init_engagement_creates_checkpoint_and_methodology(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0

    checkpoint = eng / "state" / "checkpoint.json"
    methodology = eng / "state" / "methodology-gates.yaml"
    assert checkpoint.is_file()
    assert methodology.is_file()

    data = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert data["phase_current"] == "SCOPING"
    assert Path(data["eng_dir"]) == eng.resolve()
    assert data["engagement_id"].startswith("example.test-")
    assert data["scope_file"] == "scope/scope.yaml"
    assert data["open_items"] == []


def test_seed_guard_state_is_idempotent_and_reports_creation(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    bootstrap.check_bootstrap(eng, auto_repair=False)  # no-op, dir absent
    eng.mkdir(parents=True)

    created = bootstrap.seed_guard_state(eng, "example.test")
    assert set(created) == {"state/checkpoint.json", "state/methodology-gates.yaml"}
    assert (eng / "state" / "checkpoint.json").is_file()

    # A second call must not recreate or clobber anything.
    assert bootstrap.seed_guard_state(eng, "example.test") == []


def test_init_engagement_preserves_caller_authored_state_and_scope(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0

    scope = eng / "scope" / "scope.yaml"
    scope.write_text("targets:\n  ip_addresses:\n    - 10.9.9.9\n", encoding="utf-8")
    checkpoint = eng / "state" / "checkpoint.json"
    data = json.loads(checkpoint.read_text(encoding="utf-8"))
    data["phase_current"] = "CALLER_PHASE"
    checkpoint.write_text(json.dumps(data), encoding="utf-8")

    assert bootstrap.init_engagement(eng, host="example.test") == 0

    assert "- 10.9.9.9" in scope.read_text(encoding="utf-8")
    assert json.loads(checkpoint.read_text(encoding="utf-8"))["phase_current"] == "CALLER_PHASE"


def test_init_engagement_is_idempotent_for_required_state(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    first = (eng / "state" / "checkpoint.json").read_text(encoding="utf-8")

    assert bootstrap.init_engagement(eng, host="example.test") == 0
    assert (eng / "state" / "checkpoint.json").read_text(encoding="utf-8") == first


def test_check_bootstrap_flags_missing_checkpoint(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    (eng / "state" / "checkpoint.json").unlink()

    result = bootstrap.check_bootstrap(eng, auto_repair=False)
    assert any("checkpoint" in error for error in result.errors)


def test_init_benchmark_engagement_seeds_required_state(tmp_path: Path) -> None:
    from benchmark.engagement import init_benchmark_engagement

    eng = tmp_path / "engagement"
    init_benchmark_engagement(eng, "https://duck-store.escape.tech")

    assert (eng / "state" / "checkpoint.json").is_file()
    assert (eng / "state" / "methodology-gates.yaml").is_file()

    data = json.loads((eng / "state" / "checkpoint.json").read_text(encoding="utf-8"))
    assert data["phase_current"] == "SCOPING"


def test_init_benchmark_engagement_uses_canonical_hypothesis_board(tmp_path: Path) -> None:
    from benchmark.engagement import init_benchmark_engagement

    eng = tmp_path / "engagement"
    init_benchmark_engagement(eng, "https://duck-store.escape.tech")

    board = (eng / "hypotheses.md").read_text(encoding="utf-8")
    assert "## Active Theories" in board
    assert "## Decoy Trail" in board
    assert "## Resolved Theories" in board
    assert hypotheses.parse_hypotheses(eng / "hypotheses.md") == []


# --------------------------------------------------------------------------- #
# #221 — non-canonical board diagnostics
# --------------------------------------------------------------------------- #


def test_missing_active_theories_reports_diagnostic(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "hypotheses.md").write_text("# Hypothesis Board\n\nnothing here\n", encoding="utf-8")

    result = command.check_hypothesis_freshness(eng, Phase.VULN_RESEARCH, "curl https://x")

    joined = " ".join(result.errors)
    assert "requires at least one hypothesis" in joined
    assert "Active Theories" in joined


def test_duplicate_active_theories_reports_diagnostic(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "hypotheses.md").write_text(
        "## Active Theories\n\n### H-001: One\n- **Status:** Candidate\n\n"
        "## Active Theories\n\n### H-002: Two\n- **Status:** Candidate\n",
        encoding="utf-8",
    )

    result = command.check_hypothesis_freshness(eng, Phase.VULN_RESEARCH, "curl https://x")

    joined = " ".join(result.errors)
    assert "requires at least one hypothesis" in joined
    assert "exactly one" in joined


def test_describe_hypotheses_board_reports_missing_and_duplicate(tmp_path: Path) -> None:
    missing = tmp_path / "missing.md"
    missing.write_text("# Board\n", encoding="utf-8")
    description = hypotheses.describe_hypotheses_board(missing)
    assert "no '## Active Theories' section" in description

    duplicate = tmp_path / "duplicate.md"
    duplicate.write_text("## Active Theories\n\n## Active Theories\n", encoding="utf-8")
    assert "2 '## Active Theories' sections" in hypotheses.describe_hypotheses_board(duplicate)

    absent = tmp_path / "absent.md"
    assert "not found" in hypotheses.describe_hypotheses_board(absent)


# --------------------------------------------------------------------------- #
# #221 — fail-closed state file writes
# --------------------------------------------------------------------------- #


def test_check_state_file_write_refuses_hypothesis_record_drop(tmp_path: Path) -> None:
    board = tmp_path / "hypotheses.md"
    board.write_text(_CANONICAL_BOARD, encoding="utf-8")

    block = state_write_guard.check_state_file_write(board, "# wiped\n")
    assert block is not None
    assert "H-001" in block

    # Explicit confirmation bypasses the guard.
    assert state_write_guard.check_state_file_write(board, "# wiped\n", confirm=True) is None
    # Preserving the record is safe.
    assert state_write_guard.check_state_file_write(board, _CANONICAL_BOARD) is None


def test_check_state_file_write_refuses_ptt_row_drop(tmp_path: Path) -> None:
    ptt = tmp_path / "ptt.md"
    canonical_pt001 = (
        "## Phase: RECON\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-001 | [ ] | Task | notes |\n"
    )
    canonical_pt002 = (
        "## Phase: RECON\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-002 | [ ] | Other | notes |\n"
    )
    canonical_updated = (
        "## Phase: RECON\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-001 | [x] | Task | done |\n"
    )
    ptt.write_text(canonical_pt001, encoding="utf-8")

    block = state_write_guard.check_state_file_write(ptt, canonical_pt002)
    assert block is not None
    assert "PT-001" in block

    assert state_write_guard.check_state_file_write(ptt, canonical_pt002, confirm=True) is None
    assert state_write_guard.check_state_file_write(ptt, canonical_updated) is None

    # Unparseable non-empty PTT must also fail closed without regex fallbacks.
    ptt.write_text("not a canonical ptt table\n", encoding="utf-8")
    malformed_block = state_write_guard.check_state_file_write(ptt, canonical_pt002)
    assert malformed_block is not None
    assert "cannot be parsed" in malformed_block


def test_check_state_file_write_fails_closed_on_malformed_board(tmp_path: Path) -> None:
    board = tmp_path / "hypotheses.md"
    board.write_text(
        "## Active Theories\n\n### H-001: One\n- **Status:** Candidate\n\n"
        "## Active Theories\n\n### H-002: Two\n",
        encoding="utf-8",
    )
    block = state_write_guard.check_state_file_write(board, "# replaced\n")
    assert block is not None
    assert "cannot be parsed" in block


def test_check_state_file_write_ignores_absent_and_unrelated_files(tmp_path: Path) -> None:
    assert state_write_guard.check_state_file_write(tmp_path / "hypotheses.md", "# new\n") is None
    unrelated = tmp_path / "notes.md"
    unrelated.write_text("hello\n", encoding="utf-8")
    assert state_write_guard.check_state_file_write(unrelated, "bye\n") is None
