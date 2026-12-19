"""Token usage is attributed to the run, not the whole profile, then priced per finding.

The harness has no other view of the agent's tokens: the CLI writes them to the
profile's ``state.db`` (``session_model_usage``) and every run artifact carries only
wall-clock. Because that store accumulates rows for *every* session the profile has
ever run, the read must be scoped to the sessions this run created (#399) — summing
the whole table charges a run for earlier sessions. These tests pin the before/after
diff, the ambiguity handling, the per-finding arithmetic, and the report rows.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from benchmark.run import (
    _attribute_run_usage,
    _profile_usage,
    _session_usage_baseline,
    main,
)
from benchmark.score import _usage_metric
from benchmark.score_report import generate_markdown_summary

_USAGE_DDL = """
CREATE TABLE session_model_usage (
    session_id TEXT, model TEXT, api_call_count INTEGER, input_tokens INTEGER,
    output_tokens INTEGER, cache_read_tokens INTEGER, reasoning_tokens INTEGER,
    estimated_cost_usd REAL
)
"""


def _write_profile_db(
    root: Path,
    usage_rows: list[tuple[Any, ...]],
    sessions_rows: list[tuple[Any, ...]] | None = None,
) -> None:
    profile = root / "profiles" / "violin"
    profile.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(profile / "state.db")
    try:
        connection.execute(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, source TEXT, cwd TEXT, started_at REAL)"
        )
        connection.execute(_USAGE_DDL)
        if sessions_rows:
            connection.executemany("INSERT INTO sessions VALUES (?,?,?,?)", sessions_rows)
        connection.executemany(
            "INSERT INTO session_model_usage (session_id, model, api_call_count, "
            "input_tokens, output_tokens, cache_read_tokens, reasoning_tokens, "
            "estimated_cost_usd) VALUES (?,?,?,?,?,?,?,?)",
            usage_rows,
        )
        connection.commit()
    finally:
        connection.close()


def test_usage_is_attributed_to_the_new_session_only(tmp_path: Path, monkeypatch) -> None:
    """The whole regression: a prior session's spend must not be charged to this run."""
    home = tmp_path / "home"
    _write_profile_db(
        home,
        [
            ("s1", "deepseek/deepseek-v4.1-flash", 99, 9000, 900, 0, 0, 9.0),
            ("s2", "deepseek/deepseek-v4.1-flash", 15, 1500, 300, 50, 30, 0.015),
        ],
        sessions_rows=[("s1", "cli", str(tmp_path / "old"), 1.0)],
    )
    monkeypatch.setenv("HERMES_HOME", str(home))

    usage = _profile_usage(baseline=frozenset({"s1"}))
    assert usage is not None
    assert usage["input_tokens"] == 1500
    assert usage["output_tokens"] == 300
    assert usage["total_tokens"] == 1800
    assert usage["cache_read_tokens"] == 50
    assert usage["reasoning_tokens"] == 30
    assert usage["api_call_count"] == 15
    assert usage["estimated_cost_usd"] == 0.015
    assert usage["session_count"] == 1


def test_usage_diffs_the_baseline_against_every_run_session(tmp_path: Path, monkeypatch) -> None:
    home = tmp_path / "home"
    _write_profile_db(
        home,
        [
            ("s1", "m", 1, 100, 10, 0, 0, 0.001),
            ("s2", "m", 2, 200, 20, 0, 0, 0.002),
            ("s3", "m", 3, 300, 30, 0, 0, 0.003),
        ],
        sessions_rows=[
            ("s1", "cli", str(tmp_path / "old"), 1.0),
            ("s2", "cli", str(tmp_path / "eng"), 2.0),
            ("s3", "cli", str(tmp_path / "eng"), 3.0),
        ],
    )
    monkeypatch.setenv("HERMES_HOME", str(home))

    usage = _profile_usage(baseline=frozenset({"s1"}), eng_dir=tmp_path / "eng")
    assert usage is not None
    assert usage["total_tokens"] == 550
    assert usage["session_count"] == 2


def test_usage_needs_a_pre_run_baseline(tmp_path: Path, monkeypatch) -> None:
    home = tmp_path / "home"
    _write_profile_db(home, [("s1", "m", 1, 100, 10, 0, 0, 0.001)])
    monkeypatch.setenv("HERMES_HOME", str(home))

    usage, reason = _attribute_run_usage(baseline=None)
    assert usage is None
    assert reason is not None and "baseline" in reason
    assert _profile_usage(baseline=None) is None


def test_usage_is_none_when_the_store_is_absent(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "absent"))
    assert _session_usage_baseline() == frozenset()
    assert _profile_usage(baseline=frozenset()) is None


def test_baseline_reads_existing_session_ids(tmp_path: Path, monkeypatch) -> None:
    home = tmp_path / "home"
    _write_profile_db(
        home,
        [("s2", "m", 1, 1, 1, 0, 0, 0.0)],
        sessions_rows=[("s1", "cli", str(tmp_path / "x"), 1.0)],
    )
    monkeypatch.setenv("HERMES_HOME", str(home))
    assert _session_usage_baseline() == frozenset({"s1", "s2"})


def test_usage_ignores_an_empty_but_present_store(tmp_path: Path, monkeypatch) -> None:
    home = tmp_path / "home"
    _write_profile_db(home, [])
    monkeypatch.setenv("HERMES_HOME", str(home))
    assert _profile_usage(baseline=frozenset()) is None


def test_usage_refuses_a_store_without_a_session_id_column(tmp_path: Path, monkeypatch) -> None:
    """A legacy schema cannot attribute rows to a session, so usage is unavailable, not summed."""
    profile = tmp_path / "home" / "profiles" / "violin"
    profile.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(profile / "state.db")
    try:
        connection.execute(
            "CREATE TABLE session_model_usage (model TEXT, api_call_count INTEGER, "
            "input_tokens INTEGER, output_tokens INTEGER, cache_read_tokens INTEGER, "
            "reasoning_tokens INTEGER, estimated_cost_usd REAL)"
        )
        connection.execute("INSERT INTO session_model_usage VALUES ('m', 1, 100, 10, 0, 0, 0.001)")
        connection.commit()
    finally:
        connection.close()
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))

    usage, reason = _attribute_run_usage(baseline=frozenset())
    assert usage is None
    assert reason is not None and "session_id" in reason


def test_usage_disambiguates_concurrent_sessions_by_engagement_cwd(
    tmp_path: Path, monkeypatch
) -> None:
    home = tmp_path / "home"
    _write_profile_db(
        home,
        [
            ("concurrent", "m", 1, 8000, 800, 0, 0, 8.0),
            ("run", "m", 1, 500, 50, 0, 0, 0.5),
        ],
        sessions_rows=[
            ("concurrent", "cli", str(tmp_path / "unrelated"), 10.0),
            ("run", "cli", str(tmp_path / "eng"), 11.0),
        ],
    )
    monkeypatch.setenv("HERMES_HOME", str(home))

    usage = _profile_usage(baseline=frozenset({"prior"}), eng_dir=tmp_path / "eng")
    assert usage is not None
    assert usage["total_tokens"] == 550
    assert usage["session_count"] == 1


def test_usage_refuses_multiple_unattributable_new_sessions(tmp_path: Path, monkeypatch) -> None:
    home = tmp_path / "home"
    _write_profile_db(
        home,
        [("a", "m", 1, 100, 10, 0, 0, 0.0), ("b", "m", 1, 200, 20, 0, 0, 0.0)],
        sessions_rows=[
            ("a", "cli", str(tmp_path / "x"), 1.0),
            ("b", "cli", str(tmp_path / "y"), 2.0),
        ],
    )
    monkeypatch.setenv("HERMES_HOME", str(home))

    usage, reason = _attribute_run_usage(baseline=frozenset(), eng_dir=tmp_path / "eng")
    assert usage is None
    assert reason is not None and "attributed" in reason


def test_usage_keeps_zero_recorded_tokens_distinguishable_from_missing(
    tmp_path: Path, monkeypatch
) -> None:
    """A present-but-empty session reports unavailable, never a fabricated ``0``."""
    home = tmp_path / "home"
    _write_profile_db(
        home,
        [("run", "m", 0, 0, 0, 0, 0, 0.0)],
        sessions_rows=[("run", "cli", str(tmp_path / "eng"), 1.0)],
    )
    monkeypatch.setenv("HERMES_HOME", str(home))

    usage = _profile_usage(baseline=frozenset())
    assert usage is None


def test_dry_run_records_usage_as_unavailable_not_zero(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    engagement = tmp_path / "engagement"
    monkeypatch.setattr(
        "sys.argv",
        ["benchmark.run", "--dry-run", "--eng-dir", str(engagement)],
    )

    assert main() == 0

    results = json.loads((engagement / "results.json").read_text(encoding="utf-8"))
    runner = results["runner"]
    assert runner["usage"] is None
    assert runner["usage_status"] == "unavailable"
    assert runner.get("usage_reason")


def test_usage_metric_reports_cost_per_finding() -> None:
    usage = {
        "input_tokens": 1000,
        "output_tokens": 200,
        "total_tokens": 1200,
        "api_call_count": 4,
    }
    metric = _usage_metric(usage, confirmed=12, demonstrated=16, duration_seconds=600)
    assert metric is not None
    assert metric["tokens_per_confirmed_finding"] == 100.0
    assert metric["tokens_per_demonstrated_finding"] == 75.0
    assert metric["seconds_per_confirmed_finding"] == 50.0

    # No recorded usage (a pre-telemetry engagement) must omit the metric, not invent it.
    assert _usage_metric(None, confirmed=12, demonstrated=16, duration_seconds=600) is None
    zeroed = _usage_metric(usage, confirmed=0, demonstrated=0, duration_seconds=None)
    assert zeroed is not None
    assert zeroed["tokens_per_confirmed_finding"] is None
    assert zeroed["tokens_per_demonstrated_finding"] is None


def test_summary_records_tokens_per_finding() -> None:
    result: dict[str, Any] = {
        "confirmed": 12,
        "total": 20,
        "finding_score_pct": 60.0,
        "demonstrated": 16,
        "demonstrated_score_pct": 80.0,
        "unreported_demonstrated_ids": [],
        "coverage": {"complete": True, "completed": 18, "total": 18, "percent": 100.0},
        "methodology": {"complete": True, "completed": 10, "total": 10, "percent": 100.0},
        "unmatched_findings": [],
        "multi_case_findings": [],
        "reported_false_positive_rate": {
            "false_positives": 0,
            "reported_high_medium": 12,
            "percent": 0.0,
        },
        "protocol_alignment": {"comparable": False},
        "benchmark_pass": False,
        "usage": {
            "input_tokens": 1000,
            "output_tokens": 200,
            "total_tokens": 1200,
            "api_call_count": 4,
            "tokens_per_confirmed_finding": 100.0,
            "tokens_per_demonstrated_finding": 75.0,
        },
    }
    markdown = generate_markdown_summary(result)
    assert "| Run tokens (in / out) | 1000 / 200 across 4 calls |" in markdown
    assert "| Tokens per confirmed finding | 100.0 |" in markdown
    assert "| Tokens per demonstrated finding | 75.0 |" in markdown

    # Without usage the table stays unchanged rather than showing an empty metric.
    markdown_without = generate_markdown_summary({**result, "usage": None})
    assert "Tokens per confirmed finding" not in markdown_without
