"""Token usage is recorded, and reported as a cost per confirmed finding.

The harness has no other view of the agent's tokens: the CLI writes them to the
profile's ``state.db`` and every run artifact carries only wall-clock. These tests
pin the read, the per-finding arithmetic, and the report rows.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from benchmark.run import _profile_usage
from benchmark.score import _usage_metric
from benchmark.score_report import generate_markdown_summary

_SCHEMA = """
CREATE TABLE session_model_usage (
    session_id TEXT, model TEXT, api_call_count INTEGER, input_tokens INTEGER,
    output_tokens INTEGER, cache_read_tokens INTEGER, reasoning_tokens INTEGER,
    estimated_cost_usd REAL
)
"""


def _write_profile_db(root: Path, rows: list[tuple[Any, ...]]) -> None:
    profile = root / "profiles" / "violin"
    profile.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(profile / "state.db")
    try:
        connection.execute(_SCHEMA)
        connection.executemany("INSERT INTO session_model_usage VALUES (?,?,?,?,?,?,?,?)", rows)
        connection.commit()
    finally:
        connection.close()


def test_profile_usage_sums_the_run_and_tolerates_a_missing_store(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "absent"))
    assert _profile_usage() is None

    home = tmp_path / "home"
    _write_profile_db(
        home,
        [
            ("s1", "deepseek/deepseek-v4.1-flash", 10, 1000, 200, 50, 30, 0.01),
            ("s1", "deepseek/deepseek-v4.1-flash", 5, 500, 100, 0, 0, 0.005),
        ],
    )
    monkeypatch.setenv("HERMES_HOME", str(home))

    usage = _profile_usage()
    assert usage is not None
    assert usage["input_tokens"] == 1500
    assert usage["output_tokens"] == 300
    assert usage["total_tokens"] == 1800
    assert usage["cache_read_tokens"] == 50
    assert usage["reasoning_tokens"] == 30
    assert usage["api_call_count"] == 15
    assert usage["estimated_cost_usd"] == 0.015


def test_profile_usage_ignores_an_empty_but_present_store(tmp_path: Path, monkeypatch) -> None:
    home = tmp_path / "home"
    _write_profile_db(home, [])
    monkeypatch.setenv("HERMES_HOME", str(home))
    assert _profile_usage() is None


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
