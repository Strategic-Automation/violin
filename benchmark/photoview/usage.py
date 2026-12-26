"""Export only accounting columns from Hermes; never copy conversations or credentials."""

from __future__ import annotations

import sqlite3
from pathlib import Path

COLUMNS = (
    "id",
    "model",
    "started_at",
    "ended_at",
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
    "reasoning_tokens",
    "api_call_count",
    "estimated_cost_usd",
    "actual_cost_usd",
    "cost_status",
    "cost_source",
)


def readonly_connection(path: Path) -> sqlite3.Connection | None:
    """Open ``path`` read-only, or None when it is missing or unreadable.

    ``uri=True`` with ``mode=ro`` is the only way to force a read-only handle: it
    refuses to create the file or honour an inherited writable mode.
    """
    if not path.is_file():
        return None
    try:
        return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return None


def table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    """Names of ``table``'s columns, or an empty set when the table does not exist."""
    try:
        return {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def collect_usage(home: Path, started_at: float) -> dict:
    sessions = []
    for path in sorted(home.rglob("state.db")):
        if path.is_symlink():
            continue
        db = readonly_connection(path)
        if db is None:
            continue
        try:
            db.row_factory = sqlite3.Row
            columns = table_columns(db, "sessions")
            if not set(COLUMNS) <= columns:
                continue
            rows = db.execute(
                "SELECT " + ", ".join(COLUMNS) + " FROM sessions WHERE started_at >= ?",
                (started_at,),
            ).fetchall()
            sessions.extend(
                {"database": path.relative_to(home).as_posix(), **dict(row)} for row in rows
            )
        finally:
            db.close()
    billable = [row for row in sessions if row["api_call_count"]]
    actual_known = bool(billable) and all(row["actual_cost_usd"] is not None for row in billable)
    estimated_known = bool(billable) and all(
        row["estimated_cost_usd"] is not None for row in billable
    )
    return {
        "source": "Hermes session accounting for this fresh runtime",
        "sessions": sessions,
        "input_tokens": sum(row["input_tokens"] or 0 for row in sessions),
        "output_tokens": sum(row["output_tokens"] or 0 for row in sessions),
        "cache_read_tokens": sum(row["cache_read_tokens"] or 0 for row in sessions),
        "cache_write_tokens": sum(row["cache_write_tokens"] or 0 for row in sessions),
        "reasoning_tokens": sum(row["reasoning_tokens"] or 0 for row in sessions),
        "api_call_count": sum(row["api_call_count"] or 0 for row in sessions),
        "actual_cost_usd": sum(row["actual_cost_usd"] for row in billable)
        if actual_known
        else None,
        "estimated_cost_usd": sum(row["estimated_cost_usd"] for row in billable)
        if estimated_known
        else None,
        "actual_cost_complete": actual_known,
        "limitation": "Recorded provider cost is not an invoice; estimates never substitute for missing actual cost",
    }
