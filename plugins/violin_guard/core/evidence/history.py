"""Authoritative JSONL execution history with a rendered Markdown view.

All execution records are stored as typed JSON objects in ``state/history.jsonl``
so command strings containing delimiters, quotes, or metadata tokens never corrupt
parsing. ``state/history.md`` is appended as a human-readable view.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ...core.engagement.state import ensure_dir, lock_file, resolve_eng_dir

_FAILED_EXECUTION_STATUSES = frozenset(
    {"failed", "error", "timeout", "timed_out", "cancelled", "blocked"}
)


@dataclass(frozen=True)
class HistoryEntry:
    """One structured execution record persisted in ``state/history.jsonl``."""

    timestamp: str
    phase: str
    exit_code: int
    command: str
    status: str = ""
    receipt: str = ""
    execution_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "phase": self.phase,
            "exit_code": self.exit_code,
            "status": self.status,
            "command": self.command,
            "receipt": self.receipt,
            "execution_id": self.execution_id,
        }

    def format_markdown_line(self) -> str:
        clean_command = normalize_command(self.command) if "\n" in self.command else self.command
        status_field = f" | status={self.status}" if self.status else ""
        line = (
            f"- {self.timestamp} | phase={self.phase} | exit_code={self.exit_code}"
            f"{status_field} | command={clean_command}"
        )
        if self.receipt:
            line += f" | receipt={self.receipt}"
        if self.execution_id:
            line += f" | execution_id={self.execution_id}"
        return line


def normalize_command(command: str) -> str:
    """Normalize whitespace and newlines in a command string for reliable history matching."""
    if not command:
        return ""
    lines = command.splitlines()
    cleaned_parts = [part.strip() for part in lines if part.strip()]
    return " ".join(cleaned_parts)


def _history_jsonl_path(eng_dir: str | Path) -> Path:
    return resolve_eng_dir(eng_dir) / "state" / "history.jsonl"


def _history_md_path(eng_dir: str | Path) -> Path:
    return resolve_eng_dir(eng_dir) / "state" / "history.md"


def _load_history_unlocked(path: Path) -> list[HistoryEntry]:
    """Parse ``state/history.jsonl`` without acquiring the file lock.

    Callers holding ``lock_file(path)`` must use this helper because ``FileLock``
    instances created per ``lock_file(...)`` call are not re-entrant.
    """
    if not path.exists():
        return []
    entries: list[HistoryEntry] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"corrupt history.jsonl line {line_no}: {exc.msg}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("command"), str):
            raise ValueError(f"corrupt history.jsonl line {line_no}: expected record object")
        exit_raw = payload.get("exit_code", 0)
        if isinstance(exit_raw, bool) or not isinstance(exit_raw, int):
            raise ValueError(f"corrupt history.jsonl line {line_no}: invalid exit_code")
        entries.append(
            HistoryEntry(
                timestamp=str(payload.get("timestamp") or ""),
                phase=str(payload.get("phase") or ""),
                exit_code=exit_raw,
                command=payload["command"],
                status=str(payload.get("status") or ""),
                receipt=str(payload.get("receipt") or ""),
                execution_id=str(payload.get("execution_id") or ""),
            )
        )
    return entries


def load_history(eng_dir: str | Path) -> list[HistoryEntry]:
    """Load structured execution history records from ``state/history.jsonl``."""
    path = _history_jsonl_path(eng_dir)
    if not path.exists():
        return []
    with lock_file(path):
        return _load_history_unlocked(path)


def append_history(
    eng_dir: str | Path,
    command: str,
    phase: str,
    exit_code: int,
    receipt_path: str = "",
    status: str = "",
    execution_id: str = "",
) -> None:
    """Append one execution record, idempotently when an execution ID is supplied."""
    jsonl_path = _history_jsonl_path(eng_dir)
    md_path = _history_md_path(eng_dir)
    ensure_dir(jsonl_path.parent)
    stamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    entry = HistoryEntry(
        timestamp=stamp,
        phase=phase,
        exit_code=int(exit_code),
        command=command,
        status=status,
        receipt=receipt_path,
        execution_id=execution_id,
    )
    with lock_file(jsonl_path):
        if execution_id and any(
            item.execution_id == execution_id for item in _load_history_unlocked(jsonl_path)
        ):
            return
        with jsonl_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        with md_path.open("a", encoding="utf-8", newline="\n") as md_handle:
            md_handle.write(entry.format_markdown_line() + "\n")


def history_contains(eng_dir: str | Path, command: str) -> bool:
    """Return True if ``command`` appears anywhere in ``state/history.jsonl``."""
    norm_target = normalize_command(command)
    for entry in load_history(eng_dir):
        if entry.command == command or normalize_command(entry.command) == norm_target:
            return True
    return False


def _previous_run_failed(entry: HistoryEntry) -> bool:
    """Return True when the recorded execution failed, timed out, or was blocked."""
    if entry.exit_code != 0:
        return True
    return entry.status.lower() in _FAILED_EXECUTION_STATUSES


def check_history_staleness(
    eng_dir: str | Path, command: str, *, allow_pending_repeat: bool = False
) -> tuple[list[str], list[str], list[str]]:
    """Check if the command is an exact repeat of the last recorded command.

    Returns ``(errors, warnings, infos)`` tuples — compatible with GuardResult.add_* callers.
    """
    errors: list[str] = []
    warnings: list[str] = []
    infos: list[str] = []
    jsonl_path = _history_jsonl_path(eng_dir)

    if not jsonl_path.exists():
        infos.append("history.jsonl does not exist — will be recorded after command runs")
        return errors, warnings, infos

    entries = load_history(eng_dir)
    if not entries:
        infos.append("history.jsonl is empty — first command will be recorded")
        return errors, warnings, infos

    last_entry = entries[-1]
    is_repeat = last_entry.command == command or (
        normalize_command(last_entry.command) == normalize_command(command)
    )
    if is_repeat and allow_pending_repeat:
        infos.append("exact repeat belongs to the pending batch; allowing reconciliation/retry")
    elif is_repeat and _previous_run_failed(last_entry):
        infos.append(
            "exact repeat allowed: the previous identical command did not complete "
            "successfully, so re-running after fixing its preconditions is expected"
        )
    elif is_repeat:
        errors.append(
            "command appears to be an exact repeat of the last recorded command: "
            + last_entry.format_markdown_line()
        )

    return errors, warnings, infos


__all__ = [
    "HistoryEntry",
    "normalize_command",
    "load_history",
    "append_history",
    "history_contains",
    "check_history_staleness",
]
