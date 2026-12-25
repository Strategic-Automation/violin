"""Versioned executor state for Violin 4.0 engagements.

Schema v2 adds lane-partitioned sync state (``lanes``) on top of the original
single-lane document. Every v1 document remains readable: its single ``sync``
partition is preserved verbatim and the missing ``lanes`` map simply defaults to
empty, so single-lane engagements are byte-for-byte unaffected.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class RuntimeStateError(ValueError):
    """Persisted executor state is malformed or unsupported for this release."""


class _StateModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Reservation(_StateModel):
    phase: str
    remaining: int = Field(ge=1)
    created_at: str


class ExecutionAccount(_StateModel):
    command: str
    phase: str
    reserved: bool
    accounted_at: str


class PendingCommand(_StateModel):
    command: str
    phase: str
    execution_id: str | None = None


class PendingBatch(_StateModel):
    batch_id: str
    commands: list[PendingCommand]
    phase: str
    created_at: str
    ptt_task_id: str
    ptt_reviewed: bool = False
    credit_limit: int = Field(ge=0)
    ptt_note: str | None = None
    ptt_reviewed_at: str | None = None


class RebindAuditEntry(_StateModel):
    timestamp: str
    batch_id: str
    old_task_id: str
    new_task_id: str
    note: str


class HeartbeatState(_StateModel):
    pending: bool = False
    reason: str | None = None
    created_at: str | None = None


class LastCheck(_StateModel):
    command: str
    phase: str
    at: str
    execution_id: str | None = None


class CountsState(_StateModel):
    commands: int = Field(default=0, ge=0)
    messages: int = Field(default=0, ge=0)
    last_check: LastCheck | None = None
    execution_ids: list[str] = Field(default_factory=list)


class SyncState(_StateModel):
    credit: int | None = Field(default=None, ge=0)
    reservations: dict[str, Reservation] = Field(default_factory=dict)
    pending: PendingBatch | None = None
    rebind_audit: list[RebindAuditEntry] = Field(default_factory=list)
    execution_accounts: dict[str, ExecutionAccount] = Field(default_factory=dict)


class LaneState(_StateModel):
    """One concurrent subagent lane's isolated sync partition.

    The implicit single-lane engagement ("default") is represented by the
    top-level ``RuntimeState.sync``; ``LaneState`` entries exist only for
    explicitly registered non-default lanes.
    """

    lane_id: str
    session_id: str = ""
    task_id: str | None = None
    role: str = "default"
    sync: SyncState = Field(default_factory=SyncState)
    status: Literal["active", "stopped"] = "active"
    updated_at: str = ""


class RuntimeState(_StateModel):
    schema_version: Literal[1, 2] = 2
    sync: SyncState = Field(default_factory=SyncState)
    counts: CountsState = Field(default_factory=CountsState)
    heartbeat: HeartbeatState = Field(default_factory=HeartbeatState)
    lanes: dict[str, LaneState] = Field(default_factory=dict)


_LEGACY_FILES = ("sync.json", "counts.json", "heartbeat.json")


def load_runtime_state(path: Path) -> RuntimeState:
    """Load v4 state, reject legacy state, or return clean-engagement defaults.

    Both schema v1 (single-lane) and v2 (lane-partitioned) documents load. A v1
    document is migrated in memory to v2 with an empty ``lanes`` map while its
    top-level ``sync`` state is preserved intact. Any other schema version,
    malformed JSON, or a document that fails the typed boundary is rejected
    fail-closed.
    """
    legacy = [name for name in _LEGACY_FILES if (path.parent / name).exists()]
    if legacy:
        names = ", ".join(legacy)
        raise RuntimeStateError(
            f"Violin 3.3 state ({names}) cannot be used by Violin 4.0; "
            "start a new engagement directory before continuing"
        )

    if path.exists():
        try:
            state = RuntimeState.model_validate_json(path.read_text(encoding="utf-8"), strict=True)
        except (OSError, json.JSONDecodeError, ValidationError) as exc:
            raise RuntimeStateError(f"runtime state is malformed or unsupported: {exc}") from exc
        if state.schema_version == 1:
            # Migrate the legacy single-lane document in memory; the next write
            # persists it as v2. The top-level `sync` partition is untouched.
            state = state.model_copy(update={"schema_version": 2})
        return state
    return RuntimeState()


def timestamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")
