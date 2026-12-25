"""Strict argument models and tool schemas for the guarded async worker tools.

These five tools back the Hermes v1.0.7 ``ctx.subagent_lifecycle`` service with a
fail-closed contract: the argument surface is intentionally small, every model is
``extra="forbid"``, the worker role is a closed literal, and each role's toolset
allowlist is a frozen constant that never grants raw ``terminal``, ``browser``,
``clarify``, or ``delegation`` access to a spawned lane.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .schema_base import to_tool_schema

# ---------------------------------------------------------------------------
# Fail-closed role policy
# ---------------------------------------------------------------------------

# A lane may only ever receive the toolsets named here. ``terminal``, ``browser``,
# ``clarify``, and ``delegation`` are deliberately absent so a compromised or
# confused child cannot escape the orchestrator's control or spawn grandchildren.
ROLE_TOOLSETS: dict[str, tuple[str, ...]] = {
    "researcher": ("file", "web"),
    "prober": ("violin_guard", "file", "web"),
}

#: Roles a spawn request may name. Kept in lockstep with :data:`ROLE_TOOLSETS`.
WORKER_ROLES: tuple[str, ...] = tuple(ROLE_TOOLSETS)

#: Toolsets that must never appear in any role allowlist.
FORBIDDEN_TOOLSETS: frozenset[str] = frozenset({"terminal", "browser", "clarify", "delegation"})
assert all(FORBIDDEN_TOOLSETS.isdisjoint(tools) for tools in ROLE_TOOLSETS.values())

#: Default fan-out ceiling when ``scope.yaml`` names none.
DEFAULT_MAX_CONCURRENT_WORKERS = 4

#: Strict, traversal-proof lane id shape.
LANE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")

#: PTT task ids carry the ``PT-`` prefix.
TASK_ID_RE = re.compile(r"^PT-[\w-]+$")


def normalize_lane_id(value: str) -> str:
    """Validate and return a lane id, rejecting traversal and forged shapes."""
    cleaned = str(value or "").strip()
    if not LANE_ID_RE.fullmatch(cleaned):
        raise ValueError(
            "lane_id must match [a-zA-Z0-9][a-zA-Z0-9_-]{0,63} "
            "(no path separators, dots, or leading punctuation)"
        )
    return cleaned


def role_toolsets(role: str) -> tuple[str, ...]:
    """Return the frozen toolset allowlist for a role, or raise for an unknown role."""
    try:
        return ROLE_TOOLSETS[role]
    except KeyError:
        raise ValueError(
            f"unknown worker role: {role!r}; allowed: {', '.join(WORKER_ROLES)}"
        ) from None


# ---------------------------------------------------------------------------
# Argument models
# ---------------------------------------------------------------------------


class WorkerSpawnArgsModel(BaseModel):
    """Spawn one non-blocking async worker lane backed by ctx.subagent_lifecycle."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., description="Engagement directory")
    role: Literal["researcher", "prober"] = Field(
        ...,
        description=(
            "Worker role; fixes the toolset allowlist. 'researcher' -> file+web, "
            "'prober' -> violin_guard+file+web. Raw terminal/browser/clarify/"
            "delegation are never granted."
        ),
    )
    task_id: str = Field(..., description="Active PTT task id (PT-...) the lane works on")
    phase: str = Field(..., description="Engagement phase for the lane (e.g. RECON)")
    goal: str = Field(..., description="Single concrete objective for the worker")
    context: str = Field("", description="Optional extra operator context for the worker")
    hypothesis_id: str = Field(
        "", description="Optional hypothesis id (H-...) this lane is investigating"
    )
    lane_id: str = Field(
        "",
        description=(
            "Optional explicit lane id ([a-zA-Z0-9][a-zA-Z0-9_-]{0,63}); a clean "
            "'lane-<slug>' id is generated when omitted"
        ),
    )
    model: str = Field("", description="Optional model override for the worker")
    provider: str = Field("", description="Optional provider override for the worker")

    @field_validator("task_id", mode="after")
    @classmethod
    def _validate_task_id(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not TASK_ID_RE.fullmatch(cleaned):
            raise ValueError("task_id must use the PT- prefix, e.g. PT-010")
        return cleaned

    @field_validator("phase", "goal", mode="after")
    @classmethod
    def _non_blank(cls, value: str, info) -> str:
        if not str(value or "").strip():
            raise ValueError(f"{info.field_name} must be non-empty")
        return value


class WorkerStatusArgsModel(BaseModel):
    """Read-only lifecycle status for one spawned worker lane."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., description="Engagement directory")
    lane_id: str = Field(..., description="Lane id of the worker to inspect")


class WorkerSteerArgsModel(BaseModel):
    """Send one steering message to a running worker lane."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., description="Engagement directory")
    lane_id: str = Field(..., description="Lane id of the worker to steer")
    message: str = Field(..., description="Instruction text injected into the worker")

    @field_validator("message", mode="after")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        if not str(value or "").strip():
            raise ValueError("message must be non-empty")
        return value


class WorkerCancelArgsModel(BaseModel):
    """Request cancellation of one worker lane."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., description="Engagement directory")
    lane_id: str = Field(..., description="Lane id of the worker to cancel")
    reason: str = Field(..., description="Operator reason for cancelling the lane")

    @field_validator("reason", mode="after")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        if not str(value or "").strip():
            raise ValueError("reason must be non-empty")
        return value


class WorkerCollectArgsModel(BaseModel):
    """Collect a worker lane's terminal result, optionally waiting up to a deadline."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., description="Engagement directory")
    lane_id: str = Field(..., description="Lane id of the worker to collect")
    timeout_seconds: float = Field(
        0.0,
        ge=0.0,
        le=300.0,
        allow_inf_nan=False,
        description=(
            "Bounded wait in seconds (0-300). 0 returns immediately; a positive "
            "value waits for terminal state then returns the result without "
            "erroring on NOT_READY."
        ),
    )


# ---------------------------------------------------------------------------
# JSON tool schemas
# ---------------------------------------------------------------------------

WORKER_SPAWN_SCHEMA = to_tool_schema(WorkerSpawnArgsModel, name="violin_worker_spawn")
WORKER_STATUS_SCHEMA = to_tool_schema(WorkerStatusArgsModel, name="violin_worker_status")
WORKER_STEER_SCHEMA = to_tool_schema(WorkerSteerArgsModel, name="violin_worker_steer")
WORKER_CANCEL_SCHEMA = to_tool_schema(WorkerCancelArgsModel, name="violin_worker_cancel")
WORKER_COLLECT_SCHEMA = to_tool_schema(WorkerCollectArgsModel, name="violin_worker_collect")

__all__ = [
    "DEFAULT_MAX_CONCURRENT_WORKERS",
    "FORBIDDEN_TOOLSETS",
    "LANE_ID_RE",
    "ROLE_TOOLSETS",
    "TASK_ID_RE",
    "WORKER_ROLES",
    "WORKER_CANCEL_SCHEMA",
    "WORKER_COLLECT_SCHEMA",
    "WORKER_SPAWN_SCHEMA",
    "WORKER_STATUS_SCHEMA",
    "WORKER_STEER_SCHEMA",
    "WorkerCancelArgsModel",
    "WorkerCollectArgsModel",
    "WorkerSpawnArgsModel",
    "WorkerStatusArgsModel",
    "WorkerSteerArgsModel",
    "normalize_lane_id",
    "role_toolsets",
]
