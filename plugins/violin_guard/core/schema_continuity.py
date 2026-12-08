"""Continuity checkpoint argument model and exported tool schema."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

from .schema_base import to_tool_schema


class RecordCheckpointArgsModel(BaseModel):
    """Record an authoritative engagement continuity snapshot to state/checkpoint.json and state/phase-summary.md."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., description="Engagement directory path")
    summary: str = Field(
        ...,
        min_length=1,
        description="Non-empty concise phase and continuity narrative",
    )
    open_items: list[str] = Field(
        default_factory=list,
        max_length=25,
        description="Deduplicated open work items or blockers (max 25)",
    )
    next_action: str = Field(
        ...,
        min_length=1,
        description="Non-empty concrete next action to resume or advance the engagement",
    )
    completed_highlights: list[str] = Field(
        default_factory=list,
        max_length=25,
        description="Deduplicated completed milestones or verified highlights (max 25)",
    )
    expected_phase: str = Field(
        "",
        description="Optional optimistic check against the authoritative PTT phase",
    )
    expected_task_id: str = Field(
        "",
        description="Optional optimistic check against the active [~] PTT task ID",
    )
    expected_revision: int | None = Field(
        default=None,
        ge=0,
        description="Optional concurrency guard matching the current checkpoint revision",
    )

    @field_validator("eng_dir", "summary", "next_action", mode="after")
    @classmethod
    def _require_non_blank(cls, value: str, info: ValidationInfo) -> str:
        if not value.strip():
            raise ValueError(f"{info.field_name} must be non-empty")
        return value


RECORD_CHECKPOINT_SCHEMA = to_tool_schema(
    RecordCheckpointArgsModel,
    name="violin_record_checkpoint",
)

__all__ = ["RECORD_CHECKPOINT_SCHEMA", "RecordCheckpointArgsModel"]
