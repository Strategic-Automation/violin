"""Coverage matrix and methodology gate disposition argument models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .schema_base import MAX_RECORD_BATCH_SIZE, require_non_blank


class DispositionEntryInputModel(BaseModel):
    """Single coverage obligation or methodology gate disposition entry."""

    model_config = ConfigDict(extra="forbid")

    key: str = Field(
        ...,
        min_length=1,
        description=(
            "Exact lowercased obligation key (from scope.yaml engagement.coverage_obligations "
            "or discovered service inventory) or WSTG methodology gate key."
        ),
    )
    status: Literal["tested", "not_applicable", "blocked", "pending"] = Field(
        ...,
        description=(
            "Disposition status: 'tested', 'not_applicable', 'blocked', or 'pending'. "
            "Pending cells may be recorded incrementally but still block VULN_RESEARCH close."
        ),
    )
    evidence_or_reason: str = Field(
        "",
        description=(
            "Required for non-pending entries: 'tested' must cite evidence/, FIND-NNN, or H-NNN; "
            "'not_applicable' must cite an evidence/ file; 'blocked' must name the guard. "
            "Optional when status='pending'."
        ),
    )


class RecordDispositionsArgsModel(BaseModel):
    """Record or update 1-25 coverage matrix or methodology gate dispositions atomically."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., min_length=1, description="Engagement directory path.")
    document: Literal["coverage", "methodology"] = Field(
        ...,
        description=(
            "Target disposition document: 'coverage' (state/coverage-matrix.yaml) or "
            "'methodology' (state/methodology-gates.yaml)."
        ),
    )
    entries: list[DispositionEntryInputModel] = Field(
        ...,
        min_length=1,
        max_length=MAX_RECORD_BATCH_SIZE,
        description="Batch of 1-25 disposition entries validated atomically before persistence.",
    )

    @field_validator("eng_dir", mode="after")
    @classmethod
    def _validate_eng_dir(cls, value: str) -> str:
        return require_non_blank(value, "eng_dir")
