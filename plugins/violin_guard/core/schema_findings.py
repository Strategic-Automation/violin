"""Receipt-backed finding argument and storage models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class FindingClaimModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1)
    severity: Literal["Critical", "High", "Medium", "Low", "Info"]
    summary: str = Field(..., min_length=1)
    receipt_paths: list[str] = Field(
        ...,
        min_length=1,
        max_length=8,
        description=(
            "1 to 8 engagement-relative signed receipt JSON paths under evidence/executions/ "
            "sealing every evidence_paths entry. Receipts establish authenticity, not that the "
            "vulnerability claim is proven — not semantic proof."
        ),
    )
    evidence_paths: list[str] = Field(
        default_factory=list,
        max_length=16,
        description=(
            "Optional engagement-relative saved evidence files under evidence/ sealed by "
            "the cited receipt_paths."
        ),
    )


class SubmitFindingArgsModel(FindingClaimModel):
    """Submit ONE atomic finding per call, backed by authenticated execution evidence."""

    eng_dir: str
    supersedes: str | None = Field(
        default=None,
        pattern=r"^FIND-\d{3,}$",
        description=(
            "Optional existing FIND-XXX id to replace atomically (for correcting or "
            "splitting a legacy bundled finding without leaving a stale duplicate)."
        ),
    )


class FindingRecordModel(FindingClaimModel):
    """Canonical stored finding record."""

    schema_version: Literal[1] = 1
    finding_id: str = Field(..., pattern=r"^FIND-\d{3,}$")
    status: Literal["validated"] = "validated"
    execution_ids: list[str] = Field(default_factory=list)
    receipt_paths: list[str] = Field(..., min_length=1, max_length=8)
    evidence_paths: list[str] = Field(default_factory=list, max_length=16)
    created_at: str = ""
    engagement_id: str = ""
    # Optional deterministic fingerprint written by newer guard builds; older
    # records omit it, so it must stay optional and last in the model.
    fingerprint: str = ""
