"""Coverage matrix and methodology gate disposition argument models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .schema_base import MAX_RECORD_BATCH_SIZE, require_non_blank


class NegativeConfidenceModel(BaseModel):
    """Confidence checklist required before treating a negative/zero-finding result as complete."""

    model_config = ConfigDict(extra="forbid")

    target_reached: bool = Field(
        ...,
        description=(
            "True only if the target endpoint/service was actually reached "
            "(no DNS, routing, TLS, or auth failure)."
        ),
    )
    checks_loaded: bool = Field(
        ...,
        description=(
            "True only if the scanner or probe loaded its intended rules, templates, "
            "wordlists, or checks."
        ),
    )
    meaningful_observations: bool = Field(
        ...,
        description=(
            "True only if saved output contains concrete probe observations rather than "
            "empty or unprobed bytes."
        ),
    )
    corroboration: Literal[
        "second-technique",
        "manual-probe",
        "protocol-validation",
        "not-required",
    ] = Field(
        "not-required",
        description=(
            "Independent corroboration method for negative or zero-finding results. "
            "Broad automated zero-finding scans cannot use 'not-required'."
        ),
    )
    broad_automated_scan: bool = Field(
        False,
        description=(
            "True when the negative result comes from a broad automated scanner sweep "
            "(requires independent corroboration)."
        ),
    )
    warnings_present: bool = Field(
        False,
        description="True if scanner warnings or non-fatal errors appeared in output.",
    )
    parser_ok: bool = Field(
        True,
        description="False if scanner output was malformed, truncated, or failed to parse.",
    )
    timed_out_or_cancelled: bool = Field(
        False,
        description="True if the probe or scan timed out or was cancelled before finishing.",
    )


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
    status: Literal["tested", "not_applicable", "blocked", "pending", "deferred"] = Field(
        ...,
        description=(
            "Disposition status: 'tested', 'not_applicable', 'blocked', 'deferred', or 'pending'. "
            "Pending cells may be recorded incrementally but still block VULN_RESEARCH close. "
            "'deferred' requires a valid DEF-NNN record created via violin_manage_deferred."
        ),
    )
    evidence_or_reason: str = Field(
        "",
        description=(
            "Required for non-pending entries: 'tested' must cite evidence/, FIND-NNN, or H-NNN; "
            "'not_applicable' must cite an evidence/ file; 'blocked' must name the guard; "
            "'deferred' must cite a valid DEF-NNN deferral ID. Optional when status='pending'."
        ),
    )
    result_disposition: Literal["positive", "negative", "inconclusive", "failed"] | None = Field(
        default=None,
        description=(
            "Optional outcome classification ('positive', 'negative', 'inconclusive', or 'failed'). "
            "'inconclusive' and 'failed' cannot close an obligation; 'negative' triggers "
            "confidence-gate validation."
        ),
    )
    negative_confidence: NegativeConfidenceModel | None = Field(
        default=None,
        description=(
            "Optional confidence checklist validating a negative/zero-finding result "
            "(reachability, loaded checks, meaningful observations, parser health, warnings, "
            "and corroboration)."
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
        description=(
            "Batch of 1-25 disposition entries validated atomically before persistence. "
            "Entries with result_disposition='negative' require negative_confidence: "
            '{"target_reached": true, "checks_loaded": true, "meaningful_observations": true}.'
        ),
    )
    allow_partial: bool = Field(
        default=False,
        description=(
            "When true, persist valid entries even if other entries fail validation, "
            "returning rejected items separately."
        ),
    )

    @field_validator("eng_dir", mode="after")
    @classmethod
    def _validate_eng_dir(cls, value: str) -> str:
        return require_non_blank(value, "eng_dir")
