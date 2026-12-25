"""Engagement task and hypothesis argument models."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..core.skills.skill_policy import (
    _SOURCE_ROUTES,
    _VULNERABILITY_ROUTES,
    _normalize,
    _vulnerability_class_suggestion,
)
from .schema_base import MAX_RECORD_BATCH_SIZE, require_non_blank
from .schema_records import NegativeConfidenceModel


class RecordPttArgsModel(BaseModel):
    """Start one untouched [ ] PTT task with [~], or review the active task after a completed batch. A non-empty note is required; reviewed batches are bound automatically."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str
    id: str
    status: str = Field(
        "",
        description=(
            "Starting an untouched task requires '[~]'. '[x]' means completed, '[-]' "
            "cancelled, and '[!]' blocked; those tokens are for review/close transitions, "
            "not starting a task. Outside batch review, only the active '[~]' task may be "
            "closed. Must be a literal bracket token (not 'in_progress')."
        ),
    )
    note: str = Field(
        ..., description="Non-empty lifecycle note describing this start, review, or close"
    )
    skill: str = Field(
        "",
        description=(
            "Selected Violin skill on every PTT update. Optional in VULN_RESEARCH/EXPLOITATION "
            "when hypothesis_id is supplied (auto-routed from the hypothesis vuln_class)."
        ),
    )
    technique: str = Field(..., description="Concrete technique required on every PTT update")
    hypothesis_id: str = Field(
        "", description="Required for every VULN_RESEARCH PTT start, update, or close"
    )
    result_disposition: Literal["positive", "negative", "inconclusive", "failed"] | None = Field(
        default=None,
        description=(
            "Optional outcome classification ('positive', 'negative', 'inconclusive', or 'failed') "
            "for the reviewed batch. 'inconclusive' and 'failed' block '[x]' closeout; 'negative' "
            "requires passing negative_confidence gates before closing with '[x]'."
        ),
    )
    negative_confidence: NegativeConfidenceModel | None = Field(
        default=None,
        description=(
            "Optional negative-result confidence checklist evaluated before closing a PTT task "
            "with '[x]'."
        ),
    )
    title: str = Field("", description="Required when explicitly creating a new PTT task")
    phase: str = Field("", description="Phase for an explicitly created PTT task")
    parent_task_id: str = Field(
        "",
        description=(
            "Optional parent PTT task ID when opening a scenario handoff; pauses the parent "
            "and opens or queues this child task while preserving one active '[~]' task."
        ),
    )
    handoff_trigger: str = Field(
        "",
        description=(
            "Optional scenario handoff trigger from skills/pentest/references/handoff-graph.yaml "
            "(required whenever parent_task_id is provided)."
        ),
    )
    handoff_evidence: str = Field(
        "",
        description=(
            "Optional non-empty evidence path or hypothesis ID justifying the scenario handoff "
            "(required whenever parent_task_id is provided)."
        ),
    )

    @field_validator("note", mode="after")
    @classmethod
    def _non_blank_note(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("task id and non-empty lifecycle note required")
        return value


class HypothesisBatchItemModel(BaseModel):
    """Single hypothesis entry for single-record or batch recording.

    Safe retry: pass an explicit ``id`` (such as ``H-001``) or inspect
    ``hypotheses.md`` before retrying an unacknowledged call so retries remain
    idempotent instead of allocating duplicate records.
    """

    model_config = ConfigDict(extra="forbid")

    service: str = ""
    port: str = ""
    id: str = Field(
        "",
        description=(
            "Hypothesis identifier (e.g. 'H-001' or '001'). Optional on initial creation "
            "(auto-allocates sequential IDs); pass an explicit 'id' when updating or retrying "
            "an unacknowledged call after inspecting hypotheses.md to avoid duplicate records."
        ),
    )
    title: str = ""
    status: str = Field(
        "",
        description=(
            "Canonical status: 'Candidate', 'Likely', 'Validated', or 'Rejected'. "
            "When status='Validated', 'runtime_evidence' is required (path under evidence/). "
            "When status='Rejected', 'verification_status' ('syntax_confirmed' or 'not_implemented'), "
            "'test_command', 'test_response', and 'rejection_reason' are required."
        ),
    )
    confidence: str = Field("", description="0.1-1.0 guesstimate; escalate only with evidence")
    timebox: str = Field("", description="e.g. 4 tool batches or 30 min — then re-evaluate")
    cheapest_test: str = Field(
        "", description="Single cheapest probe that discriminates this theory"
    )
    phase: str = Field(
        "",
        description=(
            "Canonical engagement phase (e.g. 'VULN_RESEARCH', 'EXPLOITATION'). "
            "Explicit phase and target bindings are required for guarded command admission; "
            "incomplete records are denied rather than silently inferred."
        ),
    )
    target: str = Field(
        "",
        description=(
            "In-scope target host/IP/URL. Explicit target and phase bindings are required "
            "for guarded command admission; incomplete records are denied rather than silently inferred."
        ),
    )
    vuln_class: str = Field(
        "",
        description=(
            "Canonical vulnerability route key (lowercase; underscores and spaces map to '-'). "
            "Accepted keys: " + ", ".join(sorted(_VULNERABILITY_ROUTES)) + "."
        ),
    )
    rationale: str = ""
    evidence: str = ""
    cve_research: str = Field(
        "",
        description=(
            "Required before exploitation: online CVE/advisory query, source, and outcome. Truthful"
            " no-results/not-applicable/unavailable outcomes are allowed."
        ),
    )
    exploit_research: str = Field(
        "",
        description=(
            "Required before exploitation: online PoC/exploit query, source, and outcome. Truthful"
            " no-results/unavailable outcomes are allowed."
        ),
    )
    test_command: str = Field("", description="Exact syntax tested, including argument order")
    test_response: str = Field("", description="Exact decisive response or error")
    verification_status: str = Field(
        "",
        description=(
            "Required when status='Rejected': must be 'syntax_confirmed' or 'not_implemented'. "
            "Use 'syntax_uncertain' or 'not_tested' to keep hypothesis active for re-testing."
        ),
    )
    kill_criteria: str = Field(
        "",
        description="Evidence that contradicts, or no new info in N batches — then kill & log in Decoy Trail",
    )
    rejection_reason: str = Field(
        "", description="Why a rejected hypothesis is safe to stop pursuing"
    )
    next_step: str = ""
    research_attempted: bool = Field(
        False,
        description="Flag indicating a research attempt was made to discover prior work or techniques",
    )
    candidate_source: str = Field(
        "",
        description=(
            "Optional normalized source route: "
            + ", ".join(sorted(_SOURCE_ROUTES))
            + ". When present, it can select the PTT skill unless vuln_class has a "
            "higher-priority route. api-enumeration is a technique-as-source "
            "alias for api-testing; use vuln_class for the vulnerability type."
        ),
    )
    entry_point: str = ""
    data_flow: str = ""
    source_evidence: str = ""
    runtime_evidence: str = Field(
        "",
        description=(
            "Required when status is Validated. One or more comma-separated, engagement-relative "
            "evidence file paths; globs and semicolon-separated values are not accepted."
        ),
    )
    evidence_paths: list[str] = Field(
        default_factory=list,
        max_length=16,
        description=(
            "Optional engagement-relative saved output files under evidence/ supporting this "
            "hypothesis (the same shape as finding-side evidence_paths). Values are merged "
            "into runtime_evidence."
        ),
    )

    @field_validator("confidence", "port", mode="before")
    @classmethod
    def _coerce_numeric_to_token(cls, value: Any) -> Any:
        """Accept a numeric confidence or port (never bool) and coerce it to string."""
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
        return value

    @field_validator("vuln_class", mode="after")
    @classmethod
    def _normalise_vuln_class(cls, value: str) -> str:
        """Map a human-readable vuln_class to its canonical route key."""
        canonical = _normalize(value)
        if not canonical:
            return value
        if canonical not in _VULNERABILITY_ROUTES:
            suggestion = _vulnerability_class_suggestion(canonical)
            message = f"unknown vuln_class {value!r}"
            if suggestion:
                message += f". Did you mean '{suggestion}'?"
                separator = " "
            else:
                separator = ". "
            raise ValueError(
                f"{message}{separator}Valid classes are: "
                + ", ".join(sorted(_VULNERABILITY_ROUTES))
            )
        return canonical

    @model_validator(mode="after")
    def _merge_evidence_paths(self) -> HypothesisBatchItemModel:
        """Fold finding-shaped evidence_paths into runtime_evidence."""
        if self.evidence_paths:
            merged = [p.strip() for p in self.runtime_evidence.split(",") if p.strip()]
            for path in self.evidence_paths:
                if path not in merged:
                    merged.append(path)
            self.runtime_evidence = ", ".join(merged)
        return self


_SINGLE_RECORD_FIELDS = frozenset(HypothesisBatchItemModel.model_fields)


class RecordHypothesisArgsModel(HypothesisBatchItemModel):
    """Record or update one hypothesis row, or an atomic batch of up to 25 hypotheses.

    Provide either top-level single-record hypothesis fields OR ``hypotheses`` (never
    both, never empty). Safe retry: if a response is lost or a call is retried after
    an error, inspect ``hypotheses.md`` first or pass an explicit ``id`` (e.g. ``H-001``)
    so retries update idempotently instead of creating duplicate entries.
    """

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., min_length=1, description="Engagement directory path")
    hypotheses: list[HypothesisBatchItemModel] | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_RECORD_BATCH_SIZE,
        description=(
            "Optional batch of 1-25 hypothesis entries to validate and persist atomically. "
            "Must not be combined with top-level single-record hypothesis fields. "
            "Pass explicit 'id' values or inspect hypotheses.md before retrying a batch."
        ),
    )

    @field_validator("eng_dir", mode="after")
    @classmethod
    def _validate_eng_dir(cls, value: str) -> str:
        return require_non_blank(value, "eng_dir")

    @model_validator(mode="after")
    def _validate_single_or_batch(self) -> RecordHypothesisArgsModel:
        """Enforce mutually exclusive single-record vs. batch mode."""
        single_fields = sorted(self.model_fields_set & _SINGLE_RECORD_FIELDS)
        has_batch = self.hypotheses is not None
        if has_batch and single_fields:
            raise ValueError(
                "provide either single-record hypothesis fields or 'hypotheses' batch, not both "
                f"(conflicting top-level fields: {', '.join(single_fields)})"
            )
        if not has_batch and not single_fields:
            raise ValueError(
                "provide either single-record hypothesis fields or a non-empty 'hypotheses' batch"
            )
        if has_batch:
            for index, item in enumerate(self.hypotheses or ()):
                if not item.model_fields_set:
                    raise ValueError(f"hypotheses[{index}] must set at least one hypothesis field")
        return self


class ReviewBatchArgsModel(BaseModel):
    """Review a completed batch and release its sync lock. Use `next_technique` (there is no `technique` field). Submit findings separately."""

    model_config = ConfigDict(extra="forbid")

    outcome: str = ""
    evidence_paths: list[str] = Field(default_factory=list)
    next_action: str = ""
    next_technique: str = ""
    eng_dir: str
    phase: str = Field(
        "",
        description=(
            "Accepted for argument parity with `violin_exec`/`violin_record_ptt`, which require "
            "it. The reviewed batch's phase always comes from the active PTT task, so this value "
            "is never used to re-bind the phase."
        ),
    )
    id: str = Field(..., description="Active PTT task id")
    status: str = Field(
        "[~]",
        description=(
            "PTT status after review. Defaults to '[~]' so continued same-phase work keeps the "
            "same task. Only the active '[~]' task can be closed outside a batch; use '[x]' "
            "to complete it or '[-]' to cancel it. '[!]' marks a blocked task during review, "
            "not when starting one."
        ),
    )
    note: str = Field(..., description="Truthful result/evidence review")
    skill: str = Field(
        "",
        description="Required on every update; defaults to the active execution binding (or fp-check if specified)",
    )
    hypothesis_id: str = Field(
        "", description="Required for every VULN_RESEARCH PTT start, update, or close"
    )
    result_disposition: Literal["positive", "negative", "inconclusive", "failed"] | None = Field(
        default=None,
        description=(
            "Optional outcome classification ('positive', 'negative', 'inconclusive', or 'failed') "
            "for the reviewed batch. 'inconclusive' and 'failed' block '[x]' closeout; 'negative' "
            "requires passing negative_confidence gates before closing with '[x]'."
        ),
    )
    negative_confidence: NegativeConfidenceModel | None = Field(
        default=None,
        description=(
            "Optional negative-result confidence checklist evaluated before closing a PTT task "
            "with '[x]'."
        ),
    )
