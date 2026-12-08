"""Structured hypothesis-board log entry models (Observations, Research Log, Decoy Trail)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .engagement.hypothesis_record import normalize_hypothesis_id
from .schema_base import MAX_RECORD_BATCH_SIZE, require_non_blank

BOARD_LOG_PREFIXES: dict[str, str] = {
    "observation": "OBS-",
    "research": "RES-",
    "decoy": "DEC-",
}


def normalize_board_log_id(entry_kind: str, value: object) -> str:
    """Normalize a board log ID (e.g. ``OBS-1`` or ``001``) to canonical ``PREFIX-NNN``."""
    prefix = BOARD_LOG_PREFIXES.get(entry_kind)
    if prefix is None:
        raise ValueError(f"unknown board log entry_kind {entry_kind!r}")
    normalized = str(value or "").strip()
    if not normalized:
        return ""
    upper = normalized.upper()
    if upper.startswith(prefix):
        digits = normalized[len(prefix) :].strip()
    elif "-" in normalized:
        raise ValueError(
            f"{entry_kind} log id must be numeric or start with {prefix} (got {value!r})"
        )
    else:
        digits = normalized
    if not digits.isdigit():
        raise ValueError(
            f"{entry_kind} log id must be numeric or in the form {prefix}001 (got {value!r})"
        )
    return f"{prefix}{digits.zfill(3)}"


def normalize_linked_hypotheses(values: list[str]) -> list[str]:
    """Normalize linked hypothesis references into deduplicated ``H-NNN`` identifiers."""
    normalized: list[str] = []
    seen: set[str] = set()
    for item in values:
        raw = item.strip()
        if not raw:
            raise ValueError("linked_hypotheses entries must be non-empty hypothesis IDs")
        canonical = f"H-{normalize_hypothesis_id(raw)}"
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)
    return normalized


class _BoardLogEntryBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(
        "",
        description=(
            "Optional log entry identifier (e.g. 'OBS-001', 'RES-001', 'DEC-001'). "
            "Omit to auto-allocate a collision-free sequential ID; pass an explicit ID "
            "to update an existing row in place on retry."
        ),
    )
    linked_hypotheses: list[str] = Field(
        default_factory=list,
        max_length=16,
        description="Optional linked hypothesis IDs (e.g. ['H-001']).",
    )

    @field_validator("linked_hypotheses", mode="after")
    @classmethod
    def _validate_linked_hypotheses(cls, values: list[str]) -> list[str]:
        return normalize_linked_hypotheses(values)

    @model_validator(mode="after")
    def _normalize_id(self) -> _BoardLogEntryBase:
        entry_kind = getattr(self, "entry_kind", "")
        if self.id.strip():
            self.id = normalize_board_log_id(entry_kind, self.id)
        else:
            self.id = ""
        return self


class ObservationLogEntryModel(_BoardLogEntryBase):
    """Structured entry for the ``## Observations`` table on ``hypotheses.md``."""

    entry_kind: Literal["observation"]
    source: str = Field(..., min_length=1, description="Source endpoint, command, or artifact")
    detail: str = Field(..., min_length=1, description="Factual observation detail")

    @field_validator("source", "detail", mode="after")
    @classmethod
    def _require_non_blank(cls, value: str, info) -> str:
        return require_non_blank(value, info.field_name or "field")


class ResearchLogEntryModel(_BoardLogEntryBase):
    """Structured entry for the ``## Research Log`` table on ``hypotheses.md``."""

    entry_kind: Literal["research"]
    topic: str = Field(..., min_length=1, description="Component, CVE, or research question")
    source: str = Field(..., min_length=1, description="Advisory, NVD, or reference consulted")
    summary: str = Field(..., min_length=1, description="Truthful outcome and applicability")

    @field_validator("topic", "source", "summary", mode="after")
    @classmethod
    def _require_non_blank(cls, value: str, info) -> str:
        return require_non_blank(value, info.field_name or "field")


class DecoyTrailEntryModel(_BoardLogEntryBase):
    """Structured entry for the ``## Decoy Trail`` table on ``hypotheses.md``."""

    entry_kind: Literal["decoy"]
    approach: str = Field(..., min_length=1, description="Killed approach or probe signature")
    why_killed: str = Field(..., min_length=1, description="Why the approach was ruled out")
    evidence: str = Field("", description="Optional supporting evidence path or outcome")

    @field_validator("approach", "why_killed", mode="after")
    @classmethod
    def _require_non_blank(cls, value: str, info) -> str:
        return require_non_blank(value, info.field_name or "field")


BoardLogEntryModel = Annotated[
    ObservationLogEntryModel | ResearchLogEntryModel | DecoyTrailEntryModel,
    Field(discriminator="entry_kind"),
]


def _strip_discriminator(schema: dict[str, Any]) -> None:
    """Strip OpenAPI ``discriminator`` metadata whose ``#/$defs/...`` mapping breaks $ref inlining."""

    def _walk(node: object) -> None:
        if isinstance(node, dict):
            node.pop("discriminator", None)
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(schema)


class RecordBoardLogArgsModel(BaseModel):
    """Record or update structured Observations, Research Log, or Decoy Trail rows on hypotheses.md.

    Log entries document observations, public research notes, and killed decoy paths in their
    dedicated tables without altering hypothesis status, target command authorization,
    research-attempt completion, or signed evidence records.
    """

    model_config = ConfigDict(extra="forbid", json_schema_extra=_strip_discriminator)

    eng_dir: str = Field(..., min_length=1, description="Engagement directory path")
    entries: list[BoardLogEntryModel] = Field(
        ...,
        min_length=1,
        max_length=MAX_RECORD_BATCH_SIZE,
        description=(
            "One to 25 structured board log entries discriminated by 'entry_kind' "
            "('observation', 'research', or 'decoy')."
        ),
    )

    @field_validator("eng_dir", mode="after")
    @classmethod
    def _validate_eng_dir(cls, value: str) -> str:
        return require_non_blank(value, "eng_dir")
