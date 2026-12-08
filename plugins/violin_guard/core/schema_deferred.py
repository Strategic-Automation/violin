"""Deferred testing argument models and exported tool schema."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .engagement.deferred import ActivationCapability, DeferredStatus
from .schema_base import MAX_RECORD_BATCH_SIZE, require_non_blank, to_tool_schema


class ActivateWhenInputModel(BaseModel):
    """Typed non-executable activation trigger for a deferred test."""

    model_config = ConfigDict(extra="forbid")

    capability: ActivationCapability = Field(
        ...,
        description=(
            "Typed capability prerequisite: 'initial_access', 'privilege_level', "
            "'credentials_available', 'authenticated_session_available', "
            "'network_position_available', 'required_artifact_available', or 'scope_approved'."
        ),
    )
    target: str = Field(
        ...,
        min_length=1,
        description=(
            "Concrete capability target, role, artifact path under evidence/, host, or scope "
            "action (never raw credentials or secrets)."
        ),
    )
    detail: str = Field(
        "",
        description="Optional concise clarification of the activation condition (never raw secrets).",
    )

    @field_validator("target", mode="after")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        return require_non_blank(value, "activate_when.target")


class ManageDeferredArgsModel(BaseModel):
    """Record, reactivate, resolve, or list first-class deferred testing records."""

    model_config = ConfigDict(extra="forbid")

    eng_dir: str = Field(..., min_length=1, description="Engagement directory path.")
    action: Literal["RECORD", "REACTIVATE", "RESOLVE", "LIST"] = Field(
        ...,
        description=(
            "Lifecycle action: 'RECORD' creates a waiting DEF-NNN deferral, 'REACTIVATE' evaluates "
            "explicit transition prerequisites and scope/ROE before queueing a [ ] PTT task, "
            "'RESOLVE' closes a deferral with final outcome and evidence, and 'LIST' returns "
            "tracked deferrals."
        ),
    )
    id: str = Field(
        "",
        description=(
            "Deferred record ID (e.g. 'DEF-001'). Required for RESOLVE; optional filter for "
            "REACTIVATE and LIST."
        ),
    )
    coverage_key: str = Field(
        "",
        description="Optional coverage obligation key being deferred (e.g. 'post /api/v1/admin/export').",
    )
    hypothesis_id: str = Field(
        "",
        description="Optional hypothesis ID linked to this deferral (e.g. 'H-001').",
    )
    task_id: str = Field(
        "",
        description="Optional PTT task ID linked to this deferral (e.g. 'PT-030').",
    )
    reason: str = Field(
        "",
        description="Non-empty deferral reason (required for RECORD; never include raw secrets).",
    )
    activate_when: ActivateWhenInputModel | None = Field(
        default=None,
        description="Typed activation condition (required for RECORD).",
    )
    evidence: list[str] = Field(
        default_factory=list,
        max_length=MAX_RECORD_BATCH_SIZE,
        description=(
            "Engagement-relative evidence/ file path(s) justifying deferral (required for RECORD) "
            "or transition reactivation (never raw secrets or credentials)."
        ),
    )
    origin_phase: str = Field(
        "",
        description="Optional origin phase (derived from origin_task_id or active PTT task when omitted).",
    )
    origin_task_id: str = Field(
        "",
        description="Optional origin PTT task ID (defaults to task_id or active PTT task).",
    )
    target_phase: str = Field(
        "",
        description=(
            "Optional phase in which to queue the [ ] PTT task upon reactivation "
            "(defaults to required_authorization phase or origin_phase)."
        ),
    )
    required_authorization: str = Field(
        "",
        description=(
            "Optional scope/ROE authorization or action required before reactivation "
            "(e.g. 'exploitation', 'post-exploitation')."
        ),
    )
    capability: ActivationCapability | None = Field(
        default=None,
        description="Optional typed capability signal/filter for REACTIVATE or LIST.",
    )
    target: str = Field(
        "",
        description="Optional target match for REACTIVATE.",
    )
    detail: str = Field(
        "",
        description="Optional redacted detail note for REACTIVATE.",
    )
    status: DeferredStatus | None = Field(
        default=None,
        description="Optional status filter for LIST ('waiting', 'reactivated', 'blocked', or 'resolved').",
    )
    resolution_outcome: str = Field(
        "",
        description="Final resolution outcome summary (required for RESOLVE).",
    )
    resolution_evidence: list[str] = Field(
        default_factory=list,
        max_length=MAX_RECORD_BATCH_SIZE,
        description=(
            "Engagement-relative evidence/ file path(s) backing final resolution (required for RESOLVE)."
        ),
    )

    @field_validator("eng_dir", mode="after")
    @classmethod
    def _validate_eng_dir(cls, value: str) -> str:
        return require_non_blank(value, "eng_dir")

    @model_validator(mode="after")
    def _validate_action_requirements(self) -> ManageDeferredArgsModel:
        if self.action == "RECORD":
            require_non_blank(self.reason, "reason")
            if self.activate_when is None:
                raise ValueError("activate_when is required for action='RECORD'")
            if not self.evidence:
                raise ValueError(
                    "evidence must cite at least one evidence/ path for action='RECORD'"
                )
            if not (
                self.coverage_key.strip() or self.hypothesis_id.strip() or self.task_id.strip()
            ):
                raise ValueError(
                    "at least one of coverage_key, hypothesis_id, or task_id is required for action='RECORD'"
                )
        elif self.action == "REACTIVATE":
            if not self.id.strip() and self.capability is None:
                raise ValueError("id or capability is required for action='REACTIVATE'")
        elif self.action == "RESOLVE":
            require_non_blank(self.id, "id")
            require_non_blank(self.resolution_outcome, "resolution_outcome")
            if not self.resolution_evidence:
                raise ValueError(
                    "resolution_evidence must cite at least one evidence/ path for action='RESOLVE'"
                )
        return self


MANAGE_DEFERRED_SCHEMA = to_tool_schema(
    ManageDeferredArgsModel,
    name="violin_manage_deferred",
)

__all__ = [
    "ActivateWhenInputModel",
    "MANAGE_DEFERRED_SCHEMA",
    "ManageDeferredArgsModel",
]
