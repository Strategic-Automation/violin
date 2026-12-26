"""Shared Pydantic schema helpers for tool definitions."""

from __future__ import annotations

from typing import Any, TypeVar

from pydantic import BaseModel, ValidationInfo, field_validator

T = TypeVar("T", bound=BaseModel)

MAX_RECORD_BATCH_SIZE = 25


def require_non_blank(value: str, field_name: str) -> str:
    """Reject empty or whitespace-only values on required schema fields."""
    if not value.strip():
        raise ValueError(f"{field_name} must be non-empty")
    return value


def non_blank_fields(*fields: str) -> Any:
    """Build a reusable pydantic ``after`` validator rejecting blank values on ``fields``.

    The error message uses the field's own name (``<field> must be non-empty``) via
    :func:`require_non_blank`, so it stays identical to a per-class validator.
    """

    def _check(value: str, info: ValidationInfo) -> str:
        return require_non_blank(value, info.field_name or "field")

    return field_validator(*fields, mode="after")(_check)


def validate_args(model_cls: type[T], raw_args: dict[str, Any] | None, *, strict: bool = True) -> T:
    """Validate raw payload dictionary using Pydantic model."""
    return model_cls.model_validate(raw_args or {}, strict=strict)


def to_tool_schema(
    model_cls: type[BaseModel],
    description: str | None = None,
    name: str | None = None,
) -> dict[str, Any]:
    """Dynamically export tool schema directly from Pydantic model_json_schema()."""
    schema = model_cls.model_json_schema()
    model_description = schema.pop("description", "")
    doc = description or model_description or (model_cls.__doc__ or "")
    schema.pop("title", None)

    if "properties" in schema:
        for prop in schema["properties"].values():
            if isinstance(prop, dict):
                prop.pop("title", None)

    res: dict[str, Any] = {"description": doc, "parameters": schema}
    # Publish permissive argument objects: a hallucinated extra key (`tool_query`,
    # `technique`) then reaches our validator, which answers with a structured
    # `invalid_arguments` result instead of the host aborting the call as a hard error.
    if schema.get("type") == "object":
        schema["additionalProperties"] = True
    if name:
        res["name"] = name
    return res
