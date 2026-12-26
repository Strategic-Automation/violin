"""Scope YAML validation and rules of engagement authorization sub-guard facade."""

from __future__ import annotations

from ..core.engagement.scope_validation import (
    ScopeResult,
    accepted_action_aliases,
    check_scope_authorization,
    load_scope,
    map_scope_actions,
    validate_scope,
)

__all__ = [
    "ScopeResult",
    "accepted_action_aliases",
    "check_scope_authorization",
    "load_scope",
    "map_scope_actions",
    "validate_scope",
]
