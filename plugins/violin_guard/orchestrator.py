"""Compatibility facade re-exporting OpenAPI/Swagger surface grouping helpers.

The implementation lives in :mod:`plugins.violin_guard.core.engagement.openapi_inventory`
so handlers do not depend upward on the package root.
"""

from __future__ import annotations

from .core.engagement.openapi_inventory import (
    _infer_http_method,
    discover_schema_families,
    route_skill_for_family,
    schema_family_lanes,
)

__all__ = [
    "_infer_http_method",
    "discover_schema_families",
    "route_skill_for_family",
    "schema_family_lanes",
]
