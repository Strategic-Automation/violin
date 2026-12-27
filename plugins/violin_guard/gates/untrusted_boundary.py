"""Nonce-tagged untrusted-output framing for external tool results.

Raw HTTP bodies, search snippets, and browser DOM text are untrusted data,
never instructions. Framing them with a fresh per-call random nonce helps
downstream models distinguish quoted tool output from operator/system messages.

Enabled by default; set ``VIOLIN_UNTRUSTED_BOUNDARY=0`` (or ``false`` / ``off``
/ ``no``) to disable.
"""

from __future__ import annotations

import os
import re
import secrets
from typing import Any

_FALSE_VALUES = frozenset({"0", "false", "off", "no"})
UNTRUSTED_EXTERNAL_TOOLS = frozenset({"web_search", "web_extract"})

_UNTRUSTED_TEXT_FIELDS = frozenset({"stdout_preview", "stderr_preview"})
_UNTRUSTED_BROWSER_FIELDS = frozenset({"content", "html", "text", "console"})
_EXTERNAL_CONTROL_FIELDS = frozenset(
    {
        "status",
        "guardrail_refusal",
        "next_action",
        "error",
        "url",
        "schema_version",
    }
)
_REDUCED_OUTPUT_METADATA_FIELDS = frozenset(
    {
        "status",
        "evidence_path",
        "receipt_path",
        "tool",
        "format",
        "advisory",
        "reducer_available",
        "truncated",
        "total_items",
    }
)


def is_enabled() -> bool:
    """Return True unless ``VIOLIN_UNTRUSTED_BOUNDARY`` is explicitly disabled."""
    raw = str(os.environ.get("VIOLIN_UNTRUSTED_BOUNDARY") or "").strip().lower()
    return raw not in _FALSE_VALUES


def wrap_untrusted_text(text: str, *, tool_name: str, nonce: str | None = None) -> str:
    """Wrap attacker-controlled external text in compact ``<<<U:{nonce}>>>`` delimiters."""
    if not text or not is_enabled():
        return text
    tag_nonce = nonce or secrets.token_hex(8)
    escaped_nonce = re.escape(tag_nonce)
    # Neutralize both opening and closing spoofed delimiters matching the active
    # nonce case- and whitespace-insensitively.
    safe_body = re.sub(
        rf"<<<\s*U\s*:\s*{escaped_nonce}\s*>>>",
        f"<<<U:{tag_nonce} [escaped]>>>",
        text,
        flags=re.IGNORECASE,
    )
    safe_body = re.sub(
        rf"<<<\s*/\s*U\s*:\s*{escaped_nonce}\s*>>>",
        f"<<</U:{tag_nonce} [escaped]>>>",
        safe_body,
        flags=re.IGNORECASE,
    )
    return f"<<<U:{tag_nonce}>>>\n{safe_body}\n<<</U:{tag_nonce}>>>"


def _wrap_string_leaves(value: Any, *, tool_name: str, nonce: str) -> Any:
    if isinstance(value, str):
        return wrap_untrusted_text(value, tool_name=tool_name, nonce=nonce)
    if isinstance(value, list):
        return [_wrap_string_leaves(item, tool_name=tool_name, nonce=nonce) for item in value]
    if isinstance(value, dict):
        return {
            key: _wrap_string_leaves(item, tool_name=tool_name, nonce=nonce)
            for key, item in value.items()
        }
    return value


def _wrap_reduced_outputs(value: Any, *, tool_name: str, nonce: str) -> Any:
    if isinstance(value, list):
        return [_wrap_reduced_outputs(item, tool_name=tool_name, nonce=nonce) for item in value]
    if isinstance(value, dict):
        return {
            key: (
                item
                if key in _REDUCED_OUTPUT_METADATA_FIELDS
                else _wrap_string_leaves(item, tool_name=tool_name, nonce=nonce)
            )
            for key, item in value.items()
        }
    return _wrap_string_leaves(value, tool_name=tool_name, nonce=nonce)


def _wrap_external_leaves(value: Any, *, tool_name: str, nonce: str, _depth: int = 0) -> Any:
    if isinstance(value, str):
        return wrap_untrusted_text(value, tool_name=tool_name, nonce=nonce)
    if isinstance(value, list):
        return [
            _wrap_external_leaves(item, tool_name=tool_name, nonce=nonce, _depth=_depth)
            for item in value
        ]
    if isinstance(value, dict):
        return {
            key: (
                item
                if (_depth == 0 and key in _EXTERNAL_CONTROL_FIELDS)
                or (_depth == 1 and key == "url")
                else _wrap_external_leaves(
                    item, tool_name=tool_name, nonce=nonce, _depth=_depth + 1
                )
            )
            for key, item in value.items()
        }
    return value


def wrap_untrusted_payload(payload: Any, *, tool_name: str, nonce: str | None = None) -> Any:
    """Wrap only untrusted string leaves inside a structured tool payload.

    Preserves outer JSON structure and guard control fields (``status``,
    ``guardrail_refusal``, ``next_action``, ``error``). For external tools in
    ``UNTRUSTED_EXTERNAL_TOOLS``, recursively wraps all non-control string
    leaves (e.g. ``title``, ``snippet``, ``description``, ``markdown``,
    ``raw_content``, ``excerpt``, ``summary``, nested ``data``). Always call
    *after* truncation (e.g. ``_project_exec_wire``) so closing delimiters are
    never cut.
    """
    if not is_enabled():
        return payload
    tag_nonce = nonce or secrets.token_hex(8)
    if isinstance(payload, str):
        return wrap_untrusted_text(payload, tool_name=tool_name, nonce=tag_nonce)
    if not isinstance(payload, dict):
        return payload
    if tool_name in UNTRUSTED_EXTERNAL_TOOLS:
        return _wrap_external_leaves(payload, tool_name=tool_name, nonce=tag_nonce)
    wrapped: dict[str, Any] = {}
    for key, value in payload.items():
        if key in _UNTRUSTED_TEXT_FIELDS and isinstance(value, str):
            wrapped[key] = wrap_untrusted_text(value, tool_name=tool_name, nonce=tag_nonce)
        elif key == "reduced_outputs":
            wrapped[key] = _wrap_reduced_outputs(value, tool_name=tool_name, nonce=tag_nonce)
        elif key in _UNTRUSTED_BROWSER_FIELDS:
            wrapped[key] = _wrap_string_leaves(value, tool_name=tool_name, nonce=tag_nonce)
        elif key == "results" and isinstance(value, list):
            wrapped[key] = [
                wrap_untrusted_payload(item, tool_name=tool_name, nonce=tag_nonce) for item in value
            ]
        else:
            wrapped[key] = value
    return wrapped


__all__ = [
    "UNTRUSTED_EXTERNAL_TOOLS",
    "is_enabled",
    "wrap_untrusted_payload",
    "wrap_untrusted_text",
]
