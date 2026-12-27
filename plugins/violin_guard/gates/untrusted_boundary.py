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
_BROWSER_CONTROL_FIELDS = frozenset(
    {"status", "guardrail_refusal", "success", "ok", "schema_version"}
)
_EXTERNAL_ALWAYS_CONTROL_FIELDS = frozenset({"guardrail_refusal", "schema_version"})
_EXTERNAL_REFUSAL_CONTROL_FIELDS = frozenset({"error", "next_action"})
_STATUS_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_WS_FMT = r"[\s\u200b-\u200f\u2028-\u202f\u00ad\ufeff]*"
_CONTROL_OR_FMT_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202f\u00ad\ufeff]")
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


def _escape_delimiters(text: str, *, nonce: str) -> str:
    """Neutralize spoofed opening/closing delimiters (including zero-width chars)."""
    escaped_nonce = re.escape(nonce)
    safe = re.sub(
        rf"<<<{_WS_FMT}U{_WS_FMT}:{_WS_FMT}{escaped_nonce}{_WS_FMT}>>>",
        f"<<<U:{nonce} [escaped]>>>",
        text,
        flags=re.IGNORECASE,
    )
    safe = re.sub(
        rf"<<<{_WS_FMT}/{_WS_FMT}U{_WS_FMT}:{_WS_FMT}{escaped_nonce}{_WS_FMT}>>>",
        f"<<</U:{nonce} [escaped]>>>",
        safe,
        flags=re.IGNORECASE,
    )
    return safe


def _escape_untrusted_key(key: Any, *, nonce: str) -> Any:
    """Escape delimiter markers and control/zero-width chars inside untrusted dict keys."""
    if not isinstance(key, str) or not key:
        return key
    safe = _escape_delimiters(key, nonce=nonce)
    safe = _CONTROL_OR_FMT_RE.sub(" ", safe)
    return safe


def _set_unique_key(out: dict[Any, Any], key: Any, value: Any) -> None:
    if key not in out:
        out[key] = value
        return
    idx = 2
    while f"{key} [dup:{idx}]" in out:
        idx += 1
    out[f"{key} [dup:{idx}]"] = value


def _is_safe_url_leaf(value: Any) -> bool:
    """Return True only for single-line http(s) URLs with no whitespace or control chars."""
    if not isinstance(value, str) or not value:
        return False
    if any(ch.isspace() for ch in value) or _CONTROL_OR_FMT_RE.search(value):
        return False
    return value.lower().startswith(("http://", "https://"))


def wrap_untrusted_text(text: str, *, tool_name: str, nonce: str | None = None) -> str:
    """Wrap attacker-controlled external text in compact ``<<<U:{nonce}>>>`` delimiters."""
    if not text or not is_enabled():
        return text
    tag_nonce = nonce or secrets.token_hex(8)
    safe_body = _escape_delimiters(text, nonce=tag_nonce)
    return f"<<<U:{tag_nonce}>>>\n{safe_body}\n<<</U:{tag_nonce}>>>"


def _wrap_string_leaves(value: Any, *, tool_name: str, nonce: str) -> Any:
    if isinstance(value, str):
        return wrap_untrusted_text(value, tool_name=tool_name, nonce=nonce)
    if isinstance(value, list):
        return [_wrap_string_leaves(item, tool_name=tool_name, nonce=nonce) for item in value]
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            safe_key = _escape_untrusted_key(key, nonce=nonce)
            _set_unique_key(
                out, safe_key, _wrap_string_leaves(item, tool_name=tool_name, nonce=nonce)
            )
        return out
    return value


def _wrap_reduced_outputs(value: Any, *, tool_name: str, nonce: str) -> Any:
    if isinstance(value, list):
        return [_wrap_reduced_outputs(item, tool_name=tool_name, nonce=nonce) for item in value]
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if key in _REDUCED_OUTPUT_METADATA_FIELDS:
                _set_unique_key(out, key, item)
            else:
                safe_key = _escape_untrusted_key(key, nonce=nonce)
                _set_unique_key(
                    out, safe_key, _wrap_string_leaves(item, tool_name=tool_name, nonce=nonce)
                )
        return out
    return _wrap_string_leaves(value, tool_name=tool_name, nonce=nonce)


def _is_external_exempt_field(key: Any, item: Any, *, depth: int, guardrail_refusal: bool) -> bool:
    if depth == 0:
        if key in _EXTERNAL_ALWAYS_CONTROL_FIELDS:
            return True
        if key == "status" and isinstance(item, str) and bool(_STATUS_TOKEN_RE.fullmatch(item)):
            return True
        if guardrail_refusal and key in _EXTERNAL_REFUSAL_CONTROL_FIELDS:
            return True
        return bool(key == "url" and _is_safe_url_leaf(item))
    return depth == 1 and key == "url" and _is_safe_url_leaf(item)


def _wrap_external_leaves(
    value: Any,
    *,
    tool_name: str,
    nonce: str,
    _depth: int = 0,
    _guardrail_refusal: bool = False,
) -> Any:
    if isinstance(value, str):
        return wrap_untrusted_text(value, tool_name=tool_name, nonce=nonce)
    if isinstance(value, list):
        return [
            _wrap_external_leaves(
                item,
                tool_name=tool_name,
                nonce=nonce,
                _depth=_depth,
                _guardrail_refusal=_guardrail_refusal,
            )
            for item in value
        ]
    if isinstance(value, dict):
        refusal = (value.get("guardrail_refusal") is True) if _depth == 0 else _guardrail_refusal
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if _is_external_exempt_field(key, item, depth=_depth, guardrail_refusal=refusal):
                _set_unique_key(out, key, item)
            else:
                safe_key = _escape_untrusted_key(key, nonce=nonce)
                _set_unique_key(
                    out,
                    safe_key,
                    _wrap_external_leaves(
                        item,
                        tool_name=tool_name,
                        nonce=nonce,
                        _depth=_depth + 1,
                        _guardrail_refusal=refusal,
                    ),
                )
        return out
    return value


def _wrap_browser_leaves(value: Any, *, tool_name: str, nonce: str, _depth: int = 0) -> Any:
    """Wrap all non-control string leaves and escape keys in browser tool results."""
    if isinstance(value, str):
        return wrap_untrusted_text(value, tool_name=tool_name, nonce=nonce)
    if isinstance(value, list):
        return [
            _wrap_browser_leaves(item, tool_name=tool_name, nonce=nonce, _depth=_depth)
            for item in value
        ]
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            is_top_control = _depth == 0 and (
                key in _BROWSER_CONTROL_FIELDS
                and (
                    key != "status"
                    or (isinstance(item, str) and bool(_STATUS_TOKEN_RE.fullmatch(item)))
                )
            )
            if is_top_control or (_depth <= 1 and key == "url" and _is_safe_url_leaf(item)):
                _set_unique_key(out, key, item)
            else:
                safe_key = _escape_untrusted_key(key, nonce=nonce)
                _set_unique_key(
                    out,
                    safe_key,
                    _wrap_browser_leaves(item, tool_name=tool_name, nonce=nonce, _depth=_depth + 1),
                )
        return out
    return value


def wrap_untrusted_payload(
    payload: Any, *, tool_name: str, nonce: str | None = None, browser_payload: bool = False
) -> Any:
    """Wrap only untrusted string leaves inside a structured tool payload.

    Preserves outer JSON structure and guard control fields (``status``,
    ``guardrail_refusal``, ``schema_version``, and ``next_action``/``error``
    when ``guardrail_refusal`` is ``True``). For external tools in
    ``UNTRUSTED_EXTERNAL_TOOLS`` (or ``browser_payload=True``), recursively
    wraps all non-control string leaves and escapes dict keys. Always call
    *after* truncation (e.g. ``_project_exec_wire``) so closing delimiters are
    never cut.
    """
    if not is_enabled():
        return payload
    tag_nonce = nonce or secrets.token_hex(8)
    if isinstance(payload, str):
        return wrap_untrusted_text(payload, tool_name=tool_name, nonce=tag_nonce)
    if browser_payload:
        return _wrap_browser_leaves(payload, tool_name=tool_name, nonce=tag_nonce)
    if tool_name in UNTRUSTED_EXTERNAL_TOOLS:
        if isinstance(payload, (dict, list)):
            return _wrap_external_leaves(payload, tool_name=tool_name, nonce=tag_nonce)
        return payload
    if isinstance(payload, list):
        return [
            wrap_untrusted_payload(item, tool_name=tool_name, nonce=tag_nonce) for item in payload
        ]
    if not isinstance(payload, dict):
        return payload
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
