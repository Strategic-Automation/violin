"""Fail-closed browser scope enforcement for Violin Guard.

Enforcement owner
=================

Browser scope is enforced by the Violin Guard runtime hooks in
``plugins/violin_guard/hooks.py``:

* ``_pre_tool_call_hook`` -> :func:`check_browser_pre_call` validates the
  *requested* destination (navigation URL, ``browser_exec`` / ``browser_cdp`` /
  ``browser_dialog`` / ``browser_vault`` / ``browser_evaluate`` args, form
  actions, WebSocket endpoints) **before** the browser engine is allowed to
  touch the network.
* ``_transform_tool_result_hook`` -> :func:`check_browser_post_result` inspects
  the returned tool output (``url`` / ``final_url`` / ``redirect_chain`` /
  ``subresources`` / ``websocket_urls`` / ``form_action`` / history) and
  replaces any out-of-scope transition with a fail-closed quarantine message
  before it enters model context.

Both hooks are *fail-closed*: a missing, invalid, or unparsable engagement
``scope.yaml`` blocks every browser tool call rather than silently allowing it.
:func:`build_scope_policy` additionally exposes a CDP / ``Page``-injection
compatible route guard so an engine that performs its own request interception
can reuse the exact same host allowlist at runtime.

First-request behavior
======================

``check_browser_pre_call`` validates the requested URL (and every explicit
form / JS / WebSocket / redirect target discovered in the arguments) before any
network access. It refuses when the destination host is out of scope, is
explicitly excluded, uses an escape scheme (``javascript:``, ``file:``,
``ftp:``, ``data:``, ...), or when engagement scope cannot be loaded. This is
the "first request" gate: the initial navigation itself is checked, not only
later redirects.

Limitations
===========

The pre-call gate is static: it inspects the arguments the agent passed. It
cannot see a server-side ``30x`` redirect that a browser engine follows
*natively inside the renderer* unless runtime request interception is attached
(the injected :func:`build_scope_policy` guard or a CDP ``Fetch`` /
``Network.setRequestInterception`` handler). When the engine returns only the
final page (no redirect chain, no subresource list), post-action inspection can
detect a landing URL that is out of scope, but it cannot retroactively block the
hop that was already taken. Operators relying on strict network-level
enforcement must attach the injected route guard / CDP interception; the Guard
hooks are the always-on backstop, not a replacement for renderer-level
interception.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from yarl import URL

from ..core.commands.targets import _host_in_scope_data, is_excluded_url_or_path, scope_hosts
from ..core.engagement import state
from .scope_gate import validate_scope

__all__ = [
    "ALLOWED_BROWSER_SCHEMES",
    "BLOCKED_BROWSER_SCHEMES",
    "BROWSER_SCOPED_TOOLS",
    "TRANSITION_KINDS",
    "build_scope_policy",
    "check_browser_post_result",
    "check_browser_pre_call",
    "check_browser_transition",
    "is_browser_scoped_tool",
    "validate_browser_url",
]

# --------------------------------------------------------------------------- #
# Tool surface
# --------------------------------------------------------------------------- #

#: Every browser tool whose arguments or results may name a network
#: destination. Tools outside this set are ignored by the browser scope gate.
BROWSER_SCOPED_TOOLS: frozenset[str] = frozenset(
    {
        "browser_exec",
        "browser_cdp",
        "browser_dialog",
        "browser_vault",
        "browser_vault_list",
        "browser_vault_unlock",
        "browser_vault_fill",
        "browser_vault_save_login",
        "browser_vault_enter_code",
        "browser_navigate",
        "browser_click",
        "browser_type",
        "browser_select",
        "browser_scroll",
        "browser_press",
        "browser_vision",
        "browser_console",
        "browser_evaluate",
        "browser_evaluate_js",
        "browser_snapshot",
        "browser_get_images",
        "browser_get_text",
        "browser_get_html",
        "browser_get_console",
        "browser_get_network",
        "browser_screenshot",
        "browser_hover",
        "browser_drag",
        "browser_press_key",
        "browser_wait_for",
        "browser_go_back",
        "browser_go_forward",
        "browser_tab",
        "browser_new_tab",
        "browser_close_tab",
        "browser_back",
        "browser_forward",
    }
)

#: URL schemes that may legitimately reach the network from a browser.
ALLOWED_BROWSER_SCHEMES: frozenset[str] = frozenset({"http", "https", "ws", "wss"})

#: Schemes that must never be followed for a navigation/redirect/form/WS hop.
BLOCKED_BROWSER_SCHEMES: frozenset[str] = frozenset(
    {
        "javascript",
        "vbscript",
        "file",
        "ftp",
        "ftps",
        "data",
        "blob",
        "filesystem",
        "chrome",
        "chrome-extension",
        "jar",
        "view-source",
        "about",
        "resource",
        "ms-msdt",
        "search-ms",
    }
)

#: Inert tokens that navigate nowhere and are always allowed.
_INERT_TOKENS: frozenset[str] = frozenset({"about:blank"})

#: Transition kinds understood by :func:`check_browser_transition`.
TRANSITION_KINDS: frozenset[str] = frozenset(
    {
        "navigation",
        "redirect",
        "subresource",
        "form",
        "js_navigation",
        "history",
        "websocket",
        "frame",
        "fetch",
        "xhr",
        "preload",
        "beacon",
    }
)

_TRANSITION_SCHEMES: dict[str, frozenset[str]] = {
    **{kind: frozenset({"http", "https"}) for kind in TRANSITION_KINDS},
    "websocket": frozenset({"ws", "wss"}),
    "subresource": frozenset({"http", "https", "ws", "wss"}),
}

# --------------------------------------------------------------------------- #
# URL and JavaScript extraction
# --------------------------------------------------------------------------- #

_URL_RE = re.compile(
    r"(?i)\b(?:https?|wss?|ftps?|file|data|javascript|vbscript|blob|about|chrome-extension):"
    r"[^\s\"'`<>(){}\[\]\\]+"
)

_JS_TARGET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # window.location = '...' / location.href = '...'
    re.compile(r"""(?i)(?:window\s*\.\s*)?location(?:\.href)?\s*=\s*(['"`])(?P<url>.*?)\1"""),
    # location.assign('...') / location.replace('...') / location.href='...'
    re.compile(r"""(?i)location\.(?:href|assign|replace)\s*\(\s*(['"`])(?P<url>.*?)\1"""),
    # history.pushState({}, '', '/x') / history.replaceState(...)
    re.compile(
        r"""(?i)history\.(?:pushState|replaceState)\s*\([^,]*,[^,]*,\s*(['"`])(?P<url>.*?)\1"""
    ),
    # navigation / fetch / websocket helpers: goto_url, new_tab, open, fetch, WebSocket, ...
    re.compile(
        r"""(?i)\b(?:goto_url|new_tab|navigate|fetch|open|sendBeacon|importScripts|"""
        r"""WebSocket|EventSource)\s*\(\s*(['"`])(?P<url>.*?)\1"""
    ),
    # form action targets: action="..." / form.action = '...'
    re.compile(r"""(?i)\b(?:form\.)?(?:action|href)\s*=\s*(['"`])(?P<url>.*?)\1"""),
)

_FORM_ACTION_ATTR_RE = re.compile(r"""(?i)<\s*form\b[^>]*?\baction\s*=\s*(['"])(?P<url>.*?)\1""")


def _strip_quotes(value: str) -> str:
    return value.strip().strip("'\"`")


def _extract_url_targets(
    source: str,
    *,
    require_js_scheme: bool,
    include_form_actions: bool,
    exclude_xml_namespaces: bool,
) -> list[str]:
    """Return ordered, de-duplicated URL-ish targets found in source text.

    ``require_js_scheme`` keeps only scheme-qualified or protocol-relative
    matches from the JS-target patterns (used when scanning result text); the
    JS/HTML source scan takes every pattern match. ``exclude_xml_namespaces``
    drops XML namespace URLs (result-text scanning only);
    ``include_form_actions`` scans ``<form action=...>`` attributes (JS/HTML
    source scanning only).
    """
    found: list[str] = []

    def _add(candidate: str) -> None:
        token = _strip_quotes(candidate)
        if not token:
            return
        if exclude_xml_namespaces and token.lower() in _XML_NAMESPACE_URLS:
            return
        if token not in found:
            found.append(token)

    for match in _URL_RE.finditer(source):
        _add(match.group(0))
    for pattern in _JS_TARGET_PATTERNS:
        for match in pattern.finditer(source):
            token = _strip_quotes(match.group("url"))
            if require_js_scheme and not (_scheme_of(token) or token.startswith("//")):
                continue
            _add(token)
    if include_form_actions:
        for match in _FORM_ACTION_ATTR_RE.finditer(source):
            _add(match.group("url"))
    return found


# --------------------------------------------------------------------------- #
# Scope loading (fail-closed)
# --------------------------------------------------------------------------- #


def _scope_path_for(eng_dir: Path) -> Path:
    if eng_dir.is_file():
        return eng_dir
    return eng_dir / "scope" / "scope.yaml"


def _load_scope_data(eng_dir: str | Path) -> tuple[dict[str, Any] | None, str | None]:
    """Return validated scope data or a fail-closed reason string."""
    raw = str(eng_dir or "").strip()
    if not raw:
        return None, (
            "browser scope is unavailable: no engagement directory was associated; "
            "open an engagement (violin_status) before any browser tool call"
        )
    resolved = state.resolve_eng_dir(raw)
    scope_path = _scope_path_for(resolved)
    if not scope_path.exists():
        return None, (
            f"browser scope is unavailable: no scope.yaml for engagement {resolved} "
            f"(expected {scope_path}); browser activity is blocked until scope is defined"
        )
    result = validate_scope(scope_path)
    if result.errors:
        return None, (
            "browser scope is invalid; browser activity is blocked: " + "; ".join(result.errors)
        )
    data = result.scope_data
    if not isinstance(data, dict):
        return None, "browser scope is invalid: scope.yaml root must be a mapping"
    return data, None


# --------------------------------------------------------------------------- #
# URL validation
# --------------------------------------------------------------------------- #


def _parse_url(candidate: str) -> URL | None:
    try:
        return URL(candidate)
    except (ValueError, TypeError):
        return None


def _out_of_scope_message(host: str, *, context: str, reason: str) -> str:
    return (
        f"browser scope violation ({context}): {reason} for host {host!r}; "
        "host is not an authorized engagement target (see scope/scope.yaml). "
        "The operator must confirm authorization before editing scope.yaml; "
        "Violin never widens scope automatically."
    )


def _validate_browser_url_impl(
    url: str,
    *,
    context: str,
    eng_dir: str | Path | None = None,
    scope_data: dict[str, Any] | None = None,
) -> str | None:
    """Validate one browser URL against scope, loading ``scope.yaml`` only when needed."""
    if isinstance(url, str) and url.strip().lower() in _INERT_TOKENS:
        return None
    if not isinstance(url, str) or not url.strip():
        return f"browser scope violation ({context}): empty or non-string URL is not allowed"

    parsed = _parse_url(url.strip())
    if parsed is None:
        return f"browser scope violation ({context}): URL {url!r} could not be parsed"

    scheme = (parsed.scheme or "").lower()
    if not scheme:
        return (
            f"browser scope violation ({context}): URL {url!r} is relative and has no origin; "
            "resolve it against a validated page origin before requesting it"
        )
    if scheme in BLOCKED_BROWSER_SCHEMES:
        return (
            f"browser scope violation ({context}): scheme {scheme!r} is not a permitted "
            "browser navigation/redirect/WebSocket scheme"
        )
    if scheme not in ALLOWED_BROWSER_SCHEMES:
        return (
            f"browser scope violation ({context}): unrecognized scheme {scheme!r}; "
            "allowed schemes are http, https, ws, wss"
        )

    host = (parsed.host or "").lower().strip()
    if not host:
        return f"browser scope violation ({context}): URL {url!r} has no host"
    if "%" in host or any(ord(ch) < 33 or ord(ch) == 127 for ch in host):
        return _out_of_scope_message(
            host,
            context=context,
            reason="encoded or control characters in host are rejected",
        )

    port = parsed.port
    if port is not None and not (0 < int(port) < 65536):
        return f"browser scope violation ({context}): port {port} is out of range"

    resolved_scope = scope_data
    if resolved_scope is None:
        resolved_scope, reason = _load_scope_data(eng_dir or "")
        if resolved_scope is None:
            return reason

    if not _host_in_scope_data(resolved_scope, host):
        return _out_of_scope_message(
            host,
            context=context,
            reason="destination is out of scope or explicitly excluded",
        )
    if is_excluded_url_or_path(resolved_scope, url.strip()):
        return _out_of_scope_message(
            host,
            context=context,
            reason="destination URL or path is explicitly excluded in scope.yaml",
        )
    return None


def _validate_browser_url_against_scope(
    scope_data: dict[str, Any], url: str, *, context: str = "navigation"
) -> str | None:
    """Validate one browser URL against an already-loaded scope mapping."""
    return _validate_browser_url_impl(url, context=context, scope_data=scope_data)


def validate_browser_url(
    eng_dir: str | Path, url: str, *, context: str = "navigation"
) -> str | None:
    """Validate one browser URL against engagement scope, fail-closed.

    Accepts ``http``/``https``/``ws``/``wss`` URLs (and the inert ``about:blank``
    token). Returns ``None`` when the URL is in scope, otherwise an
    operator-facing error string explaining why the hop is refused.
    """
    return _validate_browser_url_impl(url, context=context, eng_dir=eng_dir)


# --------------------------------------------------------------------------- #
# Transition-level validation (redirects / subresources / forms / WS / history)
# --------------------------------------------------------------------------- #


def _resolve_destination(destination_url: str, origin_url: str | None) -> str | None:
    """Resolve a possibly relative destination against the current page origin."""
    if not isinstance(destination_url, str) or not destination_url.strip():
        return None
    candidate = destination_url.strip()
    parsed = _parse_url(candidate)
    if parsed is None:
        return None
    if parsed.scheme:
        return candidate
    if origin_url:
        with_origin = _parse_url(origin_url)
        if with_origin is not None and with_origin.scheme:
            try:
                return str(with_origin.join(parsed))
            except (ValueError, TypeError):
                return None
    return None


def _check_browser_transition_impl(
    *,
    destination_url: str,
    kind: str,
    origin_url: str | None = None,
    eng_dir: str | Path | None = None,
    scope_data: dict[str, Any] | None = None,
) -> str | None:
    """Validate a browser transition, loading ``scope.yaml`` only when needed."""
    transition = (kind or "navigation").strip().lower()
    if transition not in TRANSITION_KINDS:
        return (
            f"browser scope violation: unknown transition kind {kind!r}; "
            f"expected one of {sorted(TRANSITION_KINDS)}"
        )
    resolved = _resolve_destination(destination_url, origin_url)
    if resolved is None:
        return (
            f"browser scope violation ({transition}): destination {destination_url!r} "
            "could not be resolved to an absolute URL"
        )
    if resolved.lower() in _INERT_TOKENS:
        return None
    parsed = _parse_url(resolved)
    if parsed is None:
        return (
            f"browser scope violation ({transition}): destination {destination_url!r} "
            "could not be parsed"
        )
    scheme = (parsed.scheme or "").lower()
    permitted = _TRANSITION_SCHEMES[transition]
    if scheme not in permitted:
        return (
            f"browser scope violation ({transition}): scheme {scheme!r} is not permitted for a "
            f"{transition} transition (allowed: {', '.join(sorted(permitted))})"
        )
    return _validate_browser_url_impl(
        resolved,
        context=transition,
        eng_dir=eng_dir,
        scope_data=scope_data,
    )


def _check_browser_transition_against_scope(
    scope_data: dict[str, Any],
    *,
    destination_url: str,
    kind: str,
    origin_url: str | None = None,
) -> str | None:
    """Validate a browser transition against an already-loaded scope mapping."""
    return _check_browser_transition_impl(
        destination_url=destination_url,
        kind=kind,
        origin_url=origin_url,
        scope_data=scope_data,
    )


def check_browser_transition(
    eng_dir: str | Path,
    *,
    destination_url: str,
    kind: str,
    origin_url: str | None = None,
) -> str | None:
    """Validate a browser transition (redirect, subresource, form, WS, ...).

    ``kind`` selects the permitted scheme set (WebSocket kinds require
    ``ws``/``wss``; navigation/redirect/form/history require ``http``/``https``).
    Relative destinations are resolved against ``origin_url`` when supplied.
    Returns ``None`` when allowed, else a fail-closed error string.
    """
    return _check_browser_transition_impl(
        destination_url=destination_url,
        kind=kind,
        origin_url=origin_url,
        eng_dir=eng_dir,
    )


# --------------------------------------------------------------------------- #
# Pre-call enforcement
# --------------------------------------------------------------------------- #


def _iter_nested_strings(value: Any) -> Iterable[tuple[str, str]]:
    """Yield ``(key_hint, text)`` pairs from nested mappings, lists, or JSON strings."""
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{") or text.startswith("["):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return
            yield from _iter_nested_strings(parsed)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            key_lower = str(key).lower()
            if isinstance(item, str) and item.strip():
                yield key_lower, item.strip()
            else:
                yield from _iter_nested_strings(item)
        return
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item.strip():
                yield "", item.strip()
            else:
                yield from _iter_nested_strings(item)


_CDP_JS_KEYS = frozenset({"expression", "source", "script", "code", "js"})
_CDP_URL_KEYS = frozenset(
    {
        "url",
        "targeturl",
        "origin",
        "endpoint",
        "href",
        "target",
        "destination",
        "action",
        "ws_url",
        "websocket_url",
    }
)
_VAULT_TOOLS: frozenset[str] = frozenset(
    {
        "browser_vault",
        "browser_vault_list",
        "browser_vault_unlock",
        "browser_vault_fill",
        "browser_vault_save_login",
        "browser_vault_enter_code",
    }
)
_VAULT_HOST_KEYS = frozenset({"host", "domain", "site"})
_VAULT_URL_KEYS = frozenset({"url", "origin"})


_HERMES_EXTRA_BROWSER_TOOLS: frozenset[str] = frozenset(
    {
        "computer_use",
        "desktop_preview",
        "drive_preview",
    }
)


def _normalize_browser_tool_name(tool_name: object) -> str:
    """Return the normalized leaf tool name (stripping any MCP ``server__`` prefix)."""
    normalized = str(tool_name or "").strip().lower()
    if not normalized:
        return ""
    return normalized.rpartition("__")[2]


def is_browser_scoped_tool(tool_name: object) -> bool:
    """Return True for any built-in, MCP-namespaced, or preview browser tool."""
    normalized = str(tool_name or "").strip().lower()
    if not normalized:
        return False
    leaf = normalized.rpartition("__")[2]
    return (
        normalized in BROWSER_SCOPED_TOOLS
        or leaf in BROWSER_SCOPED_TOOLS
        or leaf.startswith("browser_")
        or leaf in _HERMES_EXTRA_BROWSER_TOOLS
    )


def _scheme_of(raw: str) -> str:
    parsed = _parse_url(raw)
    return parsed.scheme.lower() if parsed is not None else ""


def _validate_host_or_url_candidate(
    scope_data: dict[str, Any], raw_value: str, *, context: str
) -> str | None:
    parsed = _parse_url(raw_value)
    if parsed is None:
        return f"browser scope violation ({context}): malformed URL or host {raw_value!r}"
    if parsed.scheme:
        kind = _kind_for_url(raw_value, "navigation")
        return _check_browser_transition_against_scope(
            scope_data, destination_url=raw_value, kind=kind
        )
    return _validate_browser_url_against_scope(scope_data, f"https://{raw_value}", context=context)


def _kind_for_url(url: str, default_kind: str) -> str:
    return "websocket" if _scheme_of(url) in {"ws", "wss"} else default_kind


_URI_TOKEN_RE = re.compile(r"(?i)^(?:" + "|".join(sorted(BLOCKED_BROWSER_SCHEMES)) + r"):[^\s]+$")


def _is_nested_candidate_url(text: str) -> bool:
    """Return True for allowed-scheme URLs or URI-shaped blocked-scheme tokens (excluding prose)."""
    if text.lower() in _INERT_TOKENS:
        return False
    scheme = _scheme_of(text)
    if scheme in {"http", "https", "ws", "wss"}:
        return True
    if scheme in BLOCKED_BROWSER_SCHEMES:
        return bool(_URI_TOKEN_RE.match(text))
    return False


_SCRIPT_KEYS: tuple[str, ...] = ("code", "script", "js", "expression", "function")
_EXPLICIT_URL_KEYS: tuple[str, ...] = (
    "url",
    "href",
    "target",
    "destination",
    "action",
    "form_action",
)
_IGNORE_ACTION_TOOLS: frozenset[str] = frozenset(
    {"browser_dialog", "desktop_preview", "drive_preview"}
)


_ENUM_ACTION_TOOLS: frozenset[str] = frozenset(
    {
        "browser_dialog",
        "browser_tab",
        "browser_click",
        "desktop_preview",
        "drive_preview",
        "computer_use",
    }
)

_XML_NAMESPACE_URLS: frozenset[str] = frozenset(
    {
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1999/xhtml",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/xml/1998/namespace",
        "http://www.w3.org/2000/xmlns/",
    }
)


def _result_origin_url(mapping: Any) -> str | None:
    """Return the first HTTP(S) page URL from a top-level result mapping."""
    if not isinstance(mapping, dict):
        return None
    for key in ("final_url", "current_url", "url", "page_url"):
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            candidate = value.strip()
            if _scheme_of(candidate) in {"http", "https"}:
                return candidate
    return None


def _candidate_args_urls(tool_name: str, args: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``(kind, url)`` candidates from a tool call's arguments."""
    leaf = _normalize_browser_tool_name(tool_name)
    candidates: list[tuple[str, str]] = []

    if leaf == "browser_navigate" and isinstance(args.get("url"), str):
        candidates.append(("navigation", args["url"]))

    if leaf.startswith("browser_") or leaf in _HERMES_EXTRA_BROWSER_TOOLS:
        for script_key in _SCRIPT_KEYS:
            source = args.get(script_key)
            if isinstance(source, str) and source.strip():
                for target in _extract_url_targets(
                    source,
                    require_js_scheme=False,
                    include_form_actions=True,
                    exclude_xml_namespaces=False,
                ):
                    candidates.append((_kind_for_url(target, "js_navigation"), target))

    if leaf in _VAULT_TOOLS:
        # Vault tools take non-URL enum parameters like action ("list", "fill",
        # ...) and target ("browser", "preview"); only inspect explicit URL/origin
        # fields here (host/domain/site are checked via _VAULT_HOST_KEYS).
        for key, text in _iter_nested_strings(args):
            if key in _VAULT_URL_KEYS:
                candidates.append((_kind_for_url(text, "navigation"), text))
    else:
        if leaf in {"browser_cdp", "browser_dialog"}:
            for key, text in _iter_nested_strings(args):
                if leaf == "browser_dialog" and key == "action":
                    continue
                if key in _CDP_JS_KEYS or key in {"prompt_text", "message", "text"}:
                    default_kind = "js_navigation"
                elif key in _CDP_URL_KEYS:
                    candidates.append((_kind_for_url(text, "navigation"), text))
                    continue
                else:
                    default_kind = "navigation"
                for target in _extract_url_targets(
                    text,
                    require_js_scheme=False,
                    include_form_actions=True,
                    exclude_xml_namespaces=False,
                ):
                    candidates.append((_kind_for_url(target, default_kind), target))

        for key in _EXPLICIT_URL_KEYS:
            value = args.get(key)
            if not isinstance(value, str) or not value.strip():
                continue
            if leaf in _ENUM_ACTION_TOOLS and key == "action":
                for target in _extract_url_targets(
                    value,
                    require_js_scheme=True,
                    include_form_actions=False,
                    exclude_xml_namespaces=True,
                ):
                    candidates.append((_kind_for_url(target, "form"), target))
            else:
                default_kind = "form" if key in {"action", "form_action"} else "navigation"
                candidates.append((default_kind, value))
        for key, text in _iter_nested_strings(args):
            if leaf in _IGNORE_ACTION_TOOLS and key == "action":
                continue
            if key in _EXPLICIT_URL_KEYS:
                continue
            if _is_nested_candidate_url(text):
                candidates.append((_kind_for_url(text, "navigation"), text))

    websocket = args.get("websocket_url") or args.get("ws_url")
    if isinstance(websocket, str) and websocket.strip():
        candidates.append(("websocket", websocket))

    return candidates


def check_browser_pre_call(
    tool_name: str | None, args: Any, eng_dir: str | Path | None
) -> str | None:
    """Validate a browser tool call before any network access, fail-closed.

    Returns ``None`` when the call is permitted, otherwise an operator-facing
    block message. Non-browser tools return ``None``; all browser-scoped tools
    (including MCP-namespaced ``browser_*`` tools) require a loaded scope.
    """
    if not is_browser_scoped_tool(tool_name):
        return None
    leaf = _normalize_browser_tool_name(tool_name)
    call_args = args if isinstance(args, dict) else {}

    # Fail closed: a browser-scoped tool with no resolvable scope is blocked even
    # when no URL argument is present, because the engine may still act on the
    # current page.
    scope_data, reason = _load_scope_data(eng_dir or "")
    if scope_data is None:
        return reason

    if leaf == "browser_cdp":
        method = str(call_args.get("method") or call_args.get("cdp_method") or "").strip().lower()
        params = call_args.get("params")
        if isinstance(params, str):
            try:
                params = json.loads(params)
            except json.JSONDecodeError:
                return "browser scope violation (cdp): malformed JSON params cannot be validated"
        if params is not None and not isinstance(params, dict):
            return "browser scope violation (cdp): params must be an object or JSON object"
        if method in {"page.navigate", "target.createtarget"} and not any(
            key in _CDP_URL_KEYS for key, _ in _iter_nested_strings(call_args)
        ):
            return f"browser scope violation (cdp): {method} requires an explicit in-scope URL"

    if leaf in _VAULT_TOOLS:
        for key, text in _iter_nested_strings(call_args):
            if key in _VAULT_HOST_KEYS:
                err = _validate_host_or_url_candidate(scope_data, text, context="vault")
                if err:
                    return err

    for kind, url in _candidate_args_urls(leaf, call_args):
        origin = call_args.get("origin_url") or call_args.get("base_url")
        error = _check_browser_transition_against_scope(
            scope_data,
            destination_url=url,
            kind=kind,
            origin_url=origin if isinstance(origin, str) else None,
        )
        if error:
            return error
    return None


# --------------------------------------------------------------------------- #
# Post-result quarantine
# --------------------------------------------------------------------------- #

_TRANSITION_BY_RESULT_KEY: dict[str, str] = {
    "url": "navigation",
    "current_url": "navigation",
    "final_url": "navigation",
    "page_url": "navigation",
    "location": "navigation",
    "redirect_chain": "redirect",
    "redirects": "redirect",
    "subresources": "subresource",
    "resources": "subresource",
    "network_requests": "subresource",
    "websocket_urls": "websocket",
    "websockets": "websocket",
    "form_action": "form",
    "history": "history",
}


def _coerce_result_mapping(result: Any) -> dict[str, Any] | list[Any] | None:
    if isinstance(result, (dict, list)):
        return result
    if isinstance(result, str):
        text = result.strip()
        if text.startswith(("{", "[")):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return None
            return parsed if isinstance(parsed, (dict, list)) else None
    return None


_RESULT_TEXT_KEYS: frozenset[str] = frozenset(
    {
        "message",
        "output",
        "result",
        "stderr",
        "stdout",
        "text",
    }
)


def _walk_result_mapping(
    obj: Any, *, depth: int = 0, inherited_kind: str | None = None
) -> Iterable[tuple[str, str]]:
    if depth > 8:
        raise ValueError("browser result nesting exceeded maximum inspection depth")
    if isinstance(obj, dict):
        for raw_key, value in obj.items():
            key = str(raw_key).lower()
            if key in _TRANSITION_BY_RESULT_KEY:
                kind = _TRANSITION_BY_RESULT_KEY[key]
                values = value if isinstance(value, list) else [value]
                for item in values:
                    if isinstance(item, str) and item.strip():
                        yield kind, item
                    elif isinstance(item, dict):
                        nested = item.get("url") or item.get("href") or item.get("location")
                        if isinstance(nested, str) and nested.strip():
                            yield kind, nested
                        yield from _walk_result_mapping(item, depth=depth + 1, inherited_kind=kind)
                    elif isinstance(item, list):
                        yield from _walk_result_mapping(item, depth=depth + 1, inherited_kind=kind)
            elif key in _RESULT_TEXT_KEYS and isinstance(value, str) and value.strip():
                for target in _extract_url_targets(
                    value,
                    require_js_scheme=True,
                    include_form_actions=False,
                    exclude_xml_namespaces=True,
                ):
                    yield inherited_kind or "navigation", target
            elif isinstance(value, (dict, list)):
                yield from _walk_result_mapping(
                    value, depth=depth + 1, inherited_kind=inherited_kind
                )
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                yield from _walk_result_mapping(
                    item, depth=depth + 1, inherited_kind=inherited_kind
                )
            elif isinstance(item, str) and item.strip():
                for target in _extract_url_targets(
                    item,
                    require_js_scheme=True,
                    include_form_actions=False,
                    exclude_xml_namespaces=True,
                ):
                    yield inherited_kind or "navigation", target


def _iter_result_urls(
    result: Any, mapping: dict[str, Any] | None = None
) -> Iterable[tuple[str, str]]:
    if mapping is None:
        mapping = _coerce_result_mapping(result)
    if mapping is None:
        # A bare string result may still be a URL (e.g. current_location).
        if isinstance(result, str):
            for target in _extract_url_targets(
                result,
                require_js_scheme=True,
                include_form_actions=False,
                exclude_xml_namespaces=True,
            ):
                yield "navigation", target
        return
    yield from _walk_result_mapping(mapping)


def check_browser_post_result(
    tool_name: str | None, result: Any, eng_dir: str | Path | None
) -> str | None:
    """Inspect browser tool output and quarantine out-of-scope transitions.

    Returns ``None`` when every observed URL stays in scope, otherwise a
    fail-closed quarantine message naming the offending transition.
    """
    if not is_browser_scoped_tool(tool_name):
        return None

    scope_data, reason = _load_scope_data(eng_dir or "")
    if scope_data is None:
        return reason

    mapping = _coerce_result_mapping(result)
    origin_url = _result_origin_url(mapping)
    try:
        for kind, url in _iter_result_urls(result, mapping=mapping):
            error = _check_browser_transition_against_scope(
                scope_data,
                destination_url=url,
                kind=kind,
                origin_url=origin_url,
            )
            if error:
                return f"browser result quarantined: {error}"
    except ValueError as exc:
        return f"browser result quarantined: {exc}"
    return None


# --------------------------------------------------------------------------- #
# Runtime route-guard policy / JS helper
# --------------------------------------------------------------------------- #

_SCOPE_POLICY_JS = """\
(function () {
  const ALLOWED = %(allowed)s;
  const EXCLUDED = %(excluded)s;
  const SCHEMES = %(schemes)s;
  function matchHost(host, patterns) {
    host = String(host || "").toLowerCase();
    return patterns.some(function (p) {
      if (p === host) return true;
      return p.indexOf("*.") === 0 && host.length > p.length - 1 && host.slice(-(p.length - 1)) === p.slice(1) && host !== p.slice(2);
    });
  }
  function inScope(raw) {
    try {
      const u = new URL(String(raw), (typeof location !== "undefined" && location.href) || undefined);
      if (SCHEMES.indexOf(u.protocol) === -1) return false;
      if (matchHost(u.hostname, EXCLUDED)) return false;
      return matchHost(u.hostname, ALLOWED);
    } catch (e) {
      return false;
    }
  }
  const guard = { inScope: inScope, allowed: ALLOWED, excluded: EXCLUDED };
  if (typeof globalThis !== "undefined") { globalThis.__violinScopeGuard = guard; }
  return guard;
})();
"""


def build_scope_policy(eng_dir: str | Path) -> dict[str, Any]:
    """Return a CDP/injection route-guard policy derived from engagement scope.

    The returned mapping is JSON-serializable and safe to hand to a browser
    renderer for ``Page.addScriptToEvaluateOnNewDocument`` or a CDP
    ``Fetch``/``Network`` interceptor. The embedded JavaScript defines
    ``globalThis.__violinScopeGuard.inScope(url)`` which mirrors the Python host
    allowlist (exact hosts plus ``*.wildcard`` patterns). When scope is missing
    or invalid the policy fails closed: ``ok`` is ``False`` and the allowlist is
    empty so every destination is denied.
    """
    scope_data, reason = _load_scope_data(eng_dir)
    if scope_data is None:
        payload: dict[str, Any] = {
            "ok": False,
            "error": reason,
            "allowed_hosts": [],
            "excluded_hosts": [],
            "schemes": sorted(f"{scheme}:" for scheme in ALLOWED_BROWSER_SCHEMES),
        }
    else:
        allowed = sorted(scope_hosts(scope_data, "targets"))
        excluded = sorted(scope_hosts(scope_data, "exclusions"))
        payload = {
            "ok": True,
            "error": None,
            "allowed_hosts": allowed,
            "excluded_hosts": excluded,
            "schemes": sorted(f"{scheme}:" for scheme in ALLOWED_BROWSER_SCHEMES),
        }
    payload["javascript"] = _SCOPE_POLICY_JS % {
        "allowed": json.dumps(payload["allowed_hosts"]),
        "excluded": json.dumps(payload["excluded_hosts"]),
        "schemes": json.dumps(payload["schemes"]),
    }
    return payload
