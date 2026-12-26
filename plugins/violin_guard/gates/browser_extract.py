"""URL, JavaScript, argument, and result extraction helpers for browser scope enforcement."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from yarl import URL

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

#: Inert tokens that navigate nowhere and are allowed once scope is loaded.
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

_URI_TOKEN_RE = re.compile(r"(?i)^(?:" + "|".join(sorted(BLOCKED_BROWSER_SCHEMES)) + r"):[^\s]+$")

_CDP_JS_KEYS: frozenset[str] = frozenset({"expression", "source", "script", "code", "js"})
_CDP_URL_KEYS: frozenset[str] = frozenset(
    {
        "url",
        "targeturl",
        "target_url",
        "origin",
        "endpoint",
        "href",
        "target",
        "destination",
        "action",
        "ws_url",
        "wsurl",
        "websocket_url",
        "websocketurl",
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
_VAULT_HOST_KEYS: frozenset[str] = frozenset({"host", "domain", "site"})
_VAULT_URL_KEYS: frozenset[str] = frozenset({"url", "origin"})

_HERMES_EXTRA_BROWSER_TOOLS: frozenset[str] = frozenset(
    {
        "computer_use",
        "desktop_preview",
        "drive_preview",
    }
)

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

_TRANSITION_BY_RESULT_KEY: dict[str, str] = {
    "url": "navigation",
    "current_url": "navigation",
    "final_url": "navigation",
    "page_url": "navigation",
    "location": "navigation",
    "target_url": "navigation",
    "targeturl": "navigation",
    "href": "navigation",
    "origin": "navigation",
    "endpoint": "navigation",
    "destination": "navigation",
    "frame_url": "frame",
    "frameurl": "frame",
    "document_url": "frame",
    "documenturl": "frame",
    "redirect_url": "redirect",
    "redirecturl": "redirect",
    "redirect_chain": "redirect",
    "redirects": "redirect",
    "request_url": "subresource",
    "requesturl": "subresource",
    "response_url": "subresource",
    "responseurl": "subresource",
    "subresources": "subresource",
    "resources": "subresource",
    "network_requests": "subresource",
    "ws_url": "websocket",
    "wsurl": "websocket",
    "websocket_url": "websocket",
    "websocketurl": "websocket",
    "websocket_urls": "websocket",
    "websockets": "websocket",
    "form_action": "form",
    "history": "history",
}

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

#: Passive HTML/DOM payload keys whose embedded passive links are not navigations.
_PASSIVE_DOM_KEYS: frozenset[str] = frozenset(
    {
        "html",
        "snapshot",
        "dom",
        "body",
        "inner_html",
        "outer_html",
        "page_source",
    }
)


@dataclass(frozen=True)
class _ToolProfile:
    leaf: str
    is_vault: bool
    inspect_cdp_dialog: bool
    enum_action: bool
    ignore_action: bool
    extract_scripts: bool


def _normalize_browser_tool_name(tool_name: object) -> str:
    """Return the normalized leaf tool name (stripping any MCP ``server__`` prefix)."""
    normalized = str(tool_name or "").strip().lower()
    if not normalized:
        return ""
    return normalized.rpartition("__")[2]


def _tool_profile(tool_name: str) -> _ToolProfile:
    leaf = _normalize_browser_tool_name(tool_name)
    return _ToolProfile(
        leaf=leaf,
        is_vault=leaf in _VAULT_TOOLS,
        inspect_cdp_dialog=leaf in {"browser_cdp", "browser_dialog"},
        enum_action=leaf in _ENUM_ACTION_TOOLS,
        ignore_action=leaf in _IGNORE_ACTION_TOOLS,
        extract_scripts=leaf.startswith("browser_") or leaf in _HERMES_EXTRA_BROWSER_TOOLS,
    )


def _strip_quotes(value: str) -> str:
    return value.strip().strip("'\"`")


def _parse_url(candidate: str) -> URL | None:
    try:
        return URL(candidate)
    except (ValueError, TypeError):
        return None


def _scheme_of(raw: str) -> str:
    parsed = _parse_url(raw)
    return parsed.scheme.lower() if parsed is not None else ""


def _kind_for_url(url: str, default_kind: str) -> str:
    return "websocket" if _scheme_of(url) in {"ws", "wss"} else default_kind


def _is_nested_candidate_url(text: str) -> bool:
    """Return True for allowed-scheme URLs or URI-shaped blocked-scheme tokens (excluding prose)."""
    if text.lower() in _INERT_TOKENS:
        return False
    scheme = _scheme_of(text)
    if scheme in ALLOWED_BROWSER_SCHEMES:
        return True
    if scheme in BLOCKED_BROWSER_SCHEMES:
        return bool(_URI_TOKEN_RE.match(text))
    return False


def _extract_url_targets(
    source: str,
    *,
    require_js_scheme: bool,
    include_form_actions: bool,
    exclude_xml_namespaces: bool,
) -> list[str]:
    """Return ordered, de-duplicated URL-ish targets found in source text."""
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


def _candidate_args_urls(
    tool_name: str,
    args: dict[str, Any],
    *,
    profile: _ToolProfile | None = None,
    nested_strings: tuple[tuple[str, str], ...] | None = None,
) -> list[tuple[str, str]]:
    """Return ``(kind, url)`` candidates from a tool call's arguments."""
    prof = profile or _tool_profile(tool_name)
    nested = tuple(_iter_nested_strings(args)) if nested_strings is None else nested_strings
    candidates: list[tuple[str, str]] = []

    if prof.leaf == "browser_navigate" and isinstance(args.get("url"), str):
        candidates.append(("navigation", args["url"]))

    if prof.extract_scripts:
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

    if prof.is_vault:
        # Vault tools take non-URL enum parameters like action ("list", "fill",
        # ...) and target ("browser", "preview"); only inspect explicit URL/origin
        # fields here (host/domain/site are checked via _VAULT_HOST_KEYS).
        for key, text in nested:
            if key in _VAULT_URL_KEYS:
                candidates.append((_kind_for_url(text, "navigation"), text))
    else:
        if prof.inspect_cdp_dialog:
            for key, text in nested:
                if prof.leaf == "browser_dialog" and key == "action":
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
            if prof.enum_action and key == "action":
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
        for key, text in nested:
            if prof.ignore_action and key == "action":
                continue
            if key in _EXPLICIT_URL_KEYS:
                continue
            if _is_nested_candidate_url(text):
                candidates.append((_kind_for_url(text, "navigation"), text))

    websocket = args.get("websocket_url") or args.get("ws_url")
    if isinstance(websocket, str) and websocket.strip():
        candidates.append(("websocket", websocket))

    return candidates


def _walk_result_mapping(
    obj: Any, *, depth: int = 0, inherited_kind: str | None = None
) -> Iterable[tuple[str, str]]:
    if depth > 8:
        raise ValueError("browser result nesting exceeded maximum inspection depth")
    if isinstance(obj, dict):
        for raw_key, value in obj.items():
            key = str(raw_key).lower()
            if key in _PASSIVE_DOM_KEYS and isinstance(value, str):
                continue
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
            elif isinstance(value, str) and value.strip():
                candidate = value.strip()
                if _is_nested_candidate_url(candidate):
                    yield inherited_kind or "navigation", candidate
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
    result: Any, mapping: dict[str, Any] | list[Any] | None = None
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
