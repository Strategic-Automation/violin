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
from pathlib import Path
from typing import Any

from yarl import URL

from ..core.commands.targets import (
    _host_in_scope_data,
    _values,
    is_excluded_url_or_path,
    scope_hosts,
)
from ..core.engagement import state
from .browser_extract import (
    _CDP_URL_KEYS,
    _HERMES_EXTRA_BROWSER_TOOLS,
    _INERT_TOKENS,
    _TRANSITION_SCHEMES,
    _VAULT_HOST_KEYS,
    ALLOWED_BROWSER_SCHEMES,
    BLOCKED_BROWSER_SCHEMES,
    TRANSITION_KINDS,
    _candidate_args_urls,
    _coerce_result_mapping,
    _iter_nested_strings,
    _iter_result_urls,
    _kind_for_url,
    _normalize_browser_tool_name,
    _parse_url,
    _result_origin_url,
    _tool_profile,
)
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


def is_browser_scoped_tool(tool_name: object) -> bool:
    """Return True for any built-in, MCP-namespaced, or preview browser tool."""
    normalized = str(tool_name or "").strip().lower()
    if not normalized:
        return False
    leaf = _normalize_browser_tool_name(normalized)
    return (
        normalized in BROWSER_SCOPED_TOOLS
        or leaf in BROWSER_SCOPED_TOOLS
        or leaf.startswith("browser_")
        or leaf in _HERMES_EXTRA_BROWSER_TOOLS
    )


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


def _out_of_scope_message(host: str, *, context: str, reason: str) -> str:
    return (
        f"browser scope violation ({context}): {reason} for host {host!r}; "
        "host is not an authorized engagement target (see scope/scope.yaml). "
        "The operator must confirm authorization before editing scope.yaml; "
        "Violin never widens scope automatically."
    )


def _validate_parsed_url(
    raw_url: str,
    parsed: URL,
    scope_data: dict[str, Any],
    *,
    context: str,
) -> str | None:
    """Validate an already-parsed URL against an already-loaded scope mapping."""
    scheme = (parsed.scheme or "").lower()
    if not scheme:
        return (
            f"browser scope violation ({context}): URL {raw_url!r} is relative and has no origin; "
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
        return f"browser scope violation ({context}): URL {raw_url!r} has no host"
    if "%" in host or any(ord(ch) < 33 or ord(ch) == 127 for ch in host):
        return _out_of_scope_message(
            host,
            context=context,
            reason="encoded or control characters in host are rejected",
        )

    port = parsed.port
    if port is not None and not (0 < int(port) < 65536):
        return f"browser scope violation ({context}): port {port} is out of range"

    if not _host_in_scope_data(scope_data, host):
        return _out_of_scope_message(
            host,
            context=context,
            reason="destination is out of scope or explicitly excluded",
        )
    if is_excluded_url_or_path(scope_data, raw_url):
        return _out_of_scope_message(
            host,
            context=context,
            reason="destination URL or path is explicitly excluded in scope.yaml",
        )
    return None


def _validate_browser_url_impl(
    url: str,
    *,
    context: str,
    eng_dir: str | Path | None = None,
    scope_data: dict[str, Any] | None = None,
    parsed: URL | None = None,
) -> str | None:
    """Validate one browser URL against scope, loading ``scope.yaml`` before inert bypass."""
    resolved_scope = scope_data
    if resolved_scope is None:
        resolved_scope, reason = _load_scope_data(eng_dir or "")
        if resolved_scope is None:
            return reason

    if isinstance(url, str) and url.strip().lower() in _INERT_TOKENS:
        return None
    if not isinstance(url, str) or not url.strip():
        return f"browser scope violation ({context}): empty or non-string URL is not allowed"

    stripped = url.strip()
    resolved_parsed = parsed if parsed is not None else _parse_url(stripped)
    if resolved_parsed is None:
        return f"browser scope violation ({context}): URL {url!r} could not be parsed"

    return _validate_parsed_url(stripped, resolved_parsed, resolved_scope, context=context)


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


def _resolve_destination(
    destination_url: str, origin_url: str | None
) -> tuple[str | None, URL | None]:
    """Resolve a possibly relative destination against the current page origin."""
    if not isinstance(destination_url, str) or not destination_url.strip():
        return None, None
    candidate = destination_url.strip()
    parsed = _parse_url(candidate)
    if parsed is None:
        return None, None
    if parsed.scheme:
        return candidate, parsed
    if origin_url:
        with_origin = _parse_url(origin_url)
        if with_origin is not None and with_origin.scheme:
            try:
                joined = with_origin.join(parsed)
                return str(joined), joined
            except (ValueError, TypeError):
                return None, None
    return None, None


def _check_browser_transition_impl(
    *,
    destination_url: str,
    kind: str,
    origin_url: str | None = None,
    eng_dir: str | Path | None = None,
    scope_data: dict[str, Any] | None = None,
) -> str | None:
    """Validate a browser transition, loading ``scope.yaml`` before inert bypass."""
    resolved_scope = scope_data
    if resolved_scope is None:
        resolved_scope, reason = _load_scope_data(eng_dir or "")
        if resolved_scope is None:
            return reason

    transition = (kind or "navigation").strip().lower()
    if transition not in TRANSITION_KINDS:
        return (
            f"browser scope violation: unknown transition kind {kind!r}; "
            f"expected one of {sorted(TRANSITION_KINDS)}"
        )
    resolved, parsed = _resolve_destination(destination_url, origin_url)
    if resolved is None or parsed is None:
        return (
            f"browser scope violation ({transition}): destination {destination_url!r} "
            "could not be resolved to an absolute URL"
        )
    if resolved.lower() in _INERT_TOKENS:
        return None
    scheme = (parsed.scheme or "").lower()
    permitted = _TRANSITION_SCHEMES[transition]
    if scheme not in permitted:
        return (
            f"browser scope violation ({transition}): scheme {scheme!r} is not permitted for a "
            f"{transition} transition (allowed: {', '.join(sorted(permitted))})"
        )
    return _validate_parsed_url(resolved, parsed, resolved_scope, context=transition)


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
    profile = _tool_profile(leaf)
    call_args = args if isinstance(args, dict) else {}

    # Fail closed: a browser-scoped tool with no resolvable scope is blocked even
    # when no URL argument is present, because the engine may still act on the
    # current page.
    scope_data, reason = _load_scope_data(eng_dir or "")
    if scope_data is None:
        return reason

    nested_strings = tuple(_iter_nested_strings(call_args))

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
            key in _CDP_URL_KEYS for key, _ in nested_strings
        ):
            return f"browser scope violation (cdp): {method} requires an explicit in-scope URL"

    if profile.is_vault:
        for key, text in nested_strings:
            if key in _VAULT_HOST_KEYS:
                err = _validate_host_or_url_candidate(scope_data, text, context="vault")
                if err:
                    return err

    origin = call_args.get("origin_url") or call_args.get("base_url")
    origin_url = origin if isinstance(origin, str) else None
    for kind, url in _candidate_args_urls(
        leaf, call_args, profile=profile, nested_strings=nested_strings
    ):
        error = _check_browser_transition_against_scope(
            scope_data,
            destination_url=url,
            kind=kind,
            origin_url=origin_url,
        )
        if error:
            return error
    return None


# --------------------------------------------------------------------------- #
# Post-result quarantine
# --------------------------------------------------------------------------- #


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
  const EXCLUDED_URLS = %(excluded_urls)s;
  const EXCLUDED_PATHS = %(excluded_paths)s;
  const SCHEMES = %(schemes)s;
  function matchHost(host, patterns) {
    host = String(host || "").toLowerCase();
    return patterns.some(function (p) {
      if (p === host) return true;
      return p.indexOf("*.") === 0 && host.length > p.length - 1 && host.slice(-(p.length - 1)) === p.slice(1) && host !== p.slice(2);
    });
  }
  function pathMatchesExclusion(pathname, excludedPath) {
    const normEx = excludedPath.replace(/\\/+$/, "");
    return pathname === excludedPath || pathname === normEx || pathname.indexOf(normEx + "/") === 0;
  }
  function isExcludedUrlOrPath(candidate, href, pathname) {
    const hrefLower = String(href || "").toLowerCase();
    for (let i = 0; i < EXCLUDED_URLS.length; i++) {
      const u = EXCLUDED_URLS[i];
      if (!u) continue;
      const uLower = String(u).toLowerCase();
      if (candidate.indexOf(u) !== -1 || href.indexOf(u) !== -1 || hrefLower.indexOf(uLower) !== -1) return true;
    }
    for (let i = 0; i < EXCLUDED_PATHS.length; i++) {
      const p = EXCLUDED_PATHS[i];
      if (p && (candidate === p || pathMatchesExclusion(pathname, p))) return true;
    }
    return false;
  }
  function inScope(raw) {
    try {
      const candidate = String(raw);
      const u = new URL(candidate, (typeof location !== "undefined" && location.href) || undefined);
      if (SCHEMES.indexOf(u.protocol) === -1) return false;
      if (matchHost(u.hostname, EXCLUDED)) return false;
      if (!matchHost(u.hostname, ALLOWED)) return false;
      if (isExcludedUrlOrPath(candidate, u.href, u.pathname)) return false;
      return true;
    } catch (e) {
      return false;
    }
  }
  const guard = {
    inScope: inScope,
    allowed: ALLOWED,
    excluded: EXCLUDED,
    excludedUrls: EXCLUDED_URLS,
    excludedPaths: EXCLUDED_PATHS,
  };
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
    allowlist (exact hosts plus ``*.wildcard`` patterns) and URL/path exclusions.
    When scope is missing or invalid the policy fails closed: ``ok`` is ``False``
    and the allowlist is empty so every destination is denied.
    """
    scope_data, reason = _load_scope_data(eng_dir)
    schemes = sorted(f"{scheme}:" for scheme in ALLOWED_BROWSER_SCHEMES)
    if scope_data is None:
        payload: dict[str, Any] = {
            "ok": False,
            "error": reason,
            "allowed_hosts": [],
            "excluded_hosts": [],
            "excluded_urls": [],
            "excluded_paths": [],
            "schemes": schemes,
        }
    else:
        exclusions = scope_data.get("exclusions") or {}
        if not isinstance(exclusions, dict):
            exclusions = {}
        allowed = sorted(scope_hosts(scope_data, "targets"))
        excluded = sorted(scope_hosts(scope_data, "exclusions"))
        excluded_urls = sorted(
            {val.strip() for val in _values(exclusions.get("urls", [])) if val.strip()}
        )
        excluded_paths = sorted(
            {val.strip() for val in _values(exclusions.get("paths", [])) if val.strip()}
        )
        payload = {
            "ok": True,
            "error": None,
            "allowed_hosts": allowed,
            "excluded_hosts": excluded,
            "excluded_urls": excluded_urls,
            "excluded_paths": excluded_paths,
            "schemes": schemes,
        }
    payload["javascript"] = _SCOPE_POLICY_JS % {
        "allowed": json.dumps(payload["allowed_hosts"]),
        "excluded": json.dumps(payload["excluded_hosts"]),
        "excluded_urls": json.dumps(payload["excluded_urls"]),
        "excluded_paths": json.dumps(payload["excluded_paths"]),
        "schemes": json.dumps(payload["schemes"]),
    }
    return payload
