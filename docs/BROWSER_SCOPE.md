# Browser scope enforcement

Browser tool calls are held to the engagement's `scope/scope.yaml` by a
dedicated, **fail-closed** guard module:
`plugins/violin_guard/gates/browser_scope.py`.

This document records the enforcement owner, the first-request behavior, and
the known limitations.

## Enforcement owner

Enforcement lives in the Violin Guard runtime hooks in
`plugins/violin_guard/hooks.py`, which delegate to `browser_scope.py`:

| Hook | Entry point | What it does |
| --- | --- | --- |
| `_pre_tool_call_hook` | `check_browser_pre_call(tool_name, args, eng_dir)` | Validates the **requested** destination before any network access. |
| `_transform_tool_result_hook` | `check_browser_post_result(tool_name, result, eng_dir)` | Inspects the returned tool output and replaces out-of-scope transitions with a fail-closed quarantine payload before model context sees it. |
| (renderer) | `build_scope_policy(eng_dir)` | Emits a CDP / `Page.addScriptToEvaluateOnNewDocument`-compatible route guard that reuses the same allowlist. |

The hooks are the always-on backstop. A browser engine that performs its own
request interception can additionally install the injected route guard so the
*renderer* refuses out-of-scope hops, not just the guard at tool boundaries.

### Scoped tool surface

`BROWSER_SCOPED_TOOLS` names every browser tool the gate inspects, covering:

* **Current Hermes browser tools:** `browser_exec`, `browser_cdp`,
  `browser_dialog`, `browser_vault`.
* **Pinned (`f97608f178`) Hermes browser tools:** `browser_navigate`,
  `browser_snapshot`, `browser_click`, `browser_type`, `browser_scroll`,
  `browser_back`, `browser_press`, `browser_get_images`, `browser_vision`,
  `browser_console`, `browser_vault_list`, `browser_vault_unlock`,
  `browser_vault_fill`, `browser_vault_save_login`, `browser_vault_enter_code`.
* **Legacy / compatibility aliases:** `browser_select`, `browser_evaluate`,
  `browser_evaluate_js`, `browser_get_text`, `browser_get_html`,
  `browser_get_console`, `browser_get_network`, `browser_screenshot`,
  `browser_hover`, `browser_drag`, `browser_press_key`, `browser_wait_for`,
  `browser_go_back`, `browser_go_forward`, `browser_tab`, `browser_new_tab`,
  `browser_close_tab`, `browser_forward`.

In `config.yaml`, the `browser` toolset is disabled by default until end-to-end
CDP/renderer interception is wired in the runtime image.

### What is validated

* **Schemes.** `http`, `https`, `ws`, `wss` are permitted. `javascript:`,
  `file:`, `ftp:`, `data:`, `blob:`, `about:` (other than `about:blank`), and
  other escape schemes are refused for navigation, redirects, forms, and
  WebSockets.
* **Hosts.** Exact hosts, `*.wildcard` patterns, IPs, and CIDR/range members
  from `scope.targets` are in scope. `scope.exclusions` always wins.
* **Transitions.** `check_browser_transition(..., kind=...)` covers
  `navigation`, `redirect`, `subresource`, `form`, `js_navigation`, `history`,
  `websocket`, `frame`, `fetch`, `xhr`, `preload`, and `beacon`. WebSocket
  kinds require `ws`/`wss`; the others require `http`/`https`.

## First-request behavior

`check_browser_pre_call` validates the requested URL **and** every explicit
form / JavaScript / WebSocket / redirect target it can extract from the
arguments, *before* the engine talks to the network. The initial navigation is
checked itself — not only later redirects. It refuses when:

* the destination host is out of scope or explicitly excluded;
* the destination uses an escape scheme;
* engagement scope is missing or invalid; or
* a browser-scoped tool is called with **no** associated engagement (even when
  the call carries no URL argument, because the engine may act on the current
  page).

Anything it cannot prove in scope is blocked — absence of evidence is a deny,
never an allow.

## Limitations

The pre-call gate is **static**: it inspects the arguments the agent passed. It
cannot see a server-side `30x` redirect that a browser engine follows *natively
inside the renderer*. When the engine returns only the final page (no redirect
chain, no subresource list), post-action inspection can detect a landing URL
that is out of scope, but it cannot retroactively block the hop already taken.

Operators who need strict network-level enforcement must attach runtime request
interception — the injected `build_scope_policy` route guard or a CDP
`Fetch` / `Network.setRequestInterception` handler. The Guard hooks remain the
always-on backstop, not a substitute for renderer-level interception.

## Tests

Regression coverage lives in `tests/guard/gates/test_browser_scope.py` and
covers allowed in-scope flows (navigation, redirect, subresource, form, JS
navigation, history, WebSocket), rejected out-of-scope and excluded
transitions, explicit escape schemes, missing/invalid scope fail-closed, and
pre-call / post-result enforcement.
