# Browser scope enforcement

`plugins/violin_guard/gates/browser_scope.py` holds browser tool calls to the engagement's `scope/scope.yaml` and fails closed when scope is missing, invalid, or inconclusive.

## Enforcement owner

Runtime hooks in `plugins/violin_guard/hooks.py` call into `browser_scope.py`:

| Hook | Entry point | Behavior |
| --- | --- | --- |
| `_pre_tool_call_hook` | `check_browser_pre_call(tool_name, args, eng_dir)` | Checks the requested destination before network access. |
| `_transform_tool_result_hook` | `check_browser_post_result(tool_name, result, eng_dir)` | Scans returned output and replaces out-of-scope transitions with a quarantine payload before the model sees it. |
| Renderer helper | `build_scope_policy(eng_dir)` | Emits a CDP / `Page.addScriptToEvaluateOnNewDocument` route guard from the same host allowlist. |

The hooks always run at tool boundaries. A browser engine with request interception can also install the renderer guard so out-of-scope hops stop inside the page.

### Scoped tool surface

`BROWSER_SCOPED_TOOLS` covers three groups:

- Current Hermes browser tools: `browser_exec`, `browser_cdp`, `browser_dialog`, `browser_vault`.
- Pinned (`f97608f178`) Hermes browser tools: `browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_scroll`, `browser_back`, `browser_press`, `browser_get_images`, `browser_vision`, `browser_console`, `browser_vault_list`, `browser_vault_unlock`, `browser_vault_fill`, `browser_vault_save_login`, `browser_vault_enter_code`.
- Compatibility aliases: `browser_select`, `browser_evaluate`, `browser_evaluate_js`, `browser_get_text`, `browser_get_html`, `browser_get_console`, `browser_get_network`, `browser_screenshot`, `browser_hover`, `browser_drag`, `browser_press_key`, `browser_wait_for`, `browser_go_back`, `browser_go_forward`, `browser_tab`, `browser_new_tab`, `browser_close_tab`, `browser_forward`.

`config.yaml` disables the `browser` toolset by default until end-to-end CDP interception is wired in the runtime image.

### What is checked

- Schemes: `http`, `https`, `ws`, and `wss` are allowed. `javascript:`, `file:`, `ftp:`, `data:`, `blob:`, `about:` (except `about:blank`), and similar escape schemes are blocked for navigation, redirects, forms, and WebSockets.
- Hosts: exact hosts, `*.wildcard` patterns, IPs, and CIDR or range entries from `scope.targets` are in scope. `scope.exclusions` takes precedence.
- Transitions: `check_browser_transition(..., kind=...)` covers `navigation`, `redirect`, `subresource`, `form`, `js_navigation`, `history`, `websocket`, `frame`, `fetch`, `xhr`, `preload`, and `beacon`. WebSockets require `ws` or `wss`; the rest require `http` or `https`.

## First-request behavior

`check_browser_pre_call` inspects the requested URL plus any form, JavaScript, WebSocket, or redirect target present in the arguments before any network call. It blocks when the host is out of scope or excluded, the scheme is disallowed, the scope file is missing or invalid, or a browser tool runs with no engagement attached (even without a URL argument, since the engine may act on the current page). Anything the guard cannot confirm in scope is denied.

## Limitations

The pre-call check is static and inspects only the arguments passed by the agent. It cannot see a server-side `30x` redirect followed inside the renderer. If the browser returns only the final page without redirect history or subresource lists, post-result inspection can flag an out-of-scope landing URL after the fact, not prevent the hop.

For strict network enforcement, pair these hooks with runtime request interception (`build_scope_policy` or a CDP `Fetch` / `Network.setRequestInterception` handler) and egress controls.

## Tests

`tests/guard/gates/test_browser_scope.py` covers allowed in-scope transitions (navigation, redirect, subresource, form, JS navigation, history, WebSocket), rejected out-of-scope and excluded targets, escape schemes, missing/invalid scope handling, and pre-call / post-result hooks.
