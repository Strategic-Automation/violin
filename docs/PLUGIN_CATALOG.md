# Hermes Plugin Catalog Submission (`violin-guard`)

This note documents the `NousResearch/hermes-agent` plugin-catalog readiness for `plugins/violin_guard/` (#365, #377).

## Manifest & Public-Surface Readiness

- `plugins/violin_guard/plugin.yaml` targets **Hermes Manifest v2** (`manifest_version: 2`, `api_version: 1`, `requires_hermes: '>=0.21.5'`).
- Runtime dependencies are declared under `python_dependencies` in exact parity with `pyproject.toml`.
- Tools and hooks are declared under `provides_tools` and `provides_hooks` and verified by `scripts/violin_guard.py check-release`.
- Private core imports (`agent.deadline.resolve_timeout`) have been removed from `plugins/violin_guard/handlers/exec_handlers.py`; foreground deadlines read the public `HERMES_CONCURRENT_TOOL_TIMEOUT_S` environment variable with a `420.0` second default.

## Security-Scan Review Note

`hermes plugins validate plugins/violin_guard --install-deps` may emit one informational caution:

- `format_filesystem` (`plugins/violin_guard/gates/hypothesis_gate.py`): This is a static regex literal (`\bmkfs\.[a-z]+\b`) in Violin Guard's destructive-command **deny list** (`_DESTRUCTIVE_PATTERNS`), used strictly to block destructive formatting commands before execution — it never invokes `mkfs`.

## Catalog Entry Template (`plugin-catalog/violin-guard.yaml`)

Once the target release commit SHA on `Strategic-Automation/violin` is finalized, submit a PR to `NousResearch/hermes-agent` adding `plugin-catalog/violin-guard.yaml`:

```yaml
id: violin-guard
name: Violin Guard
description: Typed scope guards and an execute-and-record boundary with bounded synchronization windows.
repo: https://github.com/Strategic-Automation/violin
subdir: plugins/violin_guard
sha: <40-char-release-commit-sha>
requires_hermes: ">=0.21.5"
tier: community
category: tools
license: MIT
homepage: https://github.com/Strategic-Automation/violin
```
