# Hermes Plugin Catalog Submission (`violin-guard`)

This note documents the `NousResearch/hermes-agent` plugin-catalog readiness for `plugins/violin_guard/`.

## Manifest & Public-Surface Readiness

- `plugins/violin_guard/plugin.yaml` targets **Hermes Manifest v2** (`manifest_version: 2`, `api_version: 1`, `requires_hermes: '>=0.21.5'`).
- All guard runtime dependencies are declared under `python_dependencies` with pins matching `pyproject.toml`.
- Tools and hooks are declared under `provides_tools` and `provides_hooks` and verified by `scripts/violin_guard.py check-release`.
- Private core imports (`agent.deadline.resolve_timeout`) have been removed from `plugins/violin_guard/handlers/exec_handlers.py`; foreground deadlines read the `HERMES_CONCURRENT_TOOL_TIMEOUT_S` environment variable (currently undocumented in Hermes's docs) with a `420.0` second default.

## Security-Scan & Validator Review Notes

`hermes plugins validate plugins/violin_guard` (tested on Hermes `v1.0.7`, commit `364f6582025d`) emits the following informational cautions:

- `format_filesystem` (`plugins/violin_guard/gates/hypothesis_gate.py:46`): Static regex literal (`\bmkfs\.[a-z]+\b`) in Violin Guard's destructive-command **deny list** (`_DESTRUCTIVE_PATTERNS`), used strictly to block destructive formatting commands before execution — it never invokes `mkfs`.
- `sudo_usage` (`plugins/violin_guard/engine/runtime_backend.py:330,345,367,371`): Validator-matched diagnostic string literals around the read-only `[sudo_exe, "-n", "true"]` preflight probe (lines `349–358`) used by `violin_status` to report whether non-interactive sudo is available; it never escalates privileges or runs target payloads.
- `skill_view.py` (`plugins/violin_guard/core/skills/skill_view.py`): Uses `ctx.dispatch_tool("skill_view", ...)` (bound from `register(ctx)` in `registry.py`) as the primary public, host-isolation-compatible path, retaining a guarded optional fallback import (`from tools.skills_tool import skill_view` inside `try ... except ImportError`) only for direct calls outside `register(ctx)`. On Hermes `v1.0.7`, `tools/skills_tool.py:836` still exposes `skill_view`, so catalog/plugin validation may still flag the fallback import as a private core import.
- `Isolation`: Hermes `v1.0.7` reports `runs in the plugin host (plugins.isolation: host)` for `violin_guard`.

## Catalog Entry Template (`plugin-catalog/violin-guard.yaml`)

Once the target release commit SHA on `Strategic-Automation/violin` is finalized, submit a PR to `NousResearch/hermes-agent` adding `plugin-catalog/violin-guard.yaml` (matching Hermes `plugin_catalog.py` / `validate_plugin_catalog.py`; `license` and `homepage` stay in `plugins/violin_guard/plugin.yaml`):

```yaml
name: violin-guard
title: Violin Guard
description: Typed scope guards and an execute-and-record boundary with bounded synchronization windows.
repo: https://github.com/Strategic-Automation/violin
subdir: plugins/violin_guard
sha: <40-char-release-commit-sha>
maintainer: Strategic-Automation
version: "4.3.0"
requires_hermes: ">=0.21.5"
tier: community
category: tools
docs_url: https://github.com/Strategic-Automation/violin
capabilities:
  provides_tools:
    - violin_record_ptt
    - violin_record_hypothesis
    - violin_record_board_log
    - violin_record_dispositions
    - violin_submit_finding
    - violin_exec
    - violin_exec_status
    - violin_exec_cancel
    - violin_review_batch
    - violin_rebind_pending_batch
    - violin_heartbeat_done
    - violin_exec_burst
    - violin_target
    - violin_status
    - violin_record_checkpoint
    - violin_manage_deferred
    - violin_worker_spawn
    - violin_worker_status
    - violin_worker_steer
    - violin_worker_cancel
    - violin_worker_collect
  provides_hooks:
    - pre_tool_call
    - post_tool_call
    - transform_tool_result
    - pre_llm_call
    - on_session_reset
    - post_compaction
    - on_session_finalize
    - subagent_start
    - subagent_stop
```
