# Tool Reference

`plugins/violin_guard/plugin.yaml` is the single source of truth for the
Hermes tools Violin registers. This table is generated from that manifest
and the tool schemas in `plugins/violin_guard/core/schemas.py`; edit the
manifest, not the tool names below.

Regenerate with `python scripts/check_tool_inventory.py --write` and verify
in CI with `python scripts/check_tool_inventory.py --check`.

| Tool | Summary |
|---|---|
| `violin_record_ptt` | Start one untouched [ ] PTT task with [~], or review the active task after a completed batch. |
| `violin_record_hypothesis` | Record or update one hypothesis row, or an atomic batch of up to 25 hypotheses. |
| `violin_record_board_log` | Record or update structured Observations, Research Log, or Decoy Trail rows on hypotheses.md. |
| `violin_record_dispositions` | Record or update 1-25 coverage matrix or methodology gate dispositions atomically. |
| `violin_submit_finding` | Submit an engagement finding backed by authenticated execution evidence. |
| `violin_exec` | Authorize and execute one target command using any installed non-interactive Kali/Parrot CLI tool; there is no binary allowlist. |
| `violin_exec_status` | Read the receipt for an execution owned by this engagement. |
| `violin_exec_cancel` | Cancel only the exact tracked process group for a running execution. |
| `violin_review_batch` | Review a completed batch and release its sync lock. |
| `violin_rebind_pending_batch` | Explicitly rebind a completed pending batch to the sole active phase-compatible PTT task. |
| `violin_heartbeat_done` | Call AFTER heartbeat review. |
| `violin_exec_burst` | Bounded command batch. |
| `violin_target` | Resolve the canonical in-scope target for the engagement from scope.yaml (kills hardcoded-IP fragility: a box reset just edits scope.yaml, not every command in history). |
| `violin_status` | Read-only status for the required engagement directory (pass ``eng_dir``), current task and phase, command requirements, pending commands, blockers, exact next actions, skill-load and heartbeat state, phase-aware sync credit, and runtime/preflight diagnostics. |
| `violin_record_checkpoint` | Record an authoritative engagement continuity snapshot to state/checkpoint.json and state/phase-summary.md. |
| `violin_manage_deferred` | Record, reactivate, resolve, or list first-class deferred testing records. |
| `violin_worker_spawn` | Spawn one non-blocking async worker lane backed by ctx.subagent_lifecycle. |
| `violin_worker_status` | Read-only lifecycle status for one spawned worker lane. |
| `violin_worker_steer` | Send one steering message to a running worker lane. |
| `violin_worker_cancel` | Request cancellation of one worker lane. |
| `violin_worker_collect` | Collect a worker lane's terminal result, optionally waiting up to a deadline. |
