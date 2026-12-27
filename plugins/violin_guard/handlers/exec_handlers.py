"""Execution, check-command, and cancellation handlers."""

from __future__ import annotations

import logging
import math
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import hook_session_state as _session_state
from ..core.engagement import ptt, sessions, state
from ..core.evidence.receipt_integrity import REVIEWABLE_RECEIPT_STATUSES
from ..core.evidence.reducers import infer_command_tool, infer_reducer_spec, reduce_evidence
from ..engine import execution, execution_concurrency
from ..engine.execution_support import _unproduced_evidence_warning, _validate_evidence_outputs
from ..gates.untrusted_boundary import wrap_untrusted_payload
from .base import (
    _check_command_internal,
    _eng_path,
    _json,
    _result,
    _serialize_errors,
)

_LOGGER = logging.getLogger(__name__)
_MAX_COMMAND_FILE_BYTES = 64 * 1024
_OPAQUE_SCRIPT_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sh|bash|zsh|dash|python3?|node)\s+['\"]?[^\s'\"]+\.(?:sh|py|js|mjs|cjs)\b",
    re.IGNORECASE,
)


def _opaque_script_warning(command: str) -> str | None:
    """Warn when a target command wraps HTTP probes inside an opaque script file."""
    if _OPAQUE_SCRIPT_RE.search(command):
        return (
            "Opaque script wrapper detected: the signed receipt records only the script filename, "
            "not the exact target URL, HTTP method, or payload. Prefer direct curl -isS commands "
            "via violin_exec / violin_exec_burst so receipts stay self-contained and reproducible."
        )
    return None


def _shell_syntax_error(command: str) -> str | None:
    """Return a concise shell syntax error via ``bash -n`` before consuming sync credit."""
    bash_exe = shutil.which("bash")
    if not bash_exe:
        return None
    try:
        proc = subprocess.run(
            [bash_exe, "-n"],
            input=command,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode == 0:
        return None
    return (proc.stderr or proc.stdout or f"shell syntax error (exit {proc.returncode})").strip()


def _stdout_only_output_warnings(command: str, evidence_outputs: list[str] | None) -> list[str]:
    """Warn when a declared evidence_outputs path is never named in the command text."""
    warnings: list[str] = []
    for raw in evidence_outputs or []:
        rel = str(raw).strip()
        if not rel:
            continue
        if rel not in command and Path(rel).name not in command:
            warnings.append(
                f"evidence_outputs path {rel!r} does not appear in command text; "
                "ensure the command writes that file (e.g. redirect stdout with '> path')."
            )
    return warnings


def _resolve_caller_lane_phase(eng_dir: str, trusted_session: str | None, caller_lane: str) -> str:
    """Resolve immutable lane_phase for non-default child lanes (empty if unresolved)."""
    if caller_lane == state.DEFAULT_LANE:
        return ""
    pinned = sessions.lane_phase_for_session(eng_dir, trusted_session or "")
    if pinned:
        return pinned
    active_task = ptt.resolve_lane_task(_eng_path(eng_dir), caller_lane)
    return str(active_task.phase or "").strip() if active_task else ""


def _foreground_deadline() -> float | None:
    """Leave time for termination and receipts before Hermes abandons dispatch."""
    raw_timeout = str(os.environ.get("HERMES_CONCURRENT_TOOL_TIMEOUT_S") or "").strip()
    timeout_s = 420.0
    if raw_timeout:
        try:
            parsed = float(raw_timeout)
        except ValueError:
            parsed = 420.0
        if not math.isfinite(parsed):
            parsed = 420.0
        if parsed <= 0:
            return None
        timeout_s = parsed
    return time.monotonic() + timeout_s - 30


def _commands_from_file(eng_dir: str, value: str) -> list[str]:
    """Load a bounded engagement-local command file without following symlinks."""
    engagement = _eng_path(eng_dir).resolve()
    try:
        resolved = state.resolve_confined_path(
            engagement,
            value,
            reject_symlinks=True,
            require_regular_file=True,
        )
    except state.ConfinedPathError as exc:
        if exc.reason == "absolute":
            raise ValueError("commands_file must be engagement-relative") from exc
        if exc.reason == "symlink":
            raise ValueError("commands_file must not traverse symlinked directories") from exc
        if exc.reason == "escape":
            raise ValueError("commands_file escapes the engagement directory") from exc
        if exc.reason == "missing":
            raise ValueError(f"commands file not found: {value}") from exc
        raise ValueError("commands_file must be a regular file") from exc
    if resolved.stat().st_size > _MAX_COMMAND_FILE_BYTES:
        raise ValueError(f"commands_file exceeds {_MAX_COMMAND_FILE_BYTES} bytes")
    return [
        line.strip() for line in resolved.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


@_serialize_errors
def handle_heartbeat_done(args: dict, **kwargs):
    state.clear_heartbeat_pending(args["eng_dir"])
    return _json("ok")


_EXEC_WIRE_DROP = frozenset(
    {
        "schema_version",
        "receipt_kind",
        "runtime",
        "cwd",
        "backend",
        "phase",
        "ptt_task_id",
        "lane_id",
        "declared_outputs_before",
        "evidence_sha256",
        "receipt_ed25519",
        "receipt_hmac_sha256",
        "receipt_signature",
        "pid_create_time",
        "intent_at",
        "started_at",
        "completed_at",
        "deadline_at",
        "timeout_seconds",
        "startup_window_seconds",
        "ready_timeout_seconds",
        "sync_reservation",
        "sync_reservation_consumed",
        "sync_reservation_released",
        "stdout_bytes",
        "stderr_bytes",
        "terminal",
    }
)
_EXEC_WIRE_TRUTHY = frozenset(
    {
        "background",
        "cancelled",
        "timed_out",
        "output_limited",
        "accounting_pending",
        "accounting_error",
        "finalization_error",
        "readiness_error",
        "evidence_warning",
        "ready_host",
        "ready_port",
    }
)
_EXEC_PREVIEW_LIMIT = 16384
_BURST_PREVIEW_LIMIT = 4096


def _project_exec_wire(res: dict[str, Any], *, preview_limit: int | None = None) -> dict[str, Any]:
    """Strip internal audit fields from wire responses; full receipts stay on disk."""
    projected = {
        k: v
        for k, v in res.items()
        if k not in _EXEC_WIRE_DROP and (k not in _EXEC_WIRE_TRUTHY or bool(v))
    }
    if not (res.get("background") and res.get("pid") is not None):
        projected.pop("pid", None)
    if not (
        res.get("accounting_pending")
        or res.get("accounting_error")
        or res.get("finalization_error")
    ):
        projected.pop("history_recorded", None)
    if preview_limit is not None:
        ev = res.get("evidence_paths")
        stdout_ref = str(ev.get("stdout") or "") if isinstance(ev, dict) else ""
        for field in ("stdout_preview", "stderr_preview"):
            val = projected.get(field)
            if isinstance(val, str) and len(val) > preview_limit:
                hint = (
                    f"full output in {stdout_ref}"
                    if stdout_ref and field == "stdout_preview"
                    else "see manifest"
                )
                projected[field] = f"{val[:preview_limit]}\n... [truncated; {hint}]"
    return projected


def _execution_allowed(exit_code: int) -> bool:
    """Use the same pre-execution authorization for single commands and batches."""
    return exit_code == 0 or (exit_code == 2 and os.environ.get("HERMES_YOLO_MODE") == "1")


def _reduce_exec_outputs(
    eng_dir: str,
    executed_cmd: str,
    declared_outputs: list[Any],
    receipt_rel: str,
    max_items: int,
) -> list[dict[str, Any]]:
    """Run deterministic output reducers for declared evidence files of one execution."""
    engagement = _eng_path(eng_dir)
    reduced_outputs: list[dict[str, Any]] = []
    for rel_output in declared_outputs:
        rel_str = str(rel_output)
        spec = infer_reducer_spec(executed_cmd, [rel_str])
        if spec is not None:
            tool_name, fmt_name = spec
        else:
            tool_name = infer_command_tool(executed_cmd)
            fmt_name = Path(rel_str).suffix.lstrip(".").lower()
        reduced = reduce_evidence(
            tool=tool_name,
            fmt=fmt_name,
            path=engagement / rel_str,
            receipt_path=receipt_rel,
            max_items=max_items,
        )
        reduced["evidence_path"] = rel_str
        reduced_outputs.append(reduced)
    return reduced_outputs


@_serialize_errors
def handle_exec(args: dict, *, _internal_argv=None, _internal_background=None, **kwargs):
    background = (
        bool(args.get("background", False))
        if _internal_background is None
        else bool(_internal_background)
    )
    if not background:
        deadline = _foreground_deadline()
        if (
            deadline is not None
            and args.get("timeout_seconds", 180) + 10 >= deadline - time.monotonic()
        ):
            raise ValueError(
                "foreground timeout exceeds Hermes' tool deadline; use violin_exec with "
                "background=true and violin_exec_status/violin_exec_cancel for long commands"
            )
    trusted_session = str(kwargs.get("session_id") or "").strip() or None
    caller_lane = sessions.lane_for_session(args.get("eng_dir", ""), trusted_session or "")
    caller_is_child = _session_state.check_delegated_child(
        args.get("eng_dir", ""), trusted_session or ""
    )
    if caller_is_child and caller_lane == state.DEFAULT_LANE:
        return _json(
            "execution_failed",
            executed=False,
            error=(
                "delegated child callers with lane_id='default' are refused; "
                "a specific non-default lane is required"
            ),
        )
    caller_lane_phase = _resolve_caller_lane_phase(
        args.get("eng_dir", ""), trusted_session, caller_lane
    )
    result = (
        _check_command_internal(args, trusted_session_id=trusted_session, lane_id=caller_lane)
        if trusted_session is not None or caller_lane != state.DEFAULT_LANE
        else _check_command_internal(args)
    )
    exit_code = result.exit_code()
    if not _execution_allowed(exit_code):
        sync_status = "sync_required" if "sync_required" in result.error_codes else "denied"
        return _json(sync_status, executed=False, **_result(result))
    try:
        active_task = ptt.resolve_lane_task(_eng_path(args["eng_dir"]), caller_lane)
        res = execution.execute(
            command=args["command"],
            eng_dir=args["eng_dir"],
            phase=args["phase"],
            backend=args.get("backend", "auto"),
            timeout_seconds=args.get("timeout_seconds", 180),
            cwd=args.get("cwd", ""),
            label=args.get("label", ""),
            evidence_outputs=args.get("evidence_outputs", []),
            ptt_task_id=active_task.id if active_task else "",
            argv=_internal_argv,
            background=background,
            startup_window_seconds=args.get("startup_window_seconds", 0.0),
            ready_port=args.get("ready_port"),
            ready_host=args.get("ready_host", "127.0.0.1"),
            ready_timeout_seconds=args.get("ready_timeout_seconds", 5.0),
            target=args.get("target", "") or args["command"],
            lane_id=caller_lane,
            lane_phase=caller_lane_phase,
            is_child=caller_is_child,
        )
        execution_status = res.pop("status", None)
        if (
            not res.get("executed")
            or execution_status == "failed"
            or res.get("accounting_pending")
            or res.get("finalization_error")
        ):
            failed_wire = wrap_untrusted_payload(
                _project_exec_wire(res, preview_limit=_EXEC_PREVIEW_LIMIT),
                tool_name="violin_exec",
            )
            return _json(
                "execution_failed",
                execution_status=execution_status,
                error=res.get("accounting_error")
                or res.get("finalization_error")
                or res.get("readiness_error")
                or (
                    "command failed (see framed stderr_preview)"
                    if failed_wire.get("stderr_preview")
                    else "process failed to start"
                ),
                **failed_wire,
            )
        hint = (
            "record this result on the hypothesis board now (violin_record_hypothesis: "
            "status, Test Response, Runtime Evidence path) before the next command"
            if active_task and str(active_task.phase or "").upper() == "TESTING"
            else ""
        )
        extra: dict[str, Any] = {}
        if res.get("evidence_warning"):
            extra["warnings"] = [str(res["evidence_warning"])]
        else:
            preflight_warnings = _stdout_only_output_warnings(
                args["command"], args.get("evidence_outputs")
            )
            wrapper_warning = _opaque_script_warning(args["command"])
            if wrapper_warning:
                preflight_warnings.append(wrapper_warning)
            if preflight_warnings:
                extra["warnings"] = preflight_warnings
        if (
            args.get("reduce_output")
            and execution_status in REVIEWABLE_RECEIPT_STATUSES
            and res.get("declared_evidence_outputs")
        ):
            extra["reduced_outputs"] = _reduce_exec_outputs(
                args["eng_dir"],
                str(res.get("command") or args["command"]),
                res["declared_evidence_outputs"],
                str((res.get("evidence_paths") or {}).get("manifest") or ""),
                int(args.get("reducer_max_items", 50)),
            )
        pending_sync = state.get_pending_sync(args["eng_dir"], lane_id=caller_lane)
        if pending_sync:
            extra.setdefault("pending_batch_id", pending_sync.get("batch_id"))
            extra.setdefault("pending_command_count", len(pending_sync.get("commands") or ()))
        wire_payload = wrap_untrusted_payload(
            {**extra, **_project_exec_wire(res, preview_limit=_EXEC_PREVIEW_LIMIT)},
            tool_name="violin_exec",
        )
        return _json(
            "ok",
            execution_status=execution_status,
            next_action=hint,
            hints=result.hints,
            **wire_payload,
        )
    except execution_concurrency.SlotLimitError as exc:
        # No subprocess was spawned and no sync credit consumed: report the
        # engagement target concurrency limit cleanly instead of a generic
        # execution failure.
        return _json(
            "concurrency_limit_reached",
            executed=False,
            error=str(exc),
            active_slots=exc.active_count,
            limit=exc.limit,
        )
    except Exception as exc:
        return _json("execution_failed", error=str(exc), executed=False)


@_serialize_errors
def handle_exec_status(args: dict, **kwargs):
    res = execution.status(args.get("eng_dir"), args.get("execution_id"))
    execution_status = res.pop("status", None)
    extra: dict[str, Any] = {}
    if res.get("evidence_warning"):
        extra["warnings"] = [str(res["evidence_warning"])]
    wire_payload = wrap_untrusted_payload(
        {**extra, **_project_exec_wire(res, preview_limit=_BURST_PREVIEW_LIMIT)},
        tool_name="violin_exec_status",
    )
    return _json("ok", execution_status=execution_status, **wire_payload)


def _path_mentioned_in_commands(rel_path: str, commands: list[str]) -> bool:
    """Return True when ``rel_path`` or its basename appears in any command string."""
    basename = Path(rel_path).name
    return any(rel_path in cmd or (basename and basename in cmd) for cmd in commands)


def _skipped_command_entries(
    preflight: list[dict[str, Any]], *, executed_indices: set[int]
) -> list[dict[str, Any]]:
    """Return ``[{"index": i, "command": cmd}, ...]`` for unexecuted burst items."""
    return [
        {"index": int(item["index"]), "command": str(item["command"])}
        for item in preflight
        if int(item["index"]) not in executed_indices
    ]


def _burst_stop_reason(
    ctx: _BurstContext, results: list[dict[str, Any]], stopped_after_index: int
) -> str:
    """Return a clear operator-facing explanation for why a burst stopped early."""
    entry = next((item for item in results if item.get("index") == stopped_after_index), None)
    if entry is None:
        return f"burst stopped after command [{stopped_after_index}]"
    if entry.get("execution_status") == "concurrency_limit_reached":
        return str(entry.get("error") or "concurrency limit reached")
    if entry.get("finalization_error"):
        return f"command [{stopped_after_index}] failed to finalize: {entry['finalization_error']}"
    if entry.get("accounting_pending"):
        detail = str(entry.get("accounting_error") or "accounting write failed")
        return f"command [{stopped_after_index}] left accounting pending: {detail}"
    if entry.get("executed") is False:
        return f"command [{stopped_after_index}] did not execute"
    exit_code = entry.get("exit_code")
    if exit_code not in (None, 0) and not ctx.continue_on_error:
        return (
            f"command [{stopped_after_index}] exited with code {exit_code} while "
            "continue_on_error=false; pass continue_on_error=true for probe bursts where "
            "non-zero exits (e.g. grep/401/404) are expected"
        )
    return f"burst stopped after command [{stopped_after_index}]"


def _reconcile_burst_evidence_diagnostics(
    eng_dir: str,
    burst_evidence_outputs: list[str],
    results: list[dict[str, Any]],
    *,
    skipped_commands: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    lane_id: str = state.DEFAULT_LANE,
    lane_phase: str = "",
    is_child: bool = False,
) -> dict[str, Any]:
    """Suppress per-command false warnings for batch-produced or skipped-only files."""
    completed_entries = [
        entry
        for entry in results
        if entry.get("executed") is not False
        and entry.get("execution_status") in REVIEWABLE_RECEIPT_STATUSES
    ]
    if not completed_entries:
        return {}

    requested: list[str] = []
    for entry in completed_entries:
        entry_requested = entry.get("requested_evidence_outputs")
        if isinstance(entry_requested, list) and entry_requested:
            requested = [str(item) for item in entry_requested]
            break
    if not requested and burst_evidence_outputs:
        try:
            requested = _validate_evidence_outputs(
                _eng_path(eng_dir),
                burst_evidence_outputs,
                lane_id=lane_id,
                lane_phase=lane_phase,
                is_child=is_child,
            )
        except ValueError:
            requested = [str(item) for item in burst_evidence_outputs]

    produced_in_burst = {
        str(path)
        for entry in completed_entries
        for path in (entry.get("declared_evidence_outputs") or [])
    }

    skipped_only: set[str] = set()
    if skipped_commands:
        skipped_texts = [str(item.get("command") or "") for item in skipped_commands]
        executed_texts = [
            str(entry.get("command") or "")
            for entry in results
            if entry.get("executed") is not False and entry.get("execution_status") != "skipped"
        ]
        skipped_only = {
            path
            for path in requested
            if _path_mentioned_in_commands(path, skipped_texts)
            and not _path_mentioned_in_commands(path, executed_texts)
        }
    suppressed = produced_in_burst | skipped_only

    for entry in results:
        if "unproduced_evidence_outputs" not in entry and "evidence_warning" not in entry:
            continue
        remaining_unproduced = [
            str(path)
            for path in (entry.get("unproduced_evidence_outputs") or [])
            if str(path) not in suppressed
        ]
        if remaining_unproduced:
            entry["unproduced_evidence_outputs"] = remaining_unproduced
            entry["evidence_warning"] = _unproduced_evidence_warning(remaining_unproduced)
        else:
            entry.pop("unproduced_evidence_outputs", None)
            entry.pop("evidence_warning", None)

    burst_unproduced = [path for path in requested if path not in suppressed]
    if not burst_unproduced:
        return {}
    warning = _unproduced_evidence_warning(burst_unproduced)
    return {
        "unproduced_evidence_outputs": burst_unproduced,
        "evidence_warning": warning,
        "warnings": [warning],
    }


@_serialize_errors
def handle_exec_cancel(args: dict, **kwargs):
    res = execution.cancel(args.get("eng_dir"), args.get("execution_id"))
    execution_status = res.pop("status", None)
    wire_payload = wrap_untrusted_payload(
        _project_exec_wire(res, preview_limit=_BURST_PREVIEW_LIMIT),
        tool_name="violin_exec_cancel",
    )
    return _json("ok", execution_status=execution_status, **wire_payload)


def _get_pending_sync(eng_dir: str, lane_id: str) -> dict[str, Any] | None:
    if lane_id != state.DEFAULT_LANE:
        return state.get_pending_sync(eng_dir, lane_id=lane_id)
    return state.get_pending_sync(eng_dir)


def _sync_credit_remaining(eng_dir: str, phase: str, lane_id: str) -> int:
    if lane_id != state.DEFAULT_LANE:
        return state.sync_credit_remaining(eng_dir, phase, lane_id=lane_id)
    return state.sync_credit_remaining(eng_dir, phase)


def _release_reserved_sync_credit(
    eng_dir: str, reservation_id: str, *, unstarted_count: int, lane_id: str
) -> int:
    if lane_id != state.DEFAULT_LANE:
        return state.release_reserved_sync_credit(
            eng_dir, reservation_id, unstarted_count=unstarted_count, lane_id=lane_id
        )
    return state.release_reserved_sync_credit(
        eng_dir, reservation_id, unstarted_count=unstarted_count
    )


def _burst_sync_fields(
    eng_dir: str,
    phase: str,
    pending: dict[str, Any] | None,
    *,
    lane_id: str = state.DEFAULT_LANE,
) -> dict[str, Any]:
    """Summarize pending batch state and remaining sync credit for burst responses."""
    return {
        "pending_batch_id": (pending or {}).get("batch_id"),
        "pending_batch_command_count": len((pending or {}).get("commands") or []),
        "sync_credit_remaining": _sync_credit_remaining(eng_dir, phase, lane_id),
    }


def _burst_now() -> str:
    return state.timestamp()


@dataclass
class _BurstContext:
    preflight: list[dict[str, Any]]
    eng_dir: str
    phase: str
    backend: str
    timeout_seconds: int
    cwd: str
    label: str
    continue_on_error: bool
    burst_evidence_outputs: list[str]
    active_task_id: str
    reservation_id: str | None
    deadline: float | None
    lane_id: str
    unstarted_count: int
    lane_phase: str = ""
    is_child: bool = False
    refund_on_exception: bool = False
    executed: int = 0
    lock: threading.Lock | None = None
    stop_event: threading.Event | None = None

    def _adjust(self, *, unstarted_delta: int = 0, executed_delta: int = 0) -> None:
        if self.lock is not None:
            with self.lock:
                self.unstarted_count += unstarted_delta
                self.executed += executed_delta
        else:
            self.unstarted_count += unstarted_delta
            self.executed += executed_delta

    def remaining_seconds(self) -> int:
        return (
            self.timeout_seconds
            if self.deadline is None
            else int(self.deadline - time.monotonic()) - 10
        )


def _execute_burst_item(
    ctx: _BurstContext, item: dict[str, Any], remaining: int
) -> tuple[dict[str, Any], bool, Exception | None]:
    """Execute one burst item, maintaining thread-safe unstarted reservation counts."""
    idx = item["index"]
    cmd = item["command"]
    if not item["local"]:
        ctx._adjust(unstarted_delta=-1)
    try:
        res = execution.execute(
            command=cmd,
            eng_dir=ctx.eng_dir,
            phase=ctx.phase,
            backend=ctx.backend,
            timeout_seconds=min(ctx.timeout_seconds, remaining),
            cwd=ctx.cwd,
            label=ctx.label,
            evidence_outputs=ctx.burst_evidence_outputs,
            ptt_task_id=ctx.active_task_id,
            sync_reservation=None if item["local"] else ctx.reservation_id,
            target=item["target"],
            lane_id=ctx.lane_id,
            lane_phase=ctx.lane_phase,
            is_child=ctx.is_child,
        )
    except execution_concurrency.SlotLimitError as exc:
        if not item["local"]:
            ctx._adjust(unstarted_delta=1)
        return (
            {
                "index": idx,
                "command": cmd,
                "execution_status": "concurrency_limit_reached",
                "error": str(exc),
                "active_slots": exc.active_count,
                "limit": exc.limit,
                "review_required": True,
            },
            True,
            None,
        )
    except Exception as exc:  # noqa: BLE001
        if ctx.refund_on_exception and not item["local"]:
            ctx._adjust(unstarted_delta=1)
        return (
            {"index": idx, "command": cmd, "error": str(exc), "review_required": not item["local"]},
            True,
            exc,
        )

    if not res.get("executed") and not item["local"]:
        ctx._adjust(unstarted_delta=1)
    if res.get("accounting_pending") or res.get("finalization_error"):
        res["review_required"] = True
    execution_status = res.pop("status", None)
    entry: dict[str, Any] = {
        "index": idx,
        "command": cmd,
        "execution_status": execution_status,
        **res,
    }
    if item["review_warnings"]:
        entry["review_required"] = True
        entry["warnings"] = item["review_warnings"]
    if res.get("executed"):
        ctx._adjust(executed_delta=1)
    failed = bool(
        not res.get("executed")
        or res.get("accounting_pending")
        or res.get("finalization_error")
        or (res.get("exit_code", 0) != 0 and not ctx.continue_on_error)
    )
    return entry, failed, None


def _finalize_burst(
    ctx: _BurstContext,
    results: list[dict[str, Any]],
    *,
    stopped_after_index: int | None,
    skipped_count: int,
    skipped_commands: list[dict[str, Any]] | None = None,
    status_override: str | None = None,
    extra: dict[str, Any] | None = None,
    review_required_extra: bool = False,
    diag_results: list[dict[str, Any]] | None = None,
) -> tuple[str, dict[str, Any]]:
    resolved_skipped = list(skipped_commands or [])
    pending = _get_pending_sync(ctx.eng_dir, ctx.lane_id)
    evidence_diag = _reconcile_burst_evidence_diagnostics(
        ctx.eng_dir,
        ctx.burst_evidence_outputs,
        results if diag_results is None else diag_results,
        skipped_commands=resolved_skipped,
        lane_id=ctx.lane_id,
        lane_phase=ctx.lane_phase,
        is_child=ctx.is_child,
    )
    projected_results = [
        wrap_untrusted_payload(
            _project_exec_wire(entry, preview_limit=_BURST_PREVIEW_LIMIT),
            tool_name="violin_exec_burst",
        )
        if "execution_id" in entry or "evidence_paths" in entry
        else entry
        for entry in results
    ]
    payload: dict[str, Any] = {
        "executed": ctx.executed,
        "results": projected_results,
        "review_required": (
            review_required_extra
            or bool(pending)
            or any(entry.get("review_required") for entry in results)
        ),
        **_burst_sync_fields(ctx.eng_dir, ctx.phase, pending, lane_id=ctx.lane_id),
        **evidence_diag,
    }
    if stopped_after_index is not None:
        payload["stopped_after_index"] = stopped_after_index
        payload["skipped"] = skipped_count
        payload["skipped_commands"] = resolved_skipped
        if not extra or "reason" not in extra:
            payload["reason"] = _burst_stop_reason(ctx, results, stopped_after_index)
    if extra:
        payload.update(extra)
    status_name = status_override or (
        "batch_stopped" if stopped_after_index is not None else "batch_complete"
    )
    return (status_name, payload)


def _run_burst(
    *,
    preflight: list[dict[str, Any]],
    eng_dir: str,
    phase: str,
    backend: str,
    timeout_seconds: int,
    cwd: str,
    label: str,
    continue_on_error: bool,
    burst_evidence_outputs: list[str],
    active_task_id: str,
    reservation_id: str | None,
    deadline: float | None,
    required_slots: int,
    lane_id: str = state.DEFAULT_LANE,
    lane_phase: str = "",
    is_child: bool = False,
    workers: int = 1,
) -> tuple[str, dict[str, Any]]:
    """Run burst commands serially (``workers == 1``) or in parallel with shared accounting."""
    parallel = workers > 1
    ctx = _BurstContext(
        preflight=preflight,
        eng_dir=eng_dir,
        phase=phase,
        backend=backend,
        timeout_seconds=timeout_seconds,
        cwd=cwd,
        label=label,
        continue_on_error=continue_on_error,
        burst_evidence_outputs=burst_evidence_outputs,
        active_task_id=active_task_id,
        reservation_id=reservation_id,
        deadline=deadline,
        lane_id=lane_id,
        unstarted_count=required_slots,
        lane_phase=lane_phase,
        is_child=is_child,
        refund_on_exception=parallel,
        lock=threading.Lock() if parallel else None,
        stop_event=threading.Event() if parallel else None,
    )
    try:
        if not parallel:
            results: list[dict[str, Any]] = []
            stopped_after_index = None
            for item in preflight:
                idx = item["index"]
                remaining = ctx.remaining_seconds()
                if remaining <= 0:
                    skipped = _skipped_command_entries(
                        preflight, executed_indices={int(r["index"]) for r in results}
                    )
                    return _finalize_burst(
                        ctx,
                        results,
                        stopped_after_index=idx - 1,
                        skipped_count=len(preflight) - len(results),
                        skipped_commands=skipped,
                        extra={
                            "reason": (
                                "Hermes foreground budget exhausted; use tracked background "
                                "execution for long commands"
                            )
                        },
                    )
                entry, failed, exc = _execute_burst_item(ctx, item, remaining)
                if exc is not None:
                    if not continue_on_error or not item["local"]:
                        skipped = _skipped_command_entries(
                            preflight,
                            executed_indices={*(int(r["index"]) for r in results), int(idx)},
                        )
                        return _finalize_burst(
                            ctx,
                            results
                            + [{"index": idx, "command": item["command"], "error": str(exc)}],
                            stopped_after_index=idx,
                            skipped_count=len(preflight) - idx,
                            skipped_commands=skipped,
                            status_override="execution_failed",
                            extra={
                                "error": str(exc),
                                "reason": f"command [{idx}] raised an error: {exc}",
                            },
                            review_required_extra=not item["local"],
                            diag_results=results,
                        )
                    results.append({"index": idx, "command": item["command"], "error": str(exc)})
                    continue
                results.append(entry)
                if failed:
                    stopped_after_index = idx
                    break
            skipped = (
                _skipped_command_entries(
                    preflight, executed_indices={int(r["index"]) for r in results}
                )
                if stopped_after_index is not None
                else []
            )
            return _finalize_burst(
                ctx,
                results,
                stopped_after_index=stopped_after_index,
                skipped_count=len(preflight) - len(results),
                skipped_commands=skipped,
            )

        assert ctx.stop_event is not None

        def run_parallel_item(item: dict[str, Any]) -> dict[str, Any]:
            if ctx.stop_event.is_set():
                return {
                    "index": item["index"],
                    "command": item["command"],
                    "execution_status": "skipped",
                }
            remaining = ctx.remaining_seconds()
            if remaining <= 0:
                return {
                    "index": item["index"],
                    "command": item["command"],
                    "execution_status": "skipped",
                    "reason": "foreground budget exhausted",
                }
            entry, failed, _exc = _execute_burst_item(ctx, item, remaining)
            if failed:
                ctx.stop_event.set()
            return entry

        results_by_index: dict[int, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            for future in [pool.submit(run_parallel_item, item) for item in preflight]:
                entry = future.result()
                results_by_index[entry["index"]] = entry
        results = [results_by_index[idx] for idx in sorted(results_by_index)]
        failing = [
            entry
            for entry in results
            if entry.get("error")
            or entry.get("accounting_pending")
            or entry.get("finalization_error")
            or entry.get("exit_code", 0) != 0
        ]
        stopped_after_index = min((entry["index"] for entry in failing), default=None)
        skipped_commands = [
            {"index": int(entry["index"]), "command": str(entry["command"])}
            for entry in results
            if entry.get("execution_status") == "skipped"
        ]
        return _finalize_burst(
            ctx,
            results,
            stopped_after_index=stopped_after_index,
            skipped_count=len(skipped_commands),
            skipped_commands=skipped_commands,
        )
    finally:
        if reservation_id:
            _release_reserved_sync_credit(
                eng_dir,
                reservation_id,
                unstarted_count=ctx.unstarted_count,
                lane_id=lane_id,
            )


def _run_burst_serial(**kwargs: Any) -> tuple[str, dict[str, Any]]:
    """Serial burst execution wrapper preserving direct helper signature."""
    return _run_burst(**kwargs, workers=1)


def _run_burst_parallel(**kwargs: Any) -> tuple[str, dict[str, Any]]:
    """Parallel burst execution wrapper preserving direct helper signature."""
    return _run_burst(**kwargs)


def _background_burst_job(
    *,
    engagement_path: Path,
    burst_id: str,
    status_base: dict[str, Any],
    runner: Any,
    runner_kwargs: dict[str, Any],
) -> None:
    """Run a burst off the foreground path and record its terminal status."""
    status_path = engagement_path / "state" / "bursts" / f"{burst_id}.json"
    try:
        status_name, payload = runner(**runner_kwargs)
    except Exception as exc:  # noqa: BLE001
        record = {**status_base, "status": "failed", "error": str(exc), "finished_at": _burst_now()}
    else:
        record = {**status_base, "status": status_name, "finished_at": _burst_now(), **payload}
    try:
        state.atomic_json(status_path, record)
    except Exception:
        _LOGGER.warning(
            "failed persisting background burst status at %s", status_path, exc_info=True
        )


def _validate_burst_request(args: dict[str, Any], *, eng_dir: str) -> tuple[list[str], str | None]:
    raw_commands = args.get("commands")
    if isinstance(raw_commands, str):
        # A double-encoded burst arrives as the JSON string of an array rather
        # than the array itself. Reject it naming the expected shape before any
        # command is admitted, so no receipt is ever written for the malformed
        # burst.
        return [], _json(
            "error",
            error=(
                "commands must be a list of strings; received a single "
                "(JSON-encoded) string — pass the decoded array, not its JSON text"
            ),
        )
    cmds = list(raw_commands or [])
    for command_index, cmd in enumerate(cmds):
        if not isinstance(cmd, str):
            return [], _json(
                "error",
                error=(
                    f"commands must be a list of strings; element "
                    f"{command_index + 1} is not a string"
                ),
            )
    commands_file = args.get("commands_file")
    if commands_file:
        try:
            cmds.extend(_commands_from_file(eng_dir, str(commands_file)))
        except ValueError as exc:
            return [], _json("error", error=str(exc))
    if not cmds:
        return [], _json("error", error="no commands provided (inline or commands_file)")
    if len(cmds) > state.MAX_BURST_COMMANDS:
        return [], _json("error", error=f"burst limit is {state.MAX_BURST_COMMANDS}")
    return cmds, None


def _preflight_burst_commands(
    cmds: list[str],
    *,
    eng_dir: str,
    phase: str,
    scope: str,
    session_id: str,
    target: Any,
    burst_target: str,
    trusted_session: str | None,
    caller_lane: str,
) -> tuple[list[dict[str, Any]], int, str | None]:
    preflight: list[dict[str, Any]] = []
    required_slots = 0
    for idx, cmd in enumerate(cmds):
        cmd_args = {
            "command": cmd,
            "phase": phase,
            "eng_dir": eng_dir,
            "scope": scope,
            "session_id": session_id,
            "target": target,
            "is_burst": True,
        }
        syntax_err = _shell_syntax_error(cmd)
        if syntax_err:
            skipped = [{"index": j + 1, "command": cmds[j]} for j in range(idx + 1, len(cmds))]
            return (
                [],
                0,
                _json(
                    "denied",
                    executed=0,
                    skipped=len(skipped),
                    skipped_commands=skipped,
                    results=[
                        {
                            "index": idx + 1,
                            "command": cmd,
                            "status": "syntax_error",
                            "errors": [syntax_err],
                        }
                    ],
                    reason=f"command [{idx + 1}] shell syntax error (no sync credit consumed): {syntax_err}",
                ),
            )
        cmd_result = (
            _check_command_internal(
                cmd_args, trusted_session_id=trusted_session, lane_id=caller_lane
            )
            if trusted_session is not None or caller_lane != state.DEFAULT_LANE
            else _check_command_internal(cmd_args)
        )
        exit_code = cmd_result.exit_code()
        status_name = "ok" if exit_code == 0 else "review" if exit_code == 2 else "block"
        if not _execution_allowed(exit_code):
            denied_status = "blocked" if status_name == "block" else "review"
            reasons = cmd_result.errors or cmd_result.warnings
            skipped = [{"index": j + 1, "command": cmds[j]} for j in range(idx + 1, len(cmds))]
            return (
                [],
                0,
                _json(
                    "denied",
                    executed=0,
                    skipped=len(skipped),
                    skipped_commands=skipped,
                    results=[
                        {
                            "index": idx + 1,
                            "command": cmd,
                            "status": denied_status,
                            **_result(cmd_result),
                        }
                    ],
                    reason=f"command [{idx + 1}] {denied_status}: {reasons[0] if reasons else denied_status}",
                ),
            )
        review_warnings = cmd_result.warnings if status_name == "review" else []
        local = state.is_local_bookkeeping_command(cmd)
        if not local:
            required_slots += 1
        preflight.append(
            {
                "index": idx + 1,
                "command": cmd,
                "review_warnings": review_warnings,
                "local": local,
                "target": burst_target or cmd,
            }
        )
    return preflight, required_slots, None


def _reserve_burst_resources(
    *,
    eng_dir: str,
    phase: str,
    required_slots: int,
    command_count: int,
    max_parallel: int,
    burst_evidence_outputs: list[str],
    caller_lane: str,
    preflight: list[dict[str, Any]] = (),  # type: ignore[assignment]
) -> tuple[str | None, int, str | None]:
    reservation_id = None
    if max_parallel > 1 and burst_evidence_outputs:
        return (
            None,
            1,
            _json(
                "error",
                error=(
                    "shared evidence_outputs are not allowed when max_parallel > 1: "
                    + ", ".join(burst_evidence_outputs)
                    + ". Run sequentially (max_parallel=1) or omit shared evidence_outputs."
                ),
                overlapping=list(burst_evidence_outputs),
            ),
        )
    if required_slots:
        try:
            reservation_id = state.reserve_sync_credit(
                eng_dir, phase, required_slots, lane_id=caller_lane
            )
        except ValueError as exc:
            available = state.sync_credit_remaining(eng_dir, phase, lane_id=caller_lane)
            guidance = (
                f"Split it into a smaller burst of at most {available} target command(s), "
                "or run violin_review_batch to refresh the sync window."
                if available > 0
                else "Run violin_review_batch to refresh the sync window."
            )
            skipped = [
                {"index": int(item["index"]), "command": str(item["command"])} for item in preflight
            ]
            return (
                None,
                1,
                _json(
                    "denied",
                    executed=0,
                    skipped=len(skipped),
                    skipped_commands=skipped,
                    results=[],
                    sync_credit_remaining=available,
                    reason=(
                        f"{exc}. A burst costs one sync slot per target command: "
                        f"{required_slots} slot(s) for {command_count} command(s) in phase "
                        f"{phase}. {guidance}"
                    ),
                ),
            )

    effective_parallel = 1
    if max_parallel > 1:
        try:
            cap = execution_concurrency.read_max_concurrent_target_execs(_eng_path(eng_dir))
        except ValueError as exc:
            if reservation_id:
                state.release_reserved_sync_credit(
                    eng_dir, reservation_id, unstarted_count=required_slots, lane_id=caller_lane
                )
            return None, 1, _json("error", error=str(exc))
        effective_parallel = min(max_parallel, cap)
    return reservation_id, effective_parallel, None


def _dispatch_burst(
    *,
    cmds: list[str],
    preflight: list[dict[str, Any]],
    eng_dir: str,
    phase: str,
    backend: str,
    timeout_seconds: int,
    cwd: str,
    label: str,
    continue_on_error: bool,
    burst_evidence_outputs: list[str],
    active_task_id: str,
    reservation_id: str | None,
    deadline: float | None,
    required_slots: int,
    caller_lane: str,
    caller_lane_phase: str = "",
    caller_is_child: bool = False,
    effective_parallel: int,
    background: bool,
) -> str:
    common_kwargs: dict[str, Any] = {
        "preflight": preflight,
        "eng_dir": eng_dir,
        "phase": phase,
        "backend": backend,
        "timeout_seconds": timeout_seconds,
        "cwd": cwd,
        "label": label,
        "continue_on_error": continue_on_error,
        "burst_evidence_outputs": burst_evidence_outputs,
        "active_task_id": active_task_id,
        "reservation_id": reservation_id,
        "deadline": None if background else deadline,
        "required_slots": required_slots,
        "lane_id": caller_lane,
        "lane_phase": caller_lane_phase,
        "is_child": caller_is_child,
    }
    if effective_parallel > 1:
        runner: Any = _run_burst_parallel
        runner_kwargs: dict[str, Any] = {**common_kwargs, "workers": effective_parallel}
    else:
        runner = _run_burst_serial
        runner_kwargs = common_kwargs

    if background:
        burst_id = str(uuid.uuid4())
        engagement_path = _eng_path(eng_dir)
        state.ensure_dir(engagement_path / "state" / "bursts")
        status_base: dict[str, Any] = {
            "schema_version": 1,
            "burst_id": burst_id,
            "phase": phase,
            "commands": list(cmds),
            "max_parallel": effective_parallel,
            "started_at": _burst_now(),
        }
        state.atomic_json(
            engagement_path / "state" / "bursts" / f"{burst_id}.json",
            {**status_base, "status": "running"},
        )
        thread = threading.Thread(
            target=_background_burst_job,
            kwargs={
                "engagement_path": engagement_path,
                "burst_id": burst_id,
                "status_base": status_base,
                "runner": runner,
                "runner_kwargs": runner_kwargs,
            },
            daemon=True,
            name=f"violin-burst-{burst_id[:8]}",
        )
        thread.start()
        return _json(
            "running",
            burst_id=burst_id,
            commands=list(cmds),
            max_parallel=effective_parallel,
        )

    status_name, payload = runner(**runner_kwargs)
    return _json(status_name, **payload)


@_serialize_errors
def handle_exec_burst(args: dict, **kwargs):
    """Authorize the complete bounded batch before executing any command."""
    deadline = _foreground_deadline()
    eng_dir = args.get("eng_dir", "")
    phase = args.get("phase", "")
    scope = args.get("scope", "")
    session_id = args.get("session_id", "")
    label = args.get("label", "")
    backend = args.get("backend", "auto")
    timeout_seconds = args.get("timeout_seconds", 180)
    cwd = args.get("cwd", "")
    continue_on_error = bool(args.get("continue_on_error", False))
    burst_evidence_outputs = list(args.get("evidence_outputs") or [])
    background = bool(args.get("background", False))
    try:
        max_parallel = int(args.get("max_parallel", 1))
    except (TypeError, ValueError):
        max_parallel = 1
    max_parallel = max(1, min(max_parallel, 16))
    burst_target = args.get("target", "") or ""

    cmds, request_error = _validate_burst_request(args, eng_dir=eng_dir)
    if request_error is not None:
        return request_error

    trusted_session = str(kwargs.get("session_id") or "").strip() or None
    caller_lane = sessions.lane_for_session(eng_dir, trusted_session or "")
    caller_is_child = _session_state.check_delegated_child(eng_dir, trusted_session or "")
    if caller_is_child and caller_lane == state.DEFAULT_LANE:
        return _json(
            "execution_failed",
            executed=0,
            error=(
                "delegated child callers with lane_id='default' are refused; "
                "a specific non-default lane is required"
            ),
        )
    caller_lane_phase = _resolve_caller_lane_phase(eng_dir, trusted_session, caller_lane)
    active_task = ptt.resolve_lane_task(_eng_path(eng_dir), caller_lane)
    active_task_id = active_task.id if active_task else ""

    preflight, required_slots, preflight_error = _preflight_burst_commands(
        cmds,
        eng_dir=eng_dir,
        phase=phase,
        scope=scope,
        session_id=session_id,
        target=args.get("target"),
        burst_target=burst_target,
        trusted_session=trusted_session,
        caller_lane=caller_lane,
    )
    if preflight_error is not None:
        return preflight_error

    reservation_id, effective_parallel, reserve_error = _reserve_burst_resources(
        eng_dir=eng_dir,
        phase=phase,
        required_slots=required_slots,
        command_count=len(preflight),
        max_parallel=max_parallel,
        burst_evidence_outputs=burst_evidence_outputs,
        caller_lane=caller_lane,
        preflight=preflight,
    )
    if reserve_error is not None:
        return reserve_error

    return _dispatch_burst(
        cmds=cmds,
        preflight=preflight,
        eng_dir=eng_dir,
        phase=phase,
        backend=backend,
        timeout_seconds=timeout_seconds,
        cwd=cwd,
        label=label,
        continue_on_error=continue_on_error,
        burst_evidence_outputs=burst_evidence_outputs,
        active_task_id=active_task_id,
        reservation_id=reservation_id,
        deadline=deadline,
        required_slots=required_slots,
        caller_lane=caller_lane,
        caller_lane_phase=caller_lane_phase,
        caller_is_child=caller_is_child,
        effective_parallel=effective_parallel,
        background=background,
    )
