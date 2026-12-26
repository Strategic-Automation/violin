"""Launch and track guarded command executions."""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil

from ..core.commands.http_proof import normalize_http_proof_flags
from ..core.engagement import state
from ..core.engagement.phases import normalize_phase
from ..engine.runtime_backend import resolve_backend
from . import execution_concurrency
from .execution_lifecycle import (
    _check_runtime_limits,
    _commit_started_command,
    _finalize_execution,
    _start_background_monitor,
    _watch_process,
)
from .execution_support import (
    DEFAULT_READY_TIMEOUT,
    DEFAULT_STARTUP_WINDOW,
    DEFAULT_TIMEOUT,
    SCHEMA_VERSION,
    TCP_PROBE_TIMEOUT,
    _attach_unproduced_diagnostics,
    _command_argv,
    _evidence_snapshot,
    _EvidenceOutputLocks,
    _label,
    _preview,
    _process_create_time,
    _ready_host,
    _ready_port,
    _ready_timeout,
    _resolve_cwd,
    _resolve_engagement,
    _startup_window,
    _terminate_pid,
    _terminate_process,
    _timeout,
    _utc_now,
    _validate_evidence_outputs,
)


@dataclass
class _ExecutionContext:
    engagement: Path
    command: str
    requested_command: str
    phase: str
    workdir: Path
    resolution: Any
    execution_id: str
    timeout: int
    background: bool
    startup_window: float
    port: int | None
    host: str
    ready_timeout: float
    await_readiness: bool
    ptt_task_id: str
    lane_id: str
    sync_reservation: str | None
    argv: list[str] | None
    manifest_path: Path
    stdout_path: Path
    stderr_path: Path
    record: dict[str, Any]
    output_locks: _EvidenceOutputLocks
    proc: subprocess.Popen | None = None


@dataclass
class _RunOutcome:
    exit_code: int
    timed_out: bool = False
    output_limited: bool = False
    cancelled: bool = False
    failure_status: str = ""
    readiness_error: str = ""


def _probe_local_tcp(host: str, port: int, *, timeout: float = TCP_PROBE_TIMEOUT) -> bool:
    """Attempt a bounded local TCP connection to verify service readiness."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _reap_process(proc: subprocess.Popen) -> int:
    """Wait briefly for an already-terminated process, escalating if needed."""
    try:
        return proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        _terminate_pid(proc.pid)
        return proc.wait(timeout=5)


def _await_background_readiness(
    proc: subprocess.Popen,
    *,
    manifest_path: Path,
    stdout_path: Path,
    stderr_path: Path,
    stdout_file: Any,
    stderr_file: Any,
    overall_deadline: float,
    startup_window_seconds: float,
    ready_port: int | None,
    ready_host: str,
    ready_timeout_seconds: float,
) -> tuple[str, int, str]:
    """Poll early exit and optional local TCP readiness within a bounded window."""
    start = time.monotonic()
    startup_deadline = start + startup_window_seconds
    readiness_window = max(
        startup_window_seconds,
        ready_timeout_seconds if ready_port is not None else 0.0,
    )
    readiness_deadline = min(start + readiness_window, overall_deadline)
    last_manifest_read = -1.0

    while True:
        early_exit = proc.poll()
        if early_exit is not None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                early_exit = proc.wait(timeout=1)
            if ready_port is not None or early_exit != 0:
                detail = (
                    f"background process exited early (exit_code={early_exit}) "
                    f"before {ready_host}:{ready_port} became ready"
                    if ready_port is not None
                    else f"background process exited during startup window (exit_code={early_exit})"
                )
                return "failed", early_exit, detail
            return "completed", early_exit, ""

        now = time.monotonic()
        if now - last_manifest_read >= 0.2:
            last_manifest_read = now
            limit_hit = _check_runtime_limits(
                manifest_path,
                stdout_path,
                stderr_path,
                overall_deadline,
                stdout_file=stdout_file,
                stderr_file=stderr_file,
            )
            if limit_hit is not None:
                _terminate_pid(proc.pid)
                return limit_hit, _reap_process(proc), ""

        if now >= overall_deadline:
            _terminate_pid(proc.pid)
            return "timed_out", _reap_process(proc), ""

        if ready_port is not None:
            port_ready = _probe_local_tcp(ready_host, ready_port, timeout=TCP_PROBE_TIMEOUT)
            if proc.poll() is not None:
                continue
            now = time.monotonic()
            if port_ready and now >= startup_deadline:
                return "ready", 0, ""
        elif now >= startup_deadline:
            return "running", 0, ""

        if now >= readiness_deadline:
            _terminate_pid(proc.pid)
            exit_code = _reap_process(proc)
            return (
                "failed",
                exit_code,
                (
                    f"TCP readiness timed out after {readiness_window:.1f}s "
                    f"waiting for {ready_host}:{ready_port}"
                ),
            )

        time.sleep(0.05)


def _prepare_execution_record(
    *,
    engagement: Path,
    command: str,
    requested_command: str,
    phase: str,
    workdir: Path,
    resolution: Any,
    execution_id: str,
    label: str,
    timeout: int,
    background: bool,
    startup_window: float,
    port: int | None,
    host: str,
    ready_timeout: float,
    await_readiness: bool,
    ptt_task_id: str,
    lane_id: str,
    sync_reservation: str | None,
    argv: list[str] | None,
    declared_outputs: list[str],
    output_locks: _EvidenceOutputLocks,
) -> _ExecutionContext:
    started_at = _utc_now()
    stem = f"{started_at[:19].replace(':', '')}-{execution_id[:8]}-{_label(label)}"
    evidence_dir = engagement / "evidence" / "executions"
    stdout_path = evidence_dir / f"{stem}.stdout.txt"
    stderr_path = evidence_dir / f"{stem}.stderr.txt"
    manifest_path = evidence_dir / f"{stem}.json"
    state.ensure_dir(evidence_dir)

    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "execution_id": execution_id,
        "status": "starting",
        "backend": resolution.resolved,
        "runtime": resolution.to_dict(),
        "command": command,
        "phase": phase,
        "cwd": str(workdir),
        "started_at": started_at,
        "intent_at": started_at,
        "ptt_task_id": ptt_task_id,
        "lane_id": lane_id,
        "sync_reservation": sync_reservation,
        "pid": None,
        "background": background,
        "timeout_seconds": timeout,
        "evidence_paths": {
            "manifest": manifest_path.relative_to(engagement).as_posix(),
            "stdout": stdout_path.relative_to(engagement).as_posix(),
            "stderr": stderr_path.relative_to(engagement).as_posix(),
        },
        "requested_evidence_outputs": list(declared_outputs),
        "declared_evidence_outputs": list(declared_outputs),
        "declared_outputs_before": _evidence_snapshot(engagement, declared_outputs),
    }
    if background and startup_window > 0:
        record["startup_window_seconds"] = startup_window
    if background and port is not None:
        record["ready_host"] = host
        record["ready_port"] = port
        record["ready_timeout_seconds"] = ready_timeout
    if command != requested_command:
        # The probe was rewritten to capture its status line. Keep the command the
        # caller asked for so the receipt explains the flag that was injected.
        record["requested_command"] = requested_command
        record["command_note"] = "status capture injected for HTTP proof"
    state.atomic_json(manifest_path, record)

    return _ExecutionContext(
        engagement=engagement,
        command=command,
        requested_command=requested_command,
        phase=phase,
        workdir=workdir,
        resolution=resolution,
        execution_id=execution_id,
        timeout=timeout,
        background=background,
        startup_window=startup_window,
        port=port,
        host=host,
        ready_timeout=ready_timeout,
        await_readiness=await_readiness,
        ptt_task_id=ptt_task_id,
        lane_id=lane_id,
        sync_reservation=sync_reservation,
        argv=argv,
        manifest_path=manifest_path,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        record=record,
        output_locks=output_locks,
    )


def _launch_process(ctx: _ExecutionContext, stdout_file: Any, stderr_file: Any) -> subprocess.Popen:
    popen_kwargs: dict[str, Any] = {
        "cwd": str(ctx.workdir),
        "stdout": stdout_file,
        "stderr": stderr_file,
        "stdin": subprocess.DEVNULL,
        "shell": False,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    process_argv = _command_argv(
        ctx.command,
        ctx.resolution.resolved,
        ctx.workdir,
        ctx.engagement,
        ctx.resolution.container,
        argv=ctx.argv,
    )
    proc = subprocess.Popen(process_argv, **popen_kwargs)
    ctx.proc = proc
    created = _process_create_time(psutil.Process(proc.pid))
    if created is None:
        _terminate_process(proc)
        raise RuntimeError("could not record process creation time")
    execution_concurrency.attach_slot_process(
        ctx.engagement,
        execution_id=ctx.execution_id,
        pid=proc.pid,
        pid_create_time=created,
    )
    deadline_at = datetime.now(UTC) + timedelta(seconds=ctx.timeout)
    ctx.record.update(
        status="starting" if ctx.await_readiness else "running",
        pid=proc.pid,
        pid_create_time=created,
        deadline_at=deadline_at.isoformat().replace("+00:00", "Z"),
    )
    with state.lock_file(ctx.manifest_path):
        current = state.read_json(ctx.manifest_path)
        if current.get("cancel_requested"):
            ctx.record["cancel_requested"] = True
            ctx.record["cancel_requested_at"] = current.get("cancel_requested_at")
        state.atomic_json(ctx.manifest_path, ctx.record)
    return proc


def _run_prepared_execution(
    ctx: _ExecutionContext,
    proc: subprocess.Popen,
    stdout_file: Any,
    stderr_file: Any,
    accounting: tuple[int, bool, int, bool],
) -> _RunOutcome | dict[str, Any]:
    deadline = time.monotonic() + ctx.timeout

    def _start_monitor(*, with_previews: bool) -> dict[str, Any]:
        return _start_background_monitor(
            proc,
            record=ctx.record,
            engagement=ctx.engagement,
            manifest_path=ctx.manifest_path,
            stdout_path=ctx.stdout_path,
            stderr_path=ctx.stderr_path,
            timeout=ctx.timeout,
            deadline=deadline,
            execution_id=ctx.execution_id,
            accounting=accounting,
            output_locks=ctx.output_locks,
            stdout_preview=_preview(ctx.stdout_path) if with_previews else "",
            stderr_preview=_preview(ctx.stderr_path) if with_previews else "",
            finalize_on_error=False,
        )

    if ctx.background:
        if not ctx.await_readiness:
            return _start_monitor(with_previews=False)
        readiness_status, exit_code, readiness_error = _await_background_readiness(
            proc,
            manifest_path=ctx.manifest_path,
            stdout_path=ctx.stdout_path,
            stderr_path=ctx.stderr_path,
            stdout_file=stdout_file,
            stderr_file=stderr_file,
            overall_deadline=deadline,
            startup_window_seconds=ctx.startup_window,
            ready_port=ctx.port,
            ready_host=ctx.host,
            ready_timeout_seconds=ctx.ready_timeout,
        )
        if readiness_status in {"ready", "running"}:
            stdout_file.flush()
            stderr_file.flush()
            cancelled_now = False
            with state.lock_file(ctx.manifest_path):
                current = state.read_json(ctx.manifest_path)
                if current.get("cancel_requested"):
                    cancelled_now = True
                else:
                    ctx.record["status"] = readiness_status
                    if readiness_status == "ready":
                        ctx.record["ready_host"] = ctx.host
                        ctx.record["ready_port"] = ctx.port
                        ctx.record["ready_at"] = _utc_now()
                    state.atomic_json(ctx.manifest_path, ctx.record)
            if cancelled_now:
                _terminate_pid(proc.pid)
                return _RunOutcome(exit_code=_reap_process(proc), cancelled=True)
            return _start_monitor(with_previews=True)
        return _RunOutcome(
            exit_code=exit_code,
            timed_out=readiness_status == "timed_out",
            cancelled=readiness_status == "cancelled",
            output_limited=readiness_status == "output_limited",
            failure_status=readiness_status if readiness_status in {"failed", "completed"} else "",
            readiness_error=readiness_error,
        )

    watch_status, exit_code = _watch_process(
        proc,
        manifest_path=ctx.manifest_path,
        stdout_path=ctx.stdout_path,
        stderr_path=ctx.stderr_path,
        deadline=deadline,
        poll_interval=0.05,
        manifest_interval=1.0,
        stdout_file=stdout_file,
        stderr_file=stderr_file,
        terminate_fn=lambda target: _terminate_pid(target.pid),
    )
    return _RunOutcome(
        exit_code=exit_code,
        cancelled=watch_status == "cancelled",
        timed_out=watch_status == "timed_out",
        output_limited=watch_status == "output_limited",
    )


def _execute(
    command: str,
    *,
    phase: str,
    backend: str = "auto",
    timeout_seconds: Any = DEFAULT_TIMEOUT,
    cwd: str = "",
    label: str = "",
    docker_container: str | None = None,
    ptt_task_id: str = "",
    argv: list[str] | None = None,
    background: bool = False,
    startup_window_seconds: Any = DEFAULT_STARTUP_WINDOW,
    ready_port: Any = None,
    ready_host: Any = "127.0.0.1",
    ready_timeout_seconds: Any = DEFAULT_READY_TIMEOUT,
    sync_reservation: str | None = None,
    target: str = "",
    lane_id: str = "default",
    resolved_engagement: Path,
    declared_outputs: list[str],
    output_locks: _EvidenceOutputLocks,
) -> dict[str, Any]:
    """Execute one already-authorized command and persist its complete receipt."""
    requested_command = command
    command = normalize_http_proof_flags(command)
    with contextlib.suppress(ValueError):
        phase = normalize_phase(phase).value
    engagement = resolved_engagement
    workdir = _resolve_cwd(engagement, cwd)
    timeout = _timeout(timeout_seconds)
    startup_window = _startup_window(startup_window_seconds)
    port = _ready_port(ready_port)
    host = _ready_host(ready_host)
    ready_timeout = _ready_timeout(ready_timeout_seconds)
    await_readiness = background and (startup_window > 0 or port is not None)
    resolution = resolve_backend(backend, engagement, container=docker_container)
    execution_id = str(uuid.uuid4())
    slot_limit = execution_concurrency.read_max_concurrent_target_execs(engagement)

    with execution_concurrency.slot_guard(
        engagement,
        execution_id=execution_id,
        target=target or command,
        lane_id=lane_id,
        limit=slot_limit,
    ) as lease:
        ctx = _prepare_execution_record(
            engagement=engagement,
            command=command,
            requested_command=requested_command,
            phase=phase,
            workdir=workdir,
            resolution=resolution,
            execution_id=execution_id,
            label=label,
            timeout=timeout,
            background=background,
            startup_window=startup_window,
            port=port,
            host=host,
            ready_timeout=ready_timeout,
            await_readiness=await_readiness,
            ptt_task_id=ptt_task_id,
            lane_id=lane_id,
            sync_reservation=sync_reservation,
            argv=argv,
            declared_outputs=declared_outputs,
            output_locks=output_locks,
        )

        outcome = _RunOutcome(exit_code=-1)
        accounting: tuple[int, bool, int, bool] | None = None
        accounting_error = ""

        try:
            with (
                ctx.stdout_path.open("wb") as stdout_file,
                ctx.stderr_path.open("wb") as stderr_file,
            ):
                proc = _launch_process(ctx, stdout_file, stderr_file)
                accounting = _commit_started_command(
                    engagement,
                    command,
                    phase,
                    ptt_task_id,
                    execution_id,
                    sync_reservation,
                    lane_id=lane_id,
                )
                result = _run_prepared_execution(ctx, proc, stdout_file, stderr_file, accounting)
                if isinstance(result, dict):
                    # Detach only after monitor.start() succeeded so failure exits release the slot.
                    lease.detach()
                    return result
                outcome = result
        except Exception as exc:
            outcome = _RunOutcome(
                exit_code=-1,
                failure_status="failed_to_start" if ctx.proc is None else "failed_to_track",
            )
            if ctx.proc is not None:
                with contextlib.suppress(OSError):
                    _terminate_process(ctx.proc)
            with ctx.stderr_path.open("a", encoding="utf-8") as stderr_append:
                stderr_append.write(f"executor error: {exc}\n")

        if ctx.proc is not None and accounting is None:
            try:
                accounting = _commit_started_command(
                    engagement,
                    command,
                    phase,
                    ptt_task_id,
                    execution_id,
                    sync_reservation,
                    lane_id=lane_id,
                )
            except Exception as exc:
                accounting_error = str(exc)
        status_name = outcome.failure_status or (
            "cancelled"
            if outcome.cancelled
            else "timed_out"
            if outcome.timed_out
            else "output_limited"
            if outcome.output_limited
            else "completed"
        )
        try:
            receipt = _finalize_execution(
                engagement=engagement,
                manifest_path=ctx.manifest_path,
                exit_code=outcome.exit_code,
                status_name=status_name,
                timed_out=outcome.timed_out,
                cancelled=outcome.cancelled,
                output_limited=outcome.output_limited,
                accounting_error=accounting_error,
                readiness_error=outcome.readiness_error,
            )
        except Exception as exc:
            receipt = {**ctx.record, "status": "failed_to_finalize", "finalization_error": str(exc)}
            if accounting_error:
                receipt.update(accounting_pending=True, accounting_error=accounting_error)
        output_locks.release()
        remaining, consumed = (
            (accounting[0], accounting[1])
            if accounting is not None
            else (
                0
                if accounting_error
                else state.sync_credit_remaining(str(engagement), phase, lane_id=lane_id),
                False,
            )
        )

        return _attach_unproduced_diagnostics(
            {
                **receipt,
                "executed": ctx.proc is not None,
                "stdout_preview": _preview(ctx.stdout_path),
                "stderr_preview": _preview(ctx.stderr_path),
                "sync_required": remaining <= 0,
                "sync_credit_remaining": remaining,
                "sync_reservation_consumed": consumed,
                "sync_reservation_released": False,
            }
        )


def execute(
    command: str,
    *,
    eng_dir: str,
    phase: str,
    backend: str = "auto",
    timeout_seconds: Any = DEFAULT_TIMEOUT,
    cwd: str = "",
    label: str = "",
    docker_container: str | None = None,
    ptt_task_id: str = "",
    argv: list[str] | None = None,
    evidence_outputs: list[str] | None = None,
    background: bool = False,
    startup_window_seconds: Any = DEFAULT_STARTUP_WINDOW,
    ready_port: Any = None,
    ready_host: Any = "127.0.0.1",
    ready_timeout_seconds: Any = DEFAULT_READY_TIMEOUT,
    sync_reservation: str | None = None,
    target: str = "",
    lane_id: str = "default",
) -> dict[str, Any]:
    """Execute with exclusive ownership of each declared output until finalization."""
    engagement = _resolve_engagement(eng_dir)
    declared_outputs = _validate_evidence_outputs(engagement, evidence_outputs)
    for rel in declared_outputs:
        (engagement / rel).parent.mkdir(parents=True, exist_ok=True)
    output_locks = _EvidenceOutputLocks(engagement, declared_outputs)
    try:
        return _execute(
            command,
            phase=phase,
            backend=backend,
            timeout_seconds=timeout_seconds,
            cwd=cwd,
            label=label,
            docker_container=docker_container,
            ptt_task_id=ptt_task_id,
            argv=argv,
            background=background,
            startup_window_seconds=startup_window_seconds,
            ready_port=ready_port,
            ready_host=ready_host,
            ready_timeout_seconds=ready_timeout_seconds,
            sync_reservation=sync_reservation,
            target=target,
            lane_id=lane_id,
            resolved_engagement=engagement,
            declared_outputs=declared_outputs,
            output_locks=output_locks,
        )
    finally:
        if not output_locks.transferred:
            output_locks.release()
