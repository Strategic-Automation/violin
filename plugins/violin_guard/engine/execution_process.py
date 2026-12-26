"""Launch and track guarded command executions."""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import time
import uuid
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
    _commit_started_command,
    _finalize_execution,
    _start_background_monitor,
    _watch_process,
)
from .execution_support import (
    DEFAULT_READY_TIMEOUT,
    DEFAULT_STARTUP_WINDOW,
    DEFAULT_TIMEOUT,
    MAX_OUTPUT_BYTES,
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
            current = state.read_json(manifest_path)
            if current.get("cancel_requested"):
                _terminate_pid(proc.pid)
                return "cancelled", _reap_process(proc), ""
            stdout_file.flush()
            stderr_file.flush()
            if stdout_path.stat().st_size + stderr_path.stat().st_size > MAX_OUTPUT_BYTES:
                _terminate_pid(proc.pid)
                return "output_limited", _reap_process(proc), ""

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
            if ready_port is not None:
                return (
                    "failed",
                    exit_code,
                    (
                        f"TCP readiness timed out after {readiness_window:.1f}s "
                        f"waiting for {ready_host}:{ready_port}"
                    ),
                )
            return "running", 0, ""

        time.sleep(0.05)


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
    # Rewrite curl/wget HTTP probes to capture the response status line (add -i)
    # so saved evidence always carries a literal HTTP/1.x status line. Lives in
    # core.commands.http_proof; applied before the receipt is sealed and before the
    # process runs so both the manifest and the executed argv record the fix.
    requested_command = command
    command = normalize_http_proof_flags(command)
    with contextlib.suppress(ValueError):
        # Canonicalize aliases like "vuln-research" -> "VULN_RESEARCH" before sealing.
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
    # Reserve an engagement-wide target slot before any process is spawned. A
    # SlotLimitError propagates untouched (no manifest written, no subprocess,
    # no sync credit consumed) so the caller can surface a clean limit status.
    slot_limit = execution_concurrency.read_max_concurrent_target_execs(engagement)
    execution_concurrency.acquire_slot(
        engagement,
        execution_id=execution_id,
        target=target or command,
        lane_id=lane_id,
        limit=slot_limit,
    )
    try:
        started_at = _utc_now()
        stem = f"{started_at[:19].replace(':', '')}-{execution_id[:8]}-{_label(label)}"
        evidence_dir = engagement / "evidence" / "executions"
        stdout_path = evidence_dir / f"{stem}.stdout.txt"
        stderr_path = evidence_dir / f"{stem}.stderr.txt"
        manifest_path = evidence_dir / f"{stem}.json"
        rel_manifest = manifest_path.relative_to(engagement).as_posix()
        rel_stdout = stdout_path.relative_to(engagement).as_posix()
        rel_stderr = stderr_path.relative_to(engagement).as_posix()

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
                "manifest": rel_manifest,
                "stdout": rel_stdout,
                "stderr": rel_stderr,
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
    except BaseException:
        execution_concurrency.release_slot(engagement, execution_id)
        raise

    timed_out = False
    output_limited = False
    cancelled = False
    proc: subprocess.Popen | None = None
    failure_status = ""
    readiness_error = ""
    accounting: tuple[int, bool, int, bool] | None = None
    accounting_error = ""

    try:
        with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
            popen_kwargs: dict[str, Any] = {
                "cwd": str(workdir),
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
                command, resolution.resolved, workdir, engagement, resolution.container, argv=argv
            )
            proc = subprocess.Popen(process_argv, **popen_kwargs)

            created = _process_create_time(psutil.Process(proc.pid))
            if created is None:
                _terminate_process(proc)
                raise RuntimeError("could not record process creation time")
            execution_concurrency.attach_slot_process(
                engagement,
                execution_id=execution_id,
                pid=proc.pid,
                pid_create_time=created,
            )
            deadline_at = datetime.now(UTC) + timedelta(seconds=timeout)
            record.update(
                status="starting" if await_readiness else "running",
                pid=proc.pid,
                pid_create_time=created,
                deadline_at=deadline_at.isoformat().replace("+00:00", "Z"),
            )
            with state.lock_file(manifest_path):
                current = state.read_json(manifest_path)
                if current.get("cancel_requested"):
                    record["cancel_requested"] = True
                    record["cancel_requested_at"] = current.get("cancel_requested_at")
                state.atomic_json(manifest_path, record)
            accounting = _commit_started_command(
                engagement,
                command,
                phase,
                ptt_task_id,
                execution_id,
                sync_reservation,
                lane_id=lane_id,
            )

            deadline = time.monotonic() + timeout
            if background:
                if not await_readiness:
                    return _start_background_monitor(
                        proc,
                        record=record,
                        engagement=engagement,
                        manifest_path=manifest_path,
                        stdout_path=stdout_path,
                        stderr_path=stderr_path,
                        timeout=timeout,
                        deadline=deadline,
                        execution_id=execution_id,
                        accounting=accounting,
                        output_locks=output_locks,
                        finalize_on_error=False,
                    )
                readiness_status, exit_code, readiness_error = _await_background_readiness(
                    proc,
                    manifest_path=manifest_path,
                    stdout_path=stdout_path,
                    stderr_path=stderr_path,
                    stdout_file=stdout_file,
                    stderr_file=stderr_file,
                    overall_deadline=deadline,
                    startup_window_seconds=startup_window,
                    ready_port=port,
                    ready_host=host,
                    ready_timeout_seconds=ready_timeout,
                )
                if readiness_status in {"ready", "running"}:
                    stdout_file.flush()
                    stderr_file.flush()
                    with state.lock_file(manifest_path):
                        current = state.read_json(manifest_path)
                        if current.get("cancel_requested"):
                            cancelled = True
                            _terminate_pid(proc.pid)
                            exit_code = _reap_process(proc)
                        else:
                            record["status"] = readiness_status
                            if readiness_status == "ready":
                                record["ready_host"] = host
                                record["ready_port"] = port
                                record["ready_at"] = _utc_now()
                            state.atomic_json(manifest_path, record)
                            return _start_background_monitor(
                                proc,
                                record=record,
                                engagement=engagement,
                                manifest_path=manifest_path,
                                stdout_path=stdout_path,
                                stderr_path=stderr_path,
                                timeout=timeout,
                                deadline=deadline,
                                execution_id=execution_id,
                                accounting=accounting,
                                output_locks=output_locks,
                                stdout_preview=_preview(stdout_path),
                                stderr_preview=_preview(stderr_path),
                                finalize_on_error=False,
                            )
                else:
                    timed_out = readiness_status == "timed_out"
                    cancelled = readiness_status == "cancelled"
                    output_limited = readiness_status == "output_limited"
                    if readiness_status in {"failed", "completed"}:
                        failure_status = readiness_status
            else:
                watch_status, exit_code = _watch_process(
                    proc,
                    manifest_path=manifest_path,
                    stdout_path=stdout_path,
                    stderr_path=stderr_path,
                    deadline=deadline,
                    poll_interval=0.05,
                    manifest_interval=1.0,
                    stdout_file=stdout_file,
                    stderr_file=stderr_file,
                    terminate_fn=lambda target: _terminate_pid(target.pid),
                )
                cancelled = watch_status == "cancelled"
                timed_out = watch_status == "timed_out"
                output_limited = watch_status == "output_limited"
    except Exception as exc:
        exit_code = -1
        failure_status = "failed_to_start" if proc is None else "failed_to_track"
        if proc is not None:
            with contextlib.suppress(OSError):
                _terminate_process(proc)
        with stderr_path.open("a", encoding="utf-8") as stderr_append:
            stderr_append.write(f"executor error: {exc}\n")

    if proc is not None and accounting is None:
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
    try:
        receipt = _finalize_execution(
            engagement=engagement,
            manifest_path=manifest_path,
            exit_code=exit_code,
            status_name=failure_status
            or (
                "cancelled"
                if cancelled
                else "timed_out"
                if timed_out
                else "output_limited"
                if output_limited
                else "completed"
            ),
            timed_out=timed_out,
            cancelled=cancelled,
            output_limited=output_limited,
            accounting_error=accounting_error,
            readiness_error=readiness_error,
        )
    except Exception as exc:
        receipt = {**record, "status": "failed_to_finalize", "finalization_error": str(exc)}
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
            "executed": proc is not None,
            "stdout_preview": _preview(stdout_path),
            "stderr_preview": _preview(stderr_path),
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
