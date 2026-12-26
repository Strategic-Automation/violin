"""Receipt finalization and execution lifecycle operations."""

from __future__ import annotations

import contextlib
import logging
import re
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ..core.engagement import state
from ..core.evidence.history import append_history
from ..core.evidence.receipt_integrity import (
    DIGESTS_FIELD,
    PUBLIC_SIGNATURE_FIELD,
    SIGNATURE_FIELD,
    complete_execution_accounting,
    seal_execution_receipt,
    verify_runtime_receipt,
)
from . import execution_concurrency
from .execution_support import (
    ACTIVE_BACKGROUND_STATES,
    MAX_OUTPUT_BYTES,
    _attach_unproduced_diagnostics,
    _deadline_expired,
    _EvidenceOutputLocks,
    _find_execution_manifest,
    _matching_process,
    _produced_outputs,
    _resolve_engagement,
    _terminate_process,
    _terminate_tracked_process,
    _utc_now,
)

_LOGGER = logging.getLogger(__name__)


def _safe_exit_code(terminal: dict[str, Any]) -> int:
    """Return a terminal record's exit code, tolerating a missing/``null`` value.

    A finalizing manifest may carry ``terminal.exit_code: null`` (or a non-numeric
    string) when a monitor wrote a partial intent. ``int(None)`` raises
    ``TypeError`` and would crash the status path; default to ``-1`` instead.
    """
    value = terminal.get("exit_code")
    if value is None:
        return -1
    try:
        return int(value)
    except (TypeError, ValueError):
        return -1


def _finalize_execution(
    *,
    engagement: Path,
    manifest_path: Path,
    exit_code: int,
    status_name: str,
    timed_out: bool = False,
    cancelled: bool = False,
    output_limited: bool = False,
    accounting_error: str = "",
    readiness_error: str = "",
) -> dict[str, Any]:
    """Persist a terminal intent, then idempotently publish history and receipt.

    The intent makes the chosen outcome recoverable if the process exits after
    history is appended but before its signed receipt is atomically replaced.
    Every finalizer narrows the receipt's evidence identity the same way, so a
    command that runs in the background or is reconciled from ``status()`` seals
    exactly what its own command wrote — never a batch-mate's output.
    """
    execution_id_for_release = ""
    try:
        with state.lock_file(manifest_path):
            record = state.read_json(manifest_path)
            execution_id_for_release = str(record.get("execution_id") or "")
            if record.get("history_recorded"):
                return _attach_unproduced_diagnostics(record)
            if record.get("receipt_kind") == "execution" or any(
                field in record
                for field in (SIGNATURE_FIELD, PUBLIC_SIGNATURE_FIELD, DIGESTS_FIELD)
            ):
                verify_runtime_receipt(record, engagement)
            if accounting_error:
                record["accounting_pending"] = True
                record["accounting_error"] = accounting_error
            terminal = record.get("terminal")
            if not isinstance(terminal, dict):
                if record.get("cancel_requested"):
                    status_name = "cancelled"
                    cancelled = True
                terminal = {
                    "status": status_name,
                    "completed_at": _utc_now(),
                    "exit_code": exit_code,
                    "timed_out": timed_out or status_name == "timed_out",
                    "cancelled": cancelled or status_name == "cancelled",
                    "output_limited": output_limited or status_name == "output_limited",
                }
                record["terminal"] = terminal
                record["status"] = "finalizing"
                if readiness_error:
                    record["readiness_error"] = readiness_error
                state.atomic_json(manifest_path, record)

            stderr_rel = record.get("evidence_paths", {}).get("stderr")
            if stderr_rel:
                stderr_p = engagement / stderr_rel
                if stderr_p.exists() and stderr_p.stat().st_size == 0:
                    with contextlib.suppress(OSError):
                        stderr_p.unlink()
                    record.setdefault("evidence_paths", {})["stderr"] = None
            record["declared_evidence_outputs"] = _produced_outputs(engagement, record)
            empty_outputs = [
                rel
                for rel in record["declared_evidence_outputs"]
                if (engagement / rel).is_file() and (engagement / rel).stat().st_size == 0
            ]
            if empty_outputs:
                record["empty_evidence_outputs"] = empty_outputs
            record["terminal"] = terminal
            state.atomic_json(manifest_path, record)
            command = str(record.get("command") or "")
            phase = str(record.get("phase") or "")
            execution_id = str(record.get("execution_id") or "")

        # The durable terminal intent and manifest lock are released before taking
        # the history lock. Retries find the same intent and history append is keyed
        # by execution_id, so two finalizers cannot create duplicate entries.
        append_history(
            engagement,
            command,
            phase,
            _safe_exit_code(terminal),
            str(record.get("evidence_paths", {}).get("manifest") or ""),
            status=str(terminal["status"]),
            execution_id=execution_id,
        )

        with state.lock_file(manifest_path):
            record = state.read_json(manifest_path)
            if record.get("history_recorded"):
                return _attach_unproduced_diagnostics(record)
            terminal = record.get("terminal")
            if not isinstance(terminal, dict):
                raise RuntimeError("execution terminal intent disappeared during finalization")
            receipt = {key: value for key, value in record.items() if key != "terminal"}
            receipt.update(terminal)
            receipt["exit_code"] = _safe_exit_code(terminal)
            receipt["receipt_kind"] = "execution"
            receipt["history_recorded"] = True
            receipt = seal_execution_receipt(receipt, engagement)
            state.atomic_json(manifest_path, receipt)
            return receipt
    finally:
        # Release the target slot after sealing (or on early return/failure) so
        # concurrent callers cannot observe a freed slot before terminal durability.
        if execution_id_for_release:
            try:
                execution_concurrency.release_slot(engagement, execution_id_for_release)
            except Exception:
                _LOGGER.warning(
                    "failed to release concurrency slot %s for %s",
                    execution_id_for_release,
                    manifest_path,
                    exc_info=True,
                )


def _check_runtime_limits(
    manifest_path: Path,
    stdout_path: Path,
    stderr_path: Path,
    deadline: float,
    *,
    stdout_file: Any = None,
    stderr_file: Any = None,
) -> str | None:
    """Return ``timed_out``, ``cancelled``, ``output_limited``, or ``None``."""
    if time.monotonic() >= deadline:
        return "timed_out"
    try:
        current = state.read_json(manifest_path)
    except (OSError, ValueError) as exc:
        _LOGGER.warning("transient manifest read error during watch: %s", exc)
        current = {}
    if current.get("cancel_requested"):
        return "cancelled"
    with contextlib.suppress(OSError):
        if stdout_file is not None:
            stdout_file.flush()
        if stderr_file is not None:
            stderr_file.flush()
        if stdout_path.stat().st_size + stderr_path.stat().st_size > MAX_OUTPUT_BYTES:
            return "output_limited"
    return None


def _watch_process(
    proc: subprocess.Popen,
    *,
    manifest_path: Path,
    stdout_path: Path,
    stderr_path: Path,
    deadline: float,
    poll_interval: float = 0.05,
    manifest_interval: float = 0.5,
    stdout_file: Any = None,
    stderr_file: Any = None,
    terminate_fn: Any = None,
) -> tuple[str, int]:
    """Wait for ``proc`` enforcing deadline every tick and debouncing disk polling."""
    terminator = terminate_fn or _terminate_process
    status_name = "completed"
    last_manifest_read = -1.0
    while proc.poll() is None:
        now = time.monotonic()
        if now >= deadline:
            status_name = "timed_out"
            terminator(proc)
            break
        if last_manifest_read < 0 or now - last_manifest_read >= manifest_interval:
            last_manifest_read = now
            limit_hit = _check_runtime_limits(
                manifest_path,
                stdout_path,
                stderr_path,
                deadline,
                stdout_file=stdout_file,
                stderr_file=stderr_file,
            )
            if limit_hit is not None:
                status_name = limit_hit
                terminator(proc)
                break
        time.sleep(poll_interval)
    try:
        exit_code = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        terminator(proc)
        exit_code = proc.wait(timeout=5)
    return status_name, exit_code


def _monitor_background(
    proc: subprocess.Popen,
    *,
    engagement: Path,
    manifest_path: Path,
    stdout_path: Path,
    stderr_path: Path,
    timeout: int | None = None,
    deadline: float | None = None,
    output_locks: _EvidenceOutputLocks,
) -> None:
    try:
        effective_deadline = (
            deadline if deadline is not None else time.monotonic() + int(timeout or 0)
        )
        status_name, exit_code = _watch_process(
            proc,
            manifest_path=manifest_path,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            deadline=effective_deadline,
            poll_interval=0.1,
            manifest_interval=0.5,
        )
        if status_name == "completed" and exit_code != 0:
            status_name = "completed_with_error"
        _finalize_execution(
            engagement=engagement,
            manifest_path=manifest_path,
            exit_code=exit_code,
            status_name=status_name,
            timed_out=status_name == "timed_out",
            cancelled=status_name == "cancelled",
            output_limited=status_name == "output_limited",
        )
    except Exception as exc:
        _LOGGER.exception("background monitor failed for %s: %s", manifest_path, exc)
        try:
            _terminate_process(proc)
        except OSError as term_exc:
            _LOGGER.warning("failed terminating orphaned background process: %s", term_exc)
        try:
            _finalize_execution(
                engagement=engagement,
                manifest_path=manifest_path,
                exit_code=-1,
                status_name="failed_to_track",
            )
        except Exception:
            _LOGGER.exception("failed finalizing errored background monitor %s", manifest_path)
    finally:
        output_locks.release()


def _commit_started_command(
    engagement: Path,
    command: str,
    phase: str,
    ptt_task_id: str,
    execution_id: str,
    sync_reservation: str | None = None,
    lane_id: str = state.DEFAULT_LANE,
) -> tuple[int, bool, int, bool]:
    resolved_lane = str(lane_id or state.DEFAULT_LANE).strip() or state.DEFAULT_LANE
    if state.is_local_bookkeeping_command(command):
        return (
            state.sync_credit_remaining(str(engagement), phase, lane_id=resolved_lane),
            False,
            state.read_counts(str(engagement))["commands"],
            False,
        )
    return state.commit_execution_start(
        str(engagement),
        command,
        phase,
        ptt_task_id,
        execution_id,
        sync_reservation,
        lane_id=resolved_lane,
    )


def _start_background_monitor(
    proc: subprocess.Popen,
    *,
    record: dict[str, Any],
    engagement: Path,
    manifest_path: Path,
    stdout_path: Path,
    stderr_path: Path,
    timeout: int,
    execution_id: str,
    accounting: tuple[int, bool, int, bool],
    output_locks: _EvidenceOutputLocks,
    stdout_preview: str = "",
    stderr_preview: str = "",
    deadline: float | None = None,
    finalize_on_error: bool = True,
) -> dict[str, Any]:
    remaining, consumed, _, _ = accounting
    monitor = threading.Thread(
        target=_monitor_background,
        kwargs={
            "proc": proc,
            "engagement": engagement,
            "manifest_path": manifest_path,
            "stdout_path": stdout_path,
            "stderr_path": stderr_path,
            "timeout": timeout,
            "deadline": deadline,
            "output_locks": output_locks,
        },
        daemon=True,
        name=f"violin-exec-{execution_id[:8]}",
    )
    try:
        monitor.start()
    except Exception:
        # Terminate the untracked subprocess. Direct callers default to finalizing
        # here; ``execution_process._execute`` passes ``finalize_on_error=False``
        # so it can append executor error diagnostics to stderr and seal ONCE.
        try:
            _terminate_process(proc)
        except OSError as exc:
            _LOGGER.warning("failed terminating process after monitor.start error: %s", exc)
        if finalize_on_error:
            try:
                _finalize_execution(
                    engagement=engagement,
                    manifest_path=manifest_path,
                    exit_code=-1,
                    status_name="failed_to_track",
                )
            except Exception:
                _LOGGER.exception(
                    "failed finalizing manifest %s after monitor.start error", manifest_path
                )
        raise
    output_locks.transfer()
    return {
        **record,
        "executed": True,
        "stdout_preview": stdout_preview,
        "stderr_preview": stderr_preview,
        "sync_required": remaining <= 0,
        "sync_credit_remaining": remaining,
        "sync_reservation_consumed": consumed,
    }


def _finalize_from_refreshed(
    engagement: Path, manifest_path: Path, refreshed: dict[str, Any]
) -> dict[str, Any]:
    if refreshed.get("status") == "finalizing":
        terminal = refreshed.get("terminal") or {}
        return _attach_unproduced_diagnostics(
            _finalize_execution(
                engagement=engagement,
                manifest_path=manifest_path,
                exit_code=_safe_exit_code(terminal),
                status_name=str(terminal.get("status") or "lost"),
                timed_out=bool(terminal.get("timed_out")),
                cancelled=bool(terminal.get("cancelled")),
                output_limited=bool(terminal.get("output_limited")),
            )
        )
    return _attach_unproduced_diagnostics(refreshed)


def _reconcile_active_process(
    engagement: Path,
    manifest_path: Path,
    record: dict[str, Any],
    *,
    active_statuses: set[str],
) -> dict[str, Any]:
    """Reconcile a live/starting tracked process against OS state and deadline."""
    proc = _matching_process(record)
    if proc is not None:
        if _deadline_expired(record):
            _terminate_tracked_process(proc)
            _reconcile_execution_accounting(engagement, record)
            return _finalize_execution(
                engagement=engagement,
                manifest_path=manifest_path,
                exit_code=-1,
                status_name="timed_out",
                timed_out=True,
            )
        return record
    # A live monitor may be finalizing a normally exited process as status observes
    # its PID disappear; allow a brief grace window before marking it lost.
    time.sleep(0.1)
    with state.lock_file(manifest_path):
        refreshed = state.read_json(manifest_path)
    if refreshed.get("status") not in active_statuses:
        return _finalize_from_refreshed(engagement, manifest_path, refreshed)
    _reconcile_execution_accounting(engagement, record)
    return _finalize_execution(
        engagement=engagement,
        manifest_path=manifest_path,
        exit_code=-1,
        status_name="lost",
    )


def status(eng_dir: str, execution_id: str) -> dict[str, Any]:
    engagement = _resolve_engagement(eng_dir)
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", execution_id):
        raise ValueError("invalid execution_id")
    manifest_path = _find_execution_manifest(engagement, execution_id)
    if not manifest_path:
        raise ValueError("execution not found")
    # Serialize the read with the finalizer's lock so status calls never observe
    # a half-finalized manifest or race a Windows atomic replace.
    with state.lock_file(manifest_path):
        record = state.read_json(manifest_path)
    if not record:
        raise ValueError("execution not found")
    if record.get("status") == "finalizing":
        terminal = record.get("terminal") or {}
        declared = [str(item) for item in (record.get("declared_evidence_outputs") or [])]
        output_locks: _EvidenceOutputLocks | None = None
        try:
            if declared:
                try:
                    output_locks = _EvidenceOutputLocks(engagement, declared)
                except ValueError:
                    # A live background monitor is currently finalizing these outputs.
                    with state.lock_file(manifest_path):
                        return _attach_unproduced_diagnostics(state.read_json(manifest_path))
            record = _finalize_execution(
                engagement=engagement,
                manifest_path=manifest_path,
                exit_code=_safe_exit_code(terminal),
                status_name=str(terminal.get("status") or "lost"),
                timed_out=bool(terminal.get("timed_out")),
                cancelled=bool(terminal.get("cancelled")),
                output_limited=bool(terminal.get("output_limited")),
            )
        except ValueError as exc:
            return {**record, "accounting_error": str(exc)}
        finally:
            if output_locks is not None:
                output_locks.release()
    if record.get("accounting_pending"):
        try:
            # Verify signature before mutating accounting state, and reconcile
            # outside the manifest lock to avoid lock-order inversion.
            complete_execution_accounting(record)
            _reconcile_execution_accounting(engagement, record)
            with state.lock_file(manifest_path):
                latest = state.read_json(manifest_path)
                if latest.get("accounting_pending"):
                    updated = complete_execution_accounting(latest)
                    state.atomic_json(manifest_path, updated)
                    record = updated
                else:
                    record = latest
        except (OSError, ValueError) as exc:
            return {**record, "accounting_error": str(exc)}
    if record.get("status") == "starting":
        if record.get("pid"):
            return _attach_unproduced_diagnostics(
                _reconcile_active_process(
                    engagement,
                    manifest_path,
                    record,
                    active_statuses={"starting"},
                )
            )
        # A persisted intent without a process identity is ambiguous after a
        # short launch window. Charge it conservatively before recording lost.
        intent_at = record.get("intent_at") or record.get("started_at")
        if isinstance(intent_at, str):
            with contextlib.suppress(ValueError):
                age = datetime.now(UTC) - datetime.fromisoformat(intent_at)
                if age < timedelta(seconds=5):
                    return _attach_unproduced_diagnostics(record)
        _reconcile_execution_accounting(engagement, record)
        return _finalize_execution(
            engagement=engagement,
            manifest_path=manifest_path,
            exit_code=-1,
            status_name="lost",
        )
    if record.get("status") in {"running", "ready"}:
        record = _reconcile_active_process(
            engagement,
            manifest_path,
            record,
            active_statuses={"running", "ready"},
        )
    return _attach_unproduced_diagnostics(record)


def _reconcile_execution_accounting(engagement: Path, record: dict[str, Any]) -> None:
    """Finish launch accounting after a process identity was durably recorded."""
    execution_id = str(record.get("execution_id") or "")
    ptt_task_id = str(record.get("ptt_task_id") or "")
    if not execution_id:
        return
    _commit_started_command(
        engagement,
        str(record.get("command") or ""),
        str(record.get("phase") or ""),
        ptt_task_id,
        execution_id,
        str(record.get("sync_reservation") or "") or None,
        lane_id=str(record.get("lane_id") or state.DEFAULT_LANE),
    )


def cancel(eng_dir: str, execution_id: str) -> dict[str, Any]:
    engagement = _resolve_engagement(eng_dir)
    record = status(str(engagement), execution_id)
    manifest_path = engagement / record["evidence_paths"]["manifest"]
    if record.get("status") not in ACTIVE_BACKGROUND_STATES:
        return {**record, "cancel_requested": False, "message": "execution is not running"}

    if record.get("status") == "starting" and not record.get("pid"):
        with state.lock_file(manifest_path):
            current = state.read_json(manifest_path)
            if current.get("status") == "starting" and not current.get("pid"):
                current["cancel_requested"] = True
                current["cancel_requested_at"] = _utc_now()
                state.atomic_json(manifest_path, current)
                return {**current, "message": "cancellation requested during launch"}
            record = current
        if record.get("status") not in ACTIVE_BACKGROUND_STATES:
            return {
                **record,
                "cancel_requested": False,
                "message": "execution is not running",
            }

    proc = _matching_process(record)
    if proc is None:
        _reconcile_execution_accounting(engagement, record)
        return _finalize_execution(
            engagement=engagement,
            manifest_path=manifest_path,
            exit_code=-1,
            status_name="lost",
        )

    with state.lock_file(manifest_path):
        current = state.read_json(manifest_path)
        if current.get("status") not in ACTIVE_BACKGROUND_STATES:
            return {
                **current,
                "cancel_requested": False,
                "message": "execution is not running",
            }
        current["cancel_requested"] = True
        current["cancel_requested_at"] = _utc_now()
        state.atomic_json(manifest_path, current)
        record = current
    _terminate_tracked_process(proc)

    return {**record, "message": "cancellation requested for tracked process group"}
