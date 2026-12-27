"""Shared command and evidence helpers for guarded execution."""

from __future__ import annotations

import contextlib
import hashlib
import math
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil
from filelock import FileLock
from filelock import Timeout as FileLockTimeout

from ..core.engagement import state
from ..core.engagement.phases import normalize_phase
from ..core.evidence.receipt_integrity import REVIEWABLE_RECEIPT_STATUSES, file_digest
from ..core.schema_execution import normalize_ready_host

SCHEMA_VERSION = 2
DEFAULT_TIMEOUT = 180
MIN_TIMEOUT = 1
MAX_TIMEOUT = 1800
DEFAULT_STARTUP_WINDOW = 0.0
MIN_STARTUP_WINDOW = 0.0
MAX_STARTUP_WINDOW = 30.0
DEFAULT_READY_TIMEOUT = 5.0
MIN_READY_TIMEOUT = 0.5
MAX_READY_TIMEOUT = 30.0
TCP_PROBE_TIMEOUT = 0.25
ACTIVE_BACKGROUND_STATES = frozenset({"starting", "ready", "running"})
MAX_OUTPUT_BYTES = 10 * 1024 * 1024
PREVIEW_BYTES = 32 * 1024
DOCKER_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class _EvidenceOutputLocks:
    """Keep declared output paths exclusive until their command is finalized."""

    def __init__(self, engagement: Path, declared: list[str]) -> None:
        self._locks: list[FileLock] = []
        self._released = False
        self._transferred = False
        if not declared:
            return
        lock_root = engagement / "state" / "evidence-output-locks"
        state.ensure_dir(lock_root)
        try:
            for value in sorted(set(declared)):
                digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
                lock = FileLock(str(lock_root / f"{digest}.lock"), thread_local=False)
                try:
                    lock.acquire(timeout=0)
                except FileLockTimeout as exc:
                    raise ValueError(
                        "an evidence output is already in use by another execution"
                    ) from exc
                self._locks.append(lock)
        except BaseException:
            self.release()
            raise

    def release(self) -> None:
        if self._released:
            return
        for lock in reversed(self._locks):
            lock.release()
        self._released = True

    @property
    def transferred(self) -> bool:
        return self._transferred

    def transfer(self) -> None:
        self._transferred = True


def _utc_now() -> str:
    return state.timestamp()


def _resolve_engagement(eng_dir: str) -> Path:
    path = state.resolve_eng_dir(eng_dir)
    if not path.is_dir():
        raise ValueError(f"engagement directory not found: {path}")
    return path


def _resolve_cwd(eng_dir: Path, cwd: str) -> Path:
    candidate = (eng_dir / (cwd or ".")).resolve()
    try:
        candidate.relative_to(eng_dir)
    except ValueError as exc:
        raise ValueError("cwd must stay inside the engagement directory") from exc
    if not candidate.is_dir():
        raise ValueError(f"execution cwd not found: {candidate}")
    return candidate


def _validate_evidence_outputs(
    engagement: Path,
    values: list[str] | None,
    *,
    lane_id: str = "default",
    lane_phase: str = "",
    is_child: bool = False,
) -> list[str]:
    """Normalize explicit receipt-bound outputs without inspecting command text.

    When ``lane_id != "default"``, non-empty ``evidence_outputs`` require a valid
    ``lane_phase`` and are confined under ``evidence/<lane_phase_slug>/<lane_id>/``.
    When ``is_child`` is True and ``lane_id == "default"``, non-empty
    ``evidence_outputs`` fail closed. This is a cooperative tool-contract guard;
    OS/container read-only mounts of ``eng_dir`` provide the real shell write boundary.
    """
    raw_values = list(values or [])
    if not raw_values:
        return []
    clean_lane = str(lane_id or "").strip()
    if not clean_lane:
        raise ValueError("lane_id is required to validate evidence_outputs")
    if is_child and clean_lane == "default":
        raise ValueError(
            "delegated child callers with lane_id='default' cannot declare evidence_outputs; "
            "a specific non-default lane is required"
        )
    allowed_lane_dir: Path | None = None
    allowed_lane_prefix = ""
    if clean_lane != "default":
        if (
            clean_lane in {".", ".."}
            or "/" in clean_lane
            or "\\" in clean_lane
            or ":" in clean_lane
        ):
            raise ValueError(f"invalid lane_id for evidence_outputs: {lane_id!r}")
        raw_phase = str(lane_phase or "").strip()
        if not raw_phase:
            raise ValueError(
                f"lane_phase is required to validate evidence_outputs for lane {clean_lane!r}"
            )
        try:
            phase_slug = normalize_phase(raw_phase).value.lower().replace("_", "-")
        except ValueError as exc:
            raise ValueError(
                f"lane_phase is invalid for lane {clean_lane!r}: {lane_phase!r}"
            ) from exc
        allowed_lane_prefix = f"evidence/{phase_slug}/{clean_lane}/"
        allowed_lane_dir = (engagement.resolve() / "evidence" / phase_slug / clean_lane).resolve()
    normalized: list[str] = []
    for value in raw_values:
        try:
            candidate = state.resolve_confined_path(
                engagement,
                value,
                subdir="evidence",
                reject_symlinks=True,
                require_regular_file=False,
            )
        except state.ConfinedPathError as exc:
            if exc.reason == "absolute":
                raise ValueError("evidence_outputs paths must be engagement-relative") from exc
            if exc.reason == "symlink":
                raise ValueError("evidence_outputs paths must not traverse symlinks") from exc
            if exc.reason == "invalid":
                raise ValueError(f"evidence_outputs path is invalid: {exc}") from exc
            raise ValueError("evidence_outputs paths must stay beneath evidence/") from exc
        canonical = candidate.relative_to(engagement.resolve()).as_posix()
        if allowed_lane_dir is not None:
            resolved_candidate = candidate.resolve()
            if not (
                resolved_candidate.is_relative_to(allowed_lane_dir)
                and resolved_candidate != allowed_lane_dir
            ):
                raise ValueError(
                    f"evidence_outputs path {canonical!r} must stay under lane directory "
                    f"{allowed_lane_prefix}"
                )
        if canonical not in normalized:
            normalized.append(canonical)
    return normalized


def _label(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip()).strip("-.")
    return (cleaned or "command")[:64]


def _timeout(value: Any) -> int:
    try:
        parsed = int(value or DEFAULT_TIMEOUT)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_seconds must be an integer") from exc
    if not MIN_TIMEOUT <= parsed <= MAX_TIMEOUT:
        raise ValueError(f"timeout_seconds must be between {MIN_TIMEOUT} and {MAX_TIMEOUT}")
    return parsed


def _bounded_float(
    value: Any, *, name: str, default: float, minimum: float, maximum: float
) -> float:
    if value is None:
        return default
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a number")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _startup_window(value: Any) -> float:
    return _bounded_float(
        value,
        name="startup_window_seconds",
        default=DEFAULT_STARTUP_WINDOW,
        minimum=MIN_STARTUP_WINDOW,
        maximum=MAX_STARTUP_WINDOW,
    )


def _ready_timeout(value: Any) -> float:
    return _bounded_float(
        value,
        name="ready_timeout_seconds",
        default=DEFAULT_READY_TIMEOUT,
        minimum=MIN_READY_TIMEOUT,
        maximum=MAX_READY_TIMEOUT,
    )


def _ready_port(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("ready_port must be an integer between 1 and 65535")
    if not 1 <= value <= 65535:
        raise ValueError("ready_port must be between 1 and 65535")
    return value


def _ready_host(value: Any) -> str:
    if value is None:
        return "127.0.0.1"
    return normalize_ready_host(value)


def _command_argv(
    command: str,
    backend: str,
    cwd: Path,
    eng_dir: Path,
    container: str,
    argv: list[str] | None = None,
) -> list[str]:
    if argv is not None:
        if not argv or any(
            not isinstance(item, str) or not item or "\x00" in item for item in argv
        ):
            raise ValueError("argv must be a non-empty array of non-empty strings")
        if backend == "local":
            return list(argv)

    if backend == "local":
        if os.name == "nt":
            return [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/s", "/c", command]
        return ["/bin/sh", "-lc", command]

    if backend != "docker":
        raise ValueError("backend must be local or docker")

    if not DOCKER_CONTAINER_RE.fullmatch(container):
        raise ValueError("invalid Docker container name")

    if shutil.which("docker") is None:
        raise ValueError("Docker backend unavailable: docker executable not found")

    relative = cwd.relative_to(eng_dir).as_posix()
    docker_root = f"/engagements/{eng_dir.name}"
    docker_cwd = docker_root if relative == "." else f"{docker_root}/{relative}"
    prefix = ["docker", "exec", "-i", "-w", docker_cwd, container]
    return prefix + list(argv) if argv is not None else prefix + ["sh", "-lc", command]


def _terminate_pid(pid: int) -> None:
    """Recursively terminate a process tree by PID using psutil."""
    if pid <= 0:
        return
    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        _terminate_tracked_process(psutil.Process(pid))


def _terminate_process(proc: subprocess.Popen) -> None:
    """Terminate a process we directly own, including all of its child process tree."""
    if proc.poll() is not None:
        return
    _terminate_pid(proc.pid)


PID_CREATE_TIME_TOLERANCE = 2.0


def _process_create_time(proc: psutil.Process) -> float | None:
    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return float(proc.create_time())
    return None


def _matching_process(record: dict[str, Any]) -> psutil.Process | None:
    """Return the tracked process only when PID and creation time both match."""
    pid = record.get("pid")
    expected = record.get("pid_create_time")
    if not isinstance(pid, int) or pid <= 0 or not isinstance(expected, int | float):
        return None
    try:
        proc = psutil.Process(pid)
        actual = proc.create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None
    return proc if abs(float(actual) - float(expected)) <= PID_CREATE_TIME_TOLERANCE else None


def _terminate_tracked_process(proc: psutil.Process) -> None:
    """Terminate a process object already verified against its manifest identity."""
    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        children = proc.children(recursive=True)
        procs = children + [proc]
        for child in procs:
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                child.terminate()
        _, alive = psutil.wait_procs(procs, timeout=2)
        for child in alive:
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                child.kill()


def _deadline_expired(record: dict[str, Any]) -> bool:
    deadline = record.get("deadline_at")
    if not isinstance(deadline, str):
        return False
    with contextlib.suppress(ValueError):
        return datetime.now(UTC) >= datetime.fromisoformat(deadline)
    return False


def _preview(path: Path | None) -> str:
    if path is None or not path.exists():
        return ""
    with path.open("rb") as handle:
        return handle.read(PREVIEW_BYTES).decode("utf-8", errors="replace")


def _find_execution_manifest(engagement: Path, execution_id: str) -> Path | None:
    evidence_dir = engagement / "evidence" / "executions"
    if not evidence_dir.exists():
        return None
    short_id = execution_id[:8]
    candidates = list(evidence_dir.glob(f"*-{short_id}-*.json"))
    direct = evidence_dir / f"{execution_id}.json"
    if direct.exists() and direct not in candidates:
        candidates.append(direct)
    for path in candidates:
        with state.lock_file(path):
            data = state.read_json(path)
            if data.get("execution_id") == execution_id:
                return path
    return None


def _evidence_snapshot(engagement: Path, declared: list[str]) -> dict[str, dict[str, Any]]:
    """Per-file content digest and stat: the observation provenance is judged on.

    Neither signal alone can tell what a command touched. A probe that rewrites
    a file byte-for-byte changes no digest; a probe that rewrites content while
    preserving the timestamp changes no stat (`cp -p`, `rsync -t`, `os.utime`
    after write, coarse-timestamp filesystems). Recording both lets the
    finalizer detect either kind of write, instead of silently discarding proof
    the agent actually produced. A file is described as absent (``None``) when
    it is missing, so a command that creates its declared output is detected.
    """
    snapshot: dict[str, dict[str, Any]] = {}
    for value in declared:
        path = engagement / value
        if path.is_file() and not path.is_symlink():
            stat = path.stat()
            snapshot[value] = {
                "sha256": file_digest(path),
                "mtime_ns": stat.st_mtime_ns,
            }
        else:
            snapshot[value] = {"sha256": None, "mtime_ns": None}
    return snapshot


def _was_written(before: Any, after: dict[str, Any]) -> bool:
    """Whether a declared file's observed state differs from its own baseline.

    ``before`` is this run's snapshot entry, or a bare digest from a record
    written before the snapshot shape existed. A file absent at baseline and
    present now was created; a moved mtime is a write even when the bytes are
    identical; a changed digest is a write even when the timestamp is preserved.
    """
    if isinstance(before, dict):
        return (before.get("sha256"), before.get("mtime_ns")) != (
            after["sha256"],
            after["mtime_ns"],
        )
    # Legacy baseline: content is the only signal the old record carries.
    return after["sha256"] != before


def _produced_outputs(engagement: Path, record: dict[str, Any]) -> list[str]:
    """The declared files this command actually wrote.

    A receipt's evidence identity is what its own command produced. Files the
    command left alone belong to whoever produced them, so a receipt never seals
    a batch-mate's output. Idempotent: narrowing an already-narrowed record
    against the same baseline yields the same set, so retries are safe.
    """
    baseline = record.get("declared_outputs_before")
    declared = record.get("declared_evidence_outputs")
    if declared is None:
        declared = record.get("requested_evidence_outputs")
    declared = declared or []
    if not isinstance(baseline, dict) or not isinstance(declared, list):
        return declared if isinstance(declared, list) else []
    values = [str(value) for value in declared]
    after = _evidence_snapshot(engagement, values)
    return [value for value in values if _was_written(baseline.get(value), after[value])]


def _unproduced_evidence_outputs(record: dict[str, Any]) -> list[str]:
    """Return requested evidence outputs that this execution did not produce."""
    requested = record.get("requested_evidence_outputs")
    if not isinstance(requested, list) or not requested:
        return []
    produced = {str(item) for item in (record.get("declared_evidence_outputs") or [])}
    return [str(path) for path in requested if str(path) not in produced]


def _unproduced_evidence_warning(unproduced: list[str]) -> str:
    """Return an actionable diagnostic naming unproduced outputs and remedy."""
    files = ", ".join(unproduced)
    return (
        f"declared evidence_outputs were not produced: {files}. "
        "Missing files were NOT hashed or authenticated into the execution receipt. "
        "Save the decisive output to those paths under evidence/ and declare them "
        "in evidence_outputs (instead of stdout-only output), or cite the receipt's "
        "captured stdout without declaring unproduced paths."
    )


def _attach_unproduced_diagnostics(record: dict[str, Any]) -> dict[str, Any]:
    """Attach unproduced-output diagnostics to completed execution results."""
    if record.get("executed") is False:
        return record
    if record.get("status") not in REVIEWABLE_RECEIPT_STATUSES:
        return record
    unproduced = _unproduced_evidence_outputs(record)
    empty = [str(item) for item in (record.get("empty_evidence_outputs") or [])]
    if not unproduced and not empty:
        return record
    warnings: list[str] = []
    out: dict[str, Any] = dict(record)
    if unproduced:
        out["unproduced_evidence_outputs"] = unproduced
        warnings.append(_unproduced_evidence_warning(unproduced))
    if empty:
        out["empty_evidence_outputs"] = empty
        warnings.append(
            f"declared evidence_outputs were written as zero-byte files: {', '.join(empty)}. "
            "Re-capture non-empty response bytes before citing them in a finding."
        )
    out["evidence_warning"] = " ".join(warnings)
    return out
