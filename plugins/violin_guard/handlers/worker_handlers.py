"""Guarded async worker handlers backed by Hermes v1.0.7 ``ctx.subagent_lifecycle``.

Five tools expose non-blocking worker lanes to the orchestrator while keeping the
trust boundary fail-closed:

* The lifecycle service is injected explicitly (``subagent_lifecycle`` handler
  kwarg) or resolved via the module-level resolver ``registry.py`` binds to
  ``ctx``. When neither is available every handler returns ``unavailable``.
* A spawn validates scope, phase, the bound PTT task, the hypothesis, the role
  allowlist, and the fan-out cap *before* any lane file is written.
* Every non-spawn tool trusts only a ``lane_id`` string, loads the handle from
  its own ``state/lanes/<lane_id>.json`` record, and refuses unknown, missing,
  corrupt, forged, or traversal lane ids. A raw handle dict from model args is
  never trusted.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..core.engagement import hypotheses, ptt, sessions, state
from ..core.engagement.phases import normalize_phase
from ..core.schema_workers import (
    DEFAULT_MAX_CONCURRENT_WORKERS,
    ROLE_TOOLSETS,
    WORKER_CANCEL_SCHEMA,
    WORKER_COLLECT_SCHEMA,
    WORKER_SPAWN_SCHEMA,
    WORKER_STATUS_SCHEMA,
    WORKER_STEER_SCHEMA,
    WorkerCancelArgsModel,
    WorkerCollectArgsModel,
    WorkerSpawnArgsModel,
    WorkerStatusArgsModel,
    WorkerSteerArgsModel,
    normalize_lane_id,
    role_toolsets,
)
from ..gates.scope_gate import validate_scope
from .base import _json, _serialize_errors

_LANE_SCHEMA_VERSION = 1
_TERMINAL_STATES = frozenset({"SUCCEEDED", "FAILED", "INTERRUPTED", "CANCELLED"})

_lifecycle_resolver: Callable[[], Any] | None = None


def set_subagent_lifecycle_resolver(resolver: Callable[[], Any] | None) -> None:
    """Register the callable that returns the live ``SubagentLifecycleService``.

    ``registry.py`` binds ``lambda: getattr(ctx, "subagent_lifecycle", None)`` so
    handlers reach the host-owned service without importing Hermes internals.
    """
    global _lifecycle_resolver
    _lifecycle_resolver = resolver


def _get_lifecycle_service(kwargs: Mapping[str, Any]) -> Any | None:
    """Return an explicitly supplied service, else the resolver's output, else None."""
    explicit = kwargs.get("subagent_lifecycle")
    if explicit is not None:
        return explicit
    if _lifecycle_resolver is not None:
        try:
            return _lifecycle_resolver()
        except Exception:  # noqa: BLE001 — a broken resolver must fail closed
            return None
    return None


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _state_value(value: Any) -> str:
    """Normalize an enum or string subagent state to its plain token."""
    raw = getattr(value, "value", value)
    return str(raw or "UNKNOWN")


def _eng_root_dir(eng_dir: str) -> Path:
    if not str(eng_dir or "").strip():
        raise ValueError("eng_dir is required")
    resolved = state.resolve_eng_dir(eng_dir)
    if not resolved.is_dir():
        raise ValueError(f"engagement directory does not exist: {resolved}")
    return resolved


def _lanes_dir(eng: Path) -> Path:
    return state.ensure_dir(eng / "state" / "lanes")


def _lane_path(eng: Path, lane_id: str) -> Path:
    # ``lane_id`` is always regex-validated before it reaches here, so the join
    # cannot escape ``state/lanes``; re-check defensively regardless.
    lanes = eng / "state" / "lanes"
    candidate = lanes / f"{lane_id}.json"
    if candidate.parent != lanes:
        raise ValueError("refusing to resolve a lane path outside state/lanes")
    return candidate


def _generate_lane_id(lanes_dir: Path, role: str, goal: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", str(goal).lower()).strip("-")[:40].strip("-") or role
    stem = f"lane-{base}"
    candidate = stem[:64]
    counter = 2
    while (lanes_dir / f"{candidate}.json").exists():
        suffix = f"-{counter}"
        candidate = stem[: 64 - len(suffix)] + suffix
        counter += 1
    return candidate


def _worker_cap(scope_data: Mapping[str, Any]) -> int:
    execution = scope_data.get("execution")
    if isinstance(execution, dict):
        raw = execution.get("max_concurrent_workers")
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 1:
            return raw
    return DEFAULT_MAX_CONCURRENT_WORKERS


def _active_lane_count(lanes_dir: Path) -> int:
    count = 0
    for path in lanes_dir.glob("*.json"):
        try:
            data = state.read_json(path)
        except (OSError, ValueError):
            count += 1  # a corrupt record counts as active: fail closed
            continue
        if not isinstance(data, dict):
            count += 1
            continue
        if str(data.get("status") or "active") != "stopped":
            count += 1
    return count


def _load_lane(eng_dir: str, lane_id: str) -> tuple[Path, dict[str, Any]]:
    """Load and verify one lane record, refusing anything untrusted."""
    clean_id = normalize_lane_id(lane_id)
    eng = _eng_root_dir(eng_dir)
    path = _lane_path(eng, clean_id)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"unknown worker lane {clean_id!r}: no lane record found")
    data = state.read_json(path)
    if not isinstance(data, dict) or data.get("schema_version") != _LANE_SCHEMA_VERSION:
        raise ValueError(f"worker lane {clean_id!r} record is missing or corrupt")
    if str(data.get("lane_id") or "") != clean_id:
        raise ValueError(f"worker lane {clean_id!r} record identity mismatch")
    handle = data.get("handle")
    if not isinstance(handle, dict) or not str(handle.get("subagent_id") or "").strip():
        raise ValueError(f"worker lane {clean_id!r} record carries no valid handle")
    return eng, data


def _child_session_id(handle: Any, handle_dict: Mapping[str, Any]) -> str:
    for key in ("child_session_id", "session_id"):
        value = handle_dict.get(key)
        if value:
            return str(value).strip()
    for attr in ("child_session_id", "session_id"):
        value = getattr(handle, attr, None)
        if value:
            return str(value).strip()
    return ""


def _lane_context(
    eng: Path,
    lane_id: str,
    task_id: str,
    role: str,
    phase: str,
    extra_context: str,
) -> str:
    evidence_dir = f"evidence/{phase.lower().replace('_', '-')}/{lane_id}/"
    lines = [
        "You are a spawned worker lane. Operate only within your granted toolsets.",
        f"engagement_dir: {eng.as_posix()}",
        f"lane_id: {lane_id}",
        f"task_id: {task_id}",
        f"role: {role}",
        f"phase: {phase}",
        f"Write all evidence beneath: {evidence_dir}",
        "Do NOT edit orchestrator files (scope/scope.yaml, state/ptt.md, "
        "hypotheses.md, state/sessions.json, state/lanes/*).",
        "Report findings back to the orchestrator lane by finishing with a concise summary.",
    ]
    if role == "prober":
        lines.append(
            "Call violin_status(eng_dir=...) first. Route target traffic through "
            "violin_exec/violin_exec_burst declaring evidence_outputs under your lane "
            "evidence directory, and if a skill-binding mismatch blocks execution, report "
            "the exact command plan and blocker instead of editing state/ptt.md."
        )
    if extra_context:
        lines.append(f"operator_context: {extra_context}")
    return "\n".join(lines)


def _mark_lane_stopped(eng_dir: str, lane: Mapping[str, Any], reason: str) -> dict[str, Any] | None:
    """Mark a lane terminal on disk and stop its child session when known."""
    lane_id = str(lane.get("lane_id") or "")
    if not lane_id:
        return None
    path = _lane_path(_eng_root_dir(eng_dir), lane_id)
    with state.lock_file(path):
        data = state.read_json(path)
        if not isinstance(data, dict) or data.get("schema_version") != _LANE_SCHEMA_VERSION:
            return None
        data["status"] = "stopped"
        data["updated_at"] = _now()
        data["stopped_at"] = data.get("stopped_at") or _now()
        data["stop_reason"] = reason
        state.atomic_json(path, data)
    child_session_id = str(lane.get("child_session_id") or "").strip()
    if child_session_id:
        sessions.mark_session_stopped(eng_dir, child_session_id, reason=reason)
    if hasattr(state, "stop_lane"):
        with contextlib.suppress(ValueError):
            state.stop_lane(eng_dir, lane_id)
    return data


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


@_serialize_errors
def handle_worker_spawn(args: dict, **kwargs: Any):
    """Validate every gate, then launch one non-blocking worker lane."""
    eng_dir = str(args.get("eng_dir") or "")
    service = _get_lifecycle_service(kwargs)
    if service is None:
        return _json(
            "unavailable",
            error="subagent lifecycle service is not available in this context; "
            "worker tools cannot run without ctx.subagent_lifecycle",
        )

    role = str(args.get("role") or "").strip()
    task_id = str(args.get("task_id") or "").strip()
    phase = str(args.get("phase") or "").strip()
    goal = str(args.get("goal") or "").strip()
    context = str(args.get("context") or "").strip()
    hypothesis_id = str(args.get("hypothesis_id") or "").strip()
    requested_lane = str(args.get("lane_id") or "").strip()
    model = str(args.get("model") or "").strip()
    provider = str(args.get("provider") or "").strip()

    try:
        eng = _eng_root_dir(eng_dir)
        if role not in ROLE_TOOLSETS:
            raise ValueError(f"unknown worker role {role!r}; allowed: {', '.join(ROLE_TOOLSETS)}")
        try:
            canonical_phase = normalize_phase(phase).value
        except ValueError as exc:
            raise ValueError(f"invalid phase: {phase!r}") from exc

        scope_path = eng / "scope" / "scope.yaml"
        if not scope_path.is_file():
            raise ValueError("scope/scope.yaml not found; initialize the engagement first")
        scope_result = validate_scope(scope_path)
        if scope_result.errors:
            raise ValueError("invalid scope.yaml: " + "; ".join(scope_result.errors))
        scope_data = scope_result.scope_data or {}

        caller_session_id = str(kwargs.get("session_id") or "")
        if caller_session_id and sessions.is_child_session(str(eng), caller_session_id):
            raise ValueError(
                "delegated child worker lanes cannot spawn nested workers via violin_worker_spawn"
            )

        tasks = ptt.parse_ptt(eng / "state" / "ptt.md")
        task = next((item for item in tasks if item.id == task_id), None)
        if task is None:
            raise ValueError(f"task {task_id!r} not found in state/ptt.md")
        if task.phase and not ptt.task_matches_phase(task, phase):
            raise ValueError(
                f"task {task_id!r} belongs to phase {task.phase}, not {canonical_phase}"
            )

        if hypothesis_id and hypotheses.find_by_id(eng / "hypotheses.md", hypothesis_id) is None:
            raise ValueError(f"hypothesis {hypothesis_id!r} not found in hypotheses.md")

        lanes_dir = _lanes_dir(eng)
        state.ensure_dir(lanes_dir)
        spawn_lock = lanes_dir / ".spawn.lock"
        with state.lock_file(spawn_lock):
            if requested_lane:
                lane_id = normalize_lane_id(requested_lane)
                if (lanes_dir / f"{lane_id}.json").exists():
                    raise ValueError(f"lane {lane_id!r} already exists")
            else:
                lane_id = _generate_lane_id(lanes_dir, role, goal)

            cap = _worker_cap(scope_data)
            if _active_lane_count(lanes_dir) >= cap:
                raise ValueError(
                    f"active worker cap reached ({cap}); cancel a lane or raise "
                    "scope.execution.max_concurrent_workers before spawning another"
                )

            allowed_toolsets = list(role_toolsets(role))
            parent_session_id = str(kwargs.get("session_id") or "").strip() or (
                state.resolve_session_id(str(eng))
            )
            lane_context = _lane_context(eng, lane_id, task_id, role, canonical_phase, context)

            # Hermes v1.0.7 SubagentLifecycleService accepts only role='leaf'|'orchestrator'.
            request: dict[str, Any] = {
                "goal": goal,
                "context": lane_context,
                "role": "leaf",
                "allowed_toolsets": tuple(allowed_toolsets),
                "correlation_id": lane_id,
                "metadata": {
                    "violin_role": role,
                    "task_id": task_id,
                    "phase": canonical_phase,
                },
            }
            if parent_session_id:
                request["parent_session_id"] = parent_session_id
            if model:
                request["model"] = model
            if provider:
                request["provider"] = provider

            try:
                handle = service.launch(request)
            except Exception as exc:  # noqa: BLE001 — a failed launch must not write a lane file
                return _json("spawn_failed", error=str(exc))

            handle_dict = handle.to_dict() if hasattr(handle, "to_dict") else dict(handle)
            subagent_id = str(
                handle_dict.get("subagent_id") or getattr(handle, "subagent_id", "") or ""
            )
            child_session_id = _child_session_id(handle, handle_dict)

            created = _now()
            record = {
                "schema_version": _LANE_SCHEMA_VERSION,
                "lane_id": lane_id,
                "role": role,
                "task_id": task_id,
                "phase": canonical_phase,
                "goal": goal,
                "hypothesis_id": hypothesis_id or None,
                "allowed_toolsets": allowed_toolsets,
                "subagent_id": subagent_id,
                "child_session_id": child_session_id or None,
                "handle": handle_dict,
                "status": "active",
                "created_at": created,
                "updated_at": created,
                "stopped_at": None,
                "stop_reason": None,
            }
            try:
                state.atomic_json(_lane_path(eng, lane_id), record)
            except Exception:
                with contextlib.suppress(Exception):
                    service.cancel(handle, reason="lane record persistence failed")
                raise

            if child_session_id and parent_session_id:
                with contextlib.suppress(ValueError):
                    sessions.register_child_session(
                        str(eng),
                        parent_session_id=parent_session_id,
                        child_session_id=child_session_id,
                        lane_id=lane_id,
                        role=role,
                        child_subagent_id=subagent_id or None,
                    )
            if hasattr(state, "register_lane"):
                with contextlib.suppress(ValueError):
                    state.register_lane(
                        str(eng),
                        lane_id=lane_id,
                        session_id=child_session_id or parent_session_id or "",
                        task_id=task_id,
                        role=role,
                    )
    except ValueError as exc:
        return _json("denied", error=str(exc))

    return _json(
        "spawned",
        lane_id=lane_id,
        role=role,
        subagent_id=subagent_id,
        allowed_toolsets=allowed_toolsets,
        task_id=task_id,
        phase=canonical_phase,
    )


@_serialize_errors
def handle_worker_status(args: dict, **kwargs: Any):
    """Return the live lifecycle state of one worker lane."""
    service = _get_lifecycle_service(kwargs)
    if service is None:
        return _json("unavailable", error="subagent lifecycle service is not available")
    try:
        _eng, lane = _load_lane(str(args.get("eng_dir") or ""), str(args.get("lane_id") or ""))
    except ValueError as exc:
        return _json("denied", error=str(exc))
    status = service.status(lane["handle"])
    return _json(
        "ok",
        lane_id=lane["lane_id"],
        subagent_id=lane.get("subagent_id"),
        state=_state_value(getattr(status, "state", "UNKNOWN")),
        updated_at=getattr(status, "updated_at", None),
        diagnostic=getattr(status, "diagnostic", None),
    )


@_serialize_errors
def handle_worker_steer(args: dict, **kwargs: Any):
    """Send one steering message to a running worker lane."""
    service = _get_lifecycle_service(kwargs)
    if service is None:
        return _json("unavailable", error="subagent lifecycle service is not available")
    try:
        _eng, lane = _load_lane(str(args.get("eng_dir") or ""), str(args.get("lane_id") or ""))
    except ValueError as exc:
        return _json("denied", error=str(exc))
    message = str(args.get("message") or "")
    steered = bool(service.steer(lane["handle"], message))
    return _json("ok", lane_id=lane["lane_id"], steered=steered)


@_serialize_errors
def handle_worker_cancel(args: dict, **kwargs: Any):
    """Request cancellation of one worker lane and mark it stopped when terminal."""
    service = _get_lifecycle_service(kwargs)
    if service is None:
        return _json("unavailable", error="subagent lifecycle service is not available")
    eng_dir = str(args.get("eng_dir") or "")
    try:
        _eng, lane = _load_lane(eng_dir, str(args.get("lane_id") or ""))
    except ValueError as exc:
        return _json("denied", error=str(exc))
    reason = str(args.get("reason") or "")
    result = service.cancel(lane["handle"], reason=reason)
    accepted = bool(getattr(result, "accepted", False))
    already_terminal = bool(getattr(result, "already_terminal", False))
    if accepted or already_terminal:
        _mark_lane_stopped(eng_dir, lane, reason or "cancelled")
    return _json(
        "cancelled",
        lane_id=lane["lane_id"],
        accepted=accepted,
        already_terminal=already_terminal,
        unknown_handle=bool(getattr(result, "unknown_handle", False)),
        unsupported=bool(getattr(result, "unsupported", False)),
        state=_state_value(getattr(result, "state", "UNKNOWN")),
    )


@_serialize_errors
def handle_worker_collect(args: dict, **kwargs: Any):
    """Collect a worker lane's result, waiting up to ``timeout_seconds`` cleanly."""
    service = _get_lifecycle_service(kwargs)
    if service is None:
        return _json("unavailable", error="subagent lifecycle service is not available")
    eng_dir = str(args.get("eng_dir") or "")
    try:
        _eng, lane = _load_lane(eng_dir, str(args.get("lane_id") or ""))
    except ValueError as exc:
        return _json("denied", error=str(exc))

    timeout = float(args.get("timeout_seconds") or 0.0)
    if timeout > 0:
        service.wait(lane["handle"], timeout_seconds=timeout)

    result = service.result(lane["handle"])
    ready = bool(getattr(result, "ready", False))
    state_token = _state_value(
        getattr(result, "terminal_state", None) or getattr(result, "state", "UNKNOWN")
    )
    if not ready:
        return _json(
            "pending",
            lane_id=lane["lane_id"],
            subagent_id=lane.get("subagent_id"),
            state=state_token,
            ready=False,
        )
    _mark_lane_stopped(eng_dir, lane, "collected")
    return _json(
        "ok",
        lane_id=lane["lane_id"],
        subagent_id=lane.get("subagent_id"),
        state=state_token,
        ready=True,
        success=bool(getattr(result, "success", state_token == "SUCCEEDED")),
        summary=getattr(result, "summary", None),
        error_classification=getattr(result, "error_classification", None),
    )


# ---------------------------------------------------------------------------
# Wiring surface for registry.py
# ---------------------------------------------------------------------------

WORKER_TOOL_SPECS: tuple[tuple[str, type, dict, Callable[..., str]], ...] = (
    ("violin_worker_spawn", WorkerSpawnArgsModel, WORKER_SPAWN_SCHEMA, handle_worker_spawn),
    ("violin_worker_status", WorkerStatusArgsModel, WORKER_STATUS_SCHEMA, handle_worker_status),
    ("violin_worker_steer", WorkerSteerArgsModel, WORKER_STEER_SCHEMA, handle_worker_steer),
    ("violin_worker_cancel", WorkerCancelArgsModel, WORKER_CANCEL_SCHEMA, handle_worker_cancel),
    ("violin_worker_collect", WorkerCollectArgsModel, WORKER_COLLECT_SCHEMA, handle_worker_collect),
)

__all__ = [
    "WORKER_TOOL_SPECS",
    "handle_worker_cancel",
    "handle_worker_collect",
    "handle_worker_spawn",
    "handle_worker_status",
    "handle_worker_steer",
    "set_subagent_lifecycle_resolver",
]
