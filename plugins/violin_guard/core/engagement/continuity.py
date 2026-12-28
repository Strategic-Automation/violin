"""Engagement continuity checkpointing and phase-summary recovery."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ...core.evidence.redaction import redact_single_line, redact_text
from ..schema_base import MAX_RECORD_BATCH_SIZE
from . import ptt
from .bootstrap import derive_host_from_name
from .phases import canonical_phase_key
from .state import (
    atomic_text,
    list_active_lanes,
    lock_file,
    require_existing_eng_dir,
    resolve_eng_dir,
    workflow_lock,
)
from .storage import read_text_retry

__all__ = [
    "CHECKPOINT_REL",
    "SUMMARY_REL",
    "record_checkpoint",
    "repair_phase_summary_from_checkpoint",
    "verify_phase_summary",
]

CHECKPOINT_REL = Path("state/checkpoint.json")
SUMMARY_REL = Path("state/phase-summary.md")

_CANONICAL_PATHS = {
    "scope_file": "scope/scope.yaml",
    "ptt_file": "state/ptt.md",
    "history_file": "state/history.md",
    "hypotheses_file": "hypotheses.md",
    "phase_summary_file": "state/phase-summary.md",
}

_MARKER_RE = re.compile(r"<!--\s*violin-checkpoint:\s*revision=(\d+)\s+sha256=([0-9a-f]{64})\s*-->")


def _dedupe_redacted_lines(items: list[str]) -> list[str]:
    """Redact and deduplicate line items while preserving first-seen order."""
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in items:
        redacted = redact_single_line(str(item))
        if not redacted or redacted in seen:
            continue
        seen.add(redacted)
        cleaned.append(redacted)
    return cleaned


def _normalize_phase_token(raw_phase: str) -> str:
    """Normalize a phase string to its canonical uppercase identifier."""
    return canonical_phase_key(raw_phase)


_REQUIRED_COMPLETION_PHASES = ("RECON", "TESTING", "POST_EXPLOITATION")


def _is_ctf_scope(eng_dir: Path) -> bool:
    """Return True when ``scope/scope.yaml`` explicitly declares a CTF engagement."""
    scope_path = eng_dir / "scope" / "scope.yaml"
    if not scope_path.is_file():
        return False
    from ..commands.targets import read_scope_yaml

    scope_data, err = read_scope_yaml(scope_path)
    if err is not None or not isinstance(scope_data, dict):
        return False
    engagement = scope_data.get("engagement") or {}
    return (
        isinstance(engagement, dict) and str(engagement.get("type") or "").strip().lower() == "ctf"
    )


def _derive_ptt_state(
    ptt_path: Path,
    *,
    fallback_phase: str = "",
    active_lanes: list[dict[str, Any]] | None = None,
    require_reporting: bool = True,
) -> tuple[str, str | None, str | None, str]:
    """Derive authoritative phase, active task, and engagement state from live PTT."""
    tasks = ptt.parse_ptt(ptt_path)
    active_tasks = [task for task in tasks if task.status == "[~]"]
    lanes = list(active_lanes or [])
    owned_ids = {
        str(lane.get("task_id") or "").strip()
        for lane in lanes
        if str(lane.get("task_id") or "").strip()
    }
    unowned = [task for task in active_tasks if task.id not in owned_ids]
    if len(active_tasks) > 1:
        if not lanes:
            raise ValueError(
                f"multiple active PTT tasks ({len(active_tasks)}) found in {ptt_path}; "
                "resolve PTT ambiguity before recording a checkpoint"
            )
        if len(unowned) > 1:
            unowned_ids = ", ".join(sorted(task.id for task in unowned))
            raise ValueError(
                f"unowned active PTT task(s) ({unowned_ids}) found in {ptt_path}; "
                "assign active tasks to lanes before recording a checkpoint"
            )

    # Match ptt.resolve_lane_task(eng, "default") without re-acquiring runtime.json.lock:
    # sole active [~] or single unowned [~] resolves to that task; when multiple [~]
    # tasks are all owned by child lanes, return active_task_id=None with state="active".
    if len(unowned) == 1:
        active = unowned[0]
        title = redact_single_line(active.title) or active.title.strip()
        return (active.phase, active.id, title, "active")
    if len(active_tasks) == 1:
        active = active_tasks[0]
        title = redact_single_line(active.title) or active.title.strip()
        return (active.phase, active.id, title, "active")
    if len(active_tasks) > 1:
        return (active_tasks[0].phase, None, None, "active")

    reporting_tasks = [task for task in tasks if _normalize_phase_token(task.phase) == "REPORTING"]
    reporting_complete = (
        bool(reporting_tasks) and any(task.status == "[x]" for task in reporting_tasks)
        if require_reporting
        else (not reporting_tasks or any(task.status == "[x]" for task in reporting_tasks))
    )
    earlier_phase_incomplete = False
    for phase_key in _REQUIRED_COMPLETION_PHASES:
        phase_tasks = [task for task in tasks if _normalize_phase_token(task.phase) == phase_key]
        if phase_tasks and not any(task.status == "[x]" for task in phase_tasks):
            earlier_phase_incomplete = True
            break
    all_done = (
        bool(tasks)
        and all(task.status in {"[x]", "[-]"} for task in tasks)
        and any(task.status == "[x]" for task in tasks)
        and reporting_complete
        and not earlier_phase_incomplete
    )
    if all_done:
        completed = [task for task in tasks if task.status == "[x]"]
        return (completed[-1].phase, None, None, "completed")

    non_open = [task for task in tasks if task.status != "[ ]"]
    if non_open:
        phase = non_open[-1].phase
    elif tasks:
        phase = tasks[0].phase
    elif fallback_phase.strip():
        phase = fallback_phase.strip()
    else:
        phase = "SCOPING"
    return (phase, None, None, "no_active_task")


def _derive_engagement_id(eng_dir: Path, existing: dict[str, Any] | None) -> str:
    """Derive engagement_id from existing checkpoint, scope.yaml, or directory name."""
    if existing:
        existing_id = str(existing.get("engagement_id") or "").strip()
        if existing_id and existing_id != "target-YYYY-MM-DD":
            return existing_id

    host = ""
    eng_date = ""
    scope_path = eng_dir / "scope" / "scope.yaml"
    if scope_path.is_file():
        from ..commands.targets import read_scope_yaml

        scope_data, _err = read_scope_yaml(scope_path)
        if isinstance(scope_data, dict):
            targets = scope_data.get("targets") or {}
            if isinstance(targets, dict):
                ips = targets.get("ip_addresses") or []
                urls = targets.get("in_scope_urls") or []
                if isinstance(ips, list) and ips:
                    host = str(ips[0]).strip()
                elif isinstance(urls, list) and urls:
                    raw_url = str(urls[0]).strip()
                    host = (urlsplit(raw_url).hostname or raw_url).strip().lower()
            engagement = scope_data.get("engagement") or {}
            if isinstance(engagement, dict) and engagement.get("date"):
                eng_date = str(engagement["date"]).strip()

    if not host or host.startswith("<") or host == "target":
        host = derive_host_from_name(eng_dir.name) or eng_dir.name

    if not eng_date or eng_date.startswith("<"):
        eng_date = datetime.now(UTC).date().isoformat()

    return f"{host}-{eng_date}" if host != eng_dir.name else eng_dir.name


def _read_existing_checkpoint(checkpoint_path: Path) -> dict[str, Any] | None:
    """Read and validate an existing checkpoint file without silent fallback."""
    if not checkpoint_path.exists():
        return None
    if checkpoint_path.is_dir():
        raise ValueError(
            f"checkpoint path {checkpoint_path} is a directory; "
            "remove or repair state/checkpoint.json before recording a checkpoint"
        )
    try:
        raw = read_text_retry(checkpoint_path)
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"malformed checkpoint JSON at {checkpoint_path}: {exc}. "
            "Inspect or repair state/checkpoint.json before recording a checkpoint."
        ) from exc

    if not isinstance(data, dict):
        raise ValueError(
            f"malformed checkpoint at {checkpoint_path}: root must be a JSON object. "
            "Inspect or repair state/checkpoint.json before recording a checkpoint."
        )

    version = data.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version != 2:
        raise ValueError(
            f"unsupported checkpoint version {version!r} in {checkpoint_path}; "
            "expected version 2. Repair state/checkpoint.json before recording a checkpoint."
        )

    revision = data.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise ValueError(
            f"invalid v2 checkpoint revision {revision!r} in {checkpoint_path}; "
            "expected a positive integer revision. Repair state/checkpoint.json before recording a checkpoint."
        )

    return data


def _render_phase_summary_body(checkpoint: dict[str, Any]) -> str:
    """Deterministically render the Markdown body for state/phase-summary.md."""
    active_task = checkpoint.get("active_task_id") or "none"
    active_title = str(checkpoint.get("active_task_title") or "").strip()
    active_line = f"{active_task} — {active_title}" if active_title else str(active_task)

    lines = [
        f"# Phase & Continuity Summary — {checkpoint['engagement_id']}",
        "",
        f"- **Revision:** {checkpoint['revision']}",
        f"- **Last Checkpoint (UTC):** {checkpoint['last_checkpoint']}",
        f"- **Phase:** {checkpoint['phase_current']}",
        f"- **Engagement State:** {checkpoint['engagement_state']}",
        f"- **Active Task:** {active_line}",
        "",
        "## Summary",
        "",
        str(checkpoint["summary"]),
        "",
        "## Next Action",
        "",
        str(checkpoint["next_action"]),
        "",
        "## Open Items",
        "",
    ]
    open_items = checkpoint.get("open_items") or []
    if open_items:
        lines.extend(f"- [ ] {item}" for item in open_items)
    else:
        lines.append("- (none)")

    lines.extend(["", "## Completed Highlights", ""])
    highlights = checkpoint.get("completed_highlights") or []
    if highlights:
        lines.extend(f"- [x] {item}" for item in highlights)
    else:
        lines.append("- (none)")

    lines.extend(
        [
            "",
            "## Canonical Artifacts",
            "",
            f"- Scope: `{checkpoint['scope_file']}`",
            f"- PTT: `{checkpoint['ptt_file']}`",
            f"- History: `{checkpoint['history_file']}`",
            f"- Hypotheses: `{checkpoint['hypotheses_file']}`",
            f"- Phase Summary: `{checkpoint['phase_summary_file']}`",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def _render_phase_summary_document(checkpoint: dict[str, Any], summary_sha256: str) -> str:
    """Render the full state/phase-summary.md document with embedded integrity marker."""
    body = _render_phase_summary_body(checkpoint)
    return f"{body}<!-- violin-checkpoint: revision={checkpoint['revision']} sha256={summary_sha256} -->\n"


def _sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def record_checkpoint(
    eng_dir: str | Path,
    *,
    summary: str,
    next_action: str,
    open_items: list[str] | None = None,
    completed_highlights: list[str] | None = None,
    expected_phase: str = "",
    expected_task_id: str = "",
    expected_revision: int | None = None,
) -> dict[str, Any]:
    """Persist an authoritative v2 checkpoint and synchronized phase summary."""
    if not str(summary or "").strip():
        raise ValueError("summary must be non-empty")
    if not str(next_action or "").strip():
        raise ValueError("next_action must be non-empty")
    if len(open_items or []) > MAX_RECORD_BATCH_SIZE:
        raise ValueError(f"open_items supports at most {MAX_RECORD_BATCH_SIZE} items")
    if len(completed_highlights or []) > MAX_RECORD_BATCH_SIZE:
        raise ValueError(f"completed_highlights supports at most {MAX_RECORD_BATCH_SIZE} items")

    resolved_dir = require_existing_eng_dir(eng_dir)

    checkpoint_path = resolved_dir / CHECKPOINT_REL
    summary_path = resolved_dir / SUMMARY_REL
    ptt_path = resolved_dir / "state" / "ptt.md"

    clean_summary = redact_text(summary.strip())
    clean_next_action = redact_single_line(next_action)
    if not clean_summary:
        raise ValueError("summary must be non-empty")
    if not clean_next_action:
        raise ValueError("next_action must be non-empty")
    clean_open_items = _dedupe_redacted_lines(list(open_items or []))
    clean_highlights = _dedupe_redacted_lines(list(completed_highlights or []))

    with workflow_lock(resolved_dir):
        active_lanes = list_active_lanes(resolved_dir)
        active_lanes_snapshot: list[dict[str, str]] = [
            {
                "lane_id": str(lane.get("lane_id") or ""),
                "task_id": str(lane.get("task_id") or ""),
                "session_id": str(lane.get("session_id") or ""),
                "role": str(lane.get("role") or ""),
                "status": str(lane.get("status") or ""),
            }
            for lane in active_lanes
        ]
        with lock_file(checkpoint_path), lock_file(summary_path):
            existing = _read_existing_checkpoint(checkpoint_path)
            current_revision = 0 if existing is None else int(existing["revision"])
            if expected_revision is not None and expected_revision != current_revision:
                raise ValueError(
                    f"stale expected_revision={expected_revision}; "
                    f"current checkpoint revision is {current_revision}"
                )

            fallback_phase = str((existing or {}).get("phase_current") or "").strip()
            phase_current, active_task_id, active_task_title, engagement_state = _derive_ptt_state(
                ptt_path,
                fallback_phase=fallback_phase,
                active_lanes=active_lanes,
                require_reporting=not _is_ctf_scope(resolved_dir),
            )

            if expected_phase.strip() and _normalize_phase_token(
                expected_phase
            ) != _normalize_phase_token(phase_current):
                raise ValueError(
                    f"expected_phase {expected_phase.strip()!r} disagrees with "
                    f"authoritative PTT phase {phase_current!r}"
                )

            if expected_task_id.strip() and active_task_id != expected_task_id.strip():
                raise ValueError(
                    f"expected_task_id {expected_task_id.strip()!r} disagrees with "
                    f"active PTT task {active_task_id!r}"
                )

            next_revision = current_revision + 1
            checkpoint: dict[str, Any] = {
                "version": 2,
                "revision": next_revision,
                "engagement_id": _derive_engagement_id(resolved_dir, existing),
                "eng_dir": str(resolved_dir),
                **_CANONICAL_PATHS,
                "phase_current": phase_current,
                "active_task_id": active_task_id,
                "active_task_title": active_task_title,
                "active_lanes": active_lanes_snapshot,
                "engagement_state": engagement_state,
                "last_checkpoint": datetime.now(UTC).isoformat(),
                "summary": clean_summary,
                "next_action": clean_next_action,
                "open_items": clean_open_items,
                "completed_highlights": clean_highlights,
            }

            summary_body = _render_phase_summary_body(checkpoint)
            summary_sha256 = _sha256_text(summary_body)
            checkpoint["summary_sha256"] = summary_sha256
            rendered_summary = _render_phase_summary_document(checkpoint, summary_sha256)

            atomic_text(
                checkpoint_path, json.dumps(checkpoint, indent=2, ensure_ascii=False) + "\n"
            )
            atomic_text(summary_path, rendered_summary)

    return {
        "revision": next_revision,
        "phase_current": phase_current,
        "active_task_id": active_task_id,
        "active_lanes": active_lanes_snapshot,
        "engagement_state": engagement_state,
        "checkpoint_path": CHECKPOINT_REL.as_posix(),
        "summary_path": SUMMARY_REL.as_posix(),
        "summary_sha256": summary_sha256,
    }


def verify_phase_summary(eng_dir: str | Path) -> dict[str, Any]:
    """Inspect whether state/phase-summary.md matches state/checkpoint.json."""
    resolved_dir = resolve_eng_dir(eng_dir)
    checkpoint_path = resolved_dir / CHECKPOINT_REL
    summary_path = resolved_dir / SUMMARY_REL

    if not checkpoint_path.exists():
        return {"consistent": False, "reason": "missing state/checkpoint.json"}

    with lock_file(checkpoint_path):
        checkpoint = _read_existing_checkpoint(checkpoint_path)
        if checkpoint is None:
            return {"consistent": False, "reason": "missing state/checkpoint.json"}
        if checkpoint.get("version") != 2:
            return {
                "consistent": False,
                "reason": f"checkpoint version is {checkpoint.get('version')!r}, expected 2",
            }

        expected_revision = int(checkpoint["revision"])
        expected_sha256 = str(checkpoint.get("summary_sha256") or "")
        if not expected_sha256:
            return {"consistent": False, "reason": "checkpoint missing summary_sha256"}

        if not summary_path.is_file():
            return {
                "consistent": False,
                "reason": "missing state/phase-summary.md",
                "checkpoint_revision": expected_revision,
            }
        with lock_file(summary_path):
            content = read_text_retry(summary_path)
    matches = list(_MARKER_RE.finditer(content))
    if len(matches) != 1:
        return {
            "consistent": False,
            "reason": "missing or duplicate violin-checkpoint marker in state/phase-summary.md",
            "checkpoint_revision": expected_revision,
        }

    match = matches[0]
    marker_revision = int(match.group(1))
    marker_sha256 = match.group(2)
    if marker_revision != expected_revision or marker_sha256 != expected_sha256:
        return {
            "consistent": False,
            "reason": (
                f"marker mismatch (summary revision={marker_revision}, sha256={marker_sha256}; "
                f"checkpoint revision={expected_revision}, sha256={expected_sha256})"
            ),
            "checkpoint_revision": expected_revision,
            "summary_revision": marker_revision,
        }

    if content[match.end() :].strip():
        return {
            "consistent": False,
            "reason": "unexpected trailing content after violin-checkpoint marker",
            "checkpoint_revision": expected_revision,
            "summary_revision": marker_revision,
        }

    body_sha256 = _sha256_text(content[: match.start()])
    if body_sha256 != expected_sha256:
        return {
            "consistent": False,
            "reason": "state/phase-summary.md body digest does not match checkpoint summary_sha256",
            "checkpoint_revision": expected_revision,
            "summary_revision": marker_revision,
        }

    return {
        "consistent": True,
        "reason": "ok",
        "checkpoint_revision": expected_revision,
        "summary_revision": marker_revision,
        "summary_sha256": expected_sha256,
    }


def repair_phase_summary_from_checkpoint(eng_dir: str | Path) -> dict[str, Any]:
    """Deterministically regenerate state/phase-summary.md from a v2 state/checkpoint.json."""
    resolved_dir = resolve_eng_dir(eng_dir)
    checkpoint_path = resolved_dir / CHECKPOINT_REL
    summary_path = resolved_dir / SUMMARY_REL

    with (
        workflow_lock(resolved_dir),
        lock_file(checkpoint_path),
        lock_file(summary_path),
    ):
        checkpoint = _read_existing_checkpoint(checkpoint_path)
        if checkpoint is None:
            raise ValueError(f"checkpoint not found at {checkpoint_path}; cannot repair summary")
        if checkpoint.get("version") != 2:
            raise ValueError(
                f"cannot repair phase summary from v{checkpoint.get('version')} checkpoint; "
                "version 2 checkpoint required"
            )

        required_fields = (
            "engagement_id",
            "revision",
            "last_checkpoint",
            "phase_current",
            "engagement_state",
            "summary",
            "next_action",
            "summary_sha256",
            "scope_file",
            "ptt_file",
            "history_file",
            "hypotheses_file",
            "phase_summary_file",
        )
        missing = [field for field in required_fields if field not in checkpoint]
        if missing:
            raise ValueError(
                f"checkpoint at {checkpoint_path} is missing required fields: {', '.join(missing)}"
            )

        summary_body = _render_phase_summary_body(checkpoint)
        computed_sha256 = _sha256_text(summary_body)
        recorded_sha256 = str(checkpoint["summary_sha256"])
        if computed_sha256 != recorded_sha256:
            raise ValueError(
                "checkpoint summary_sha256 mismatch; state/checkpoint.json contents do not match "
                "its recorded digest"
            )

        rendered_summary = _render_phase_summary_document(checkpoint, recorded_sha256)
        current_content = read_text_retry(summary_path) if summary_path.is_file() else None
        repaired = current_content != rendered_summary
        if repaired:
            atomic_text(summary_path, rendered_summary)

        return {
            "status": "ok",
            "repaired": repaired,
            "revision": int(checkpoint["revision"]),
            "summary_sha256": recorded_sha256,
            "summary_path": SUMMARY_REL.as_posix(),
        }
