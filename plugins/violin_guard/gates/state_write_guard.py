"""Fail-closed protection for guard-owned engagement state files.

``hypotheses.md`` and ``state/ptt.md`` are written by guard tools
(``violin_record_hypothesis`` / ``violin_record_ptt``). A raw ``write_file`` of
the whole document can silently discard records the guard already persisted —
the observed failure dropped rows written by the guard until the phase gate
blocked, with no error at write time.

``check_state_file_write`` inspects the prospective content of a bulk write and
refuses when it would drop existing records, unless the caller explicitly
confirms the destructive overwrite. It never mutates the file and never raises
on malformed input: an unparseable existing board is treated as protected.

Hook wiring (owned by ``hooks.py``, wired during merge): in
``_pre_tool_call_hook`` add, before other dispatch::

    if tool_name == "write_file":
        block = check_state_file_write(args.get("path", ""), args.get("content", ""))
        if block:
            return {"action": "block", "message": block}
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from ..core.engagement import hypotheses, ptt
from ..core.engagement.phases import Phase, canonical_phase_key, normalize_phase
from ..core.engagement.storage import (
    CHILD_WRITE_TOOLS,
    has_disallowed_path_syntax,
    is_link_or_junction,
)

__all__ = [
    "_PATH_ARG_KEYS",
    "_WRITE_GUARD_TOOLS",
    "check_child_write_protection",
    "check_orchestrator_state_write",
    "check_state_file_patch",
    "check_state_file_write",
]

_WRITE_GUARD_TOOLS = CHILD_WRITE_TOOLS | frozenset({"create_file"})
_PATH_ARG_KEYS = (
    "path",
    "file_path",
    "target",
    "file",
    "filename",
    "filepath",
    "dest",
    "destination",
)

# Guard-owned engagement files the orchestrator may never mutate via raw file tools.
_ORCHESTRATOR_BLOCKED_RELPATHS: dict[str, str] = {
    "hypotheses.md": "violin_record_hypothesis (or violin_record_board_log)",
    "state/ptt.md": "violin_record_ptt (or violin_review_batch)",
    "state/coverage-matrix.yaml": "violin_record_dispositions",
    "state/methodology-gates.yaml": "violin_record_dispositions",
    "state/checkpoint.json": "violin_record_checkpoint",
    "state/runtime.json": "Violin guard tools (violin_status / violin_exec)",
    "state/session.json": "Violin guard session hooks",
    "state/sessions.json": "Violin guard session lineage hooks",
    "state/skills.json": "Violin guard skill receipt tools (violin_record_ptt)",
    "state/target-slots.json": "Violin guard execution tools (violin_exec)",
    "state/history.jsonl": "Violin guard execution tools (violin_exec / execute_code)",
    "state/phase-summary.md": "Violin guard phase-summary tools",
    "evidence/findings.jsonl": "violin_submit_finding",
}

# Agent-maintained state files allowed for raw orchestrator edits (scope.yaml is SCOPING-only).
_ORCHESTRATOR_ALLOWLIST_RELPATHS = frozenset(
    {
        "state/service-inventory.jsonl",
        "state/component-inventory.jsonl",
        "state/framework_feedback.md",
    }
)

# Orchestrator-owned engagement files a delegated child may never write or patch directly.
_PROTECTED_ORCHESTRATOR_RELPATHS = frozenset(_ORCHESTRATOR_BLOCKED_RELPATHS) | frozenset(
    {
        "scope/scope.yaml",
        "reporting/report.md",
        "state/phase-summary.md",
    }
)


def _normalize_segment(part: str) -> str:
    """Strip Windows trailing dots/spaces from a path segment while preserving ``.`` and ``..``."""
    if part in {"", ".", ".."}:
        return part
    return part.rstrip(" .")


def _normalize_relpath_for_match(rel: str) -> str:
    return "/".join(_normalize_segment(part) for part in rel.replace("\\", "/").split("/")).lower()


def _infer_eng_root(abs_path: Path) -> Path | None:
    """Walk parent directories looking for an engagement root (``scope/scope.yaml`` + ``state/``)."""
    try:
        current = abs_path.parent
    except (OSError, ValueError):
        return None
    while True:
        try:
            if (current / "scope" / "scope.yaml").is_file() and (current / "state").is_dir():
                return current.resolve()
        except OSError:
            return None
        parent = current.parent
        if parent == current:
            break
        current = parent
    return None


def _resolve_eng_root(eng_dir: str | Path) -> tuple[Path, Path] | None:
    if not isinstance(eng_dir, (str, Path)):
        return None
    raw = str(eng_dir).strip()
    if not raw:
        return None
    try:
        eng_unresolved = Path(raw.replace("\\", "/"))
        eng_root = Path(raw).resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    return eng_root, eng_unresolved


def _is_valid_lane_id(lane_id: Any) -> str | None:
    if not isinstance(lane_id, str):
        return None
    clean = lane_id.strip()
    if (
        not clean
        or clean == "default"
        or clean in {".", ".."}
        or "/" in clean
        or "\\" in clean
        or ":" in clean
    ):
        return None
    return clean


def _normalize_lane_phase_slug(lane_phase: Any) -> str | None:
    if not isinstance(lane_phase, str) or not lane_phase.strip():
        return None
    try:
        phase = normalize_phase(lane_phase)
    except ValueError:
        return None
    return phase.value.lower().replace("_", "-")


def _has_symlink_component(raw_abs: Path, eng_root: Path, eng_unresolved: Path) -> bool:
    """Check symlink/junction components under ``eng_root`` (or all components if outside)."""
    stop_at: Path | None = None
    rel: Path | None = None
    for base in (eng_root, eng_unresolved):
        try:
            rel = raw_abs.relative_to(base)
        except ValueError:
            continue
        stop_at = base
        break
    try:
        if stop_at is None or rel is None:
            current = raw_abs
            while True:
                if is_link_or_junction(current):
                    return True
                parent = current.parent
                if parent == current:
                    break
                current = parent
            return False
        current = stop_at
        for part in rel.parts:
            if part in ("", "."):
                continue
            if part == "..":
                if is_link_or_junction(current):
                    return True
                current = current.parent
                continue
            current = current / part
            if is_link_or_junction(current):
                return True
        return False
    except OSError:
        return True


def _child_target_paths(tool_name: str, args: dict[str, Any]) -> tuple[list[str], str | None]:
    targets, _, error = _extract_candidate_paths(
        args, strict=True, scan_content_headers=(tool_name == "patch")
    )
    return targets, error


def check_child_write_protection(
    tool_name: str,
    args: Any,
    *,
    is_child: bool,
    eng_dir: str | Path = "",
    lane_id: str = "default",
    lane_phase: str = "",
) -> str | None:
    """Block delegated children outside ``<eng_root>/evidence/<lane_phase_slug>/<lane_id>/``."""
    if not is_child or tool_name not in _WRITE_GUARD_TOOLS:
        return None
    if not isinstance(args, dict):
        return "delegated child write blocked: malformed tool arguments"
    roots = _resolve_eng_root(eng_dir)
    if roots is None:
        return (
            "delegated child write blocked: engagement directory is unresolved; "
            "cannot verify lane evidence confinement"
        )
    eng_root, eng_unresolved = roots
    clean_lane = _is_valid_lane_id(lane_id)
    if clean_lane is None:
        return (
            "delegated child write blocked: lane_id must be a specific non-default lane "
            f"(got {lane_id!r}); cannot determine allowed evidence/<phase>/<lane>/ directory"
        )
    phase_slug = _normalize_lane_phase_slug(lane_phase)
    if phase_slug is None:
        return (
            "delegated child write blocked: lane_phase is required to resolve the allowed "
            f"directory evidence/<phase>/{clean_lane}/ (got {lane_phase!r})"
        )
    allowed_prefix = f"evidence/{phase_slug}/{clean_lane}/"
    allowed_dir = eng_root / "evidence" / phase_slug / clean_lane

    targets, error = _child_target_paths(tool_name, args)
    if error is not None:
        return f"delegated child write blocked: {error}; write under {allowed_prefix}"

    verified = 0
    for raw_target in targets:
        cleaned = raw_target.strip().strip("\"'").replace("\\", "/")
        if not cleaned or cleaned == "/dev/null":
            continue
        if has_disallowed_path_syntax(cleaned):
            return (
                "delegated child write blocked: alternate data streams, drive-relative paths, "
                "and device-namespace paths are not allowed "
                f"({cleaned!r}); write under {allowed_prefix}"
            )
        candidate = Path(cleaned)
        if not candidate.is_absolute():
            try:
                cwd_resolved = Path.cwd().resolve()
            except (OSError, RuntimeError, ValueError):
                return (
                    "delegated child write blocked: relative path cannot be verified "
                    f"because cwd could not be resolved; write under {allowed_prefix}"
                )
            if cwd_resolved != eng_root:
                return (
                    "delegated child write blocked: relative path is not allowed when cwd "
                    f"({cwd_resolved}) does not match engagement root ({eng_root}); "
                    f"write using an absolute path under {allowed_prefix}"
                )
            raw_abs = eng_root / candidate
        else:
            raw_abs = candidate
        if _has_symlink_component(raw_abs, eng_root, eng_unresolved):
            return (
                "delegated child write blocked: symlinks are not allowed; "
                f"write directly under {allowed_prefix}"
            )
        try:
            resolved = raw_abs.resolve()
        except (OSError, RuntimeError, ValueError):
            return (
                "delegated child write blocked: destination path could not be resolved; "
                f"write under {allowed_prefix}"
            )
        if resolved.is_relative_to(allowed_dir) and resolved != allowed_dir:
            verified += 1
            continue
        try:
            rel = resolved.relative_to(eng_root).as_posix()
        except ValueError:
            rel = ""
        if rel:
            rel_lower = _normalize_relpath_for_match(rel)
            if rel_lower in _PROTECTED_ORCHESTRATOR_RELPATHS or rel_lower.startswith(
                "evidence/executions/"
            ):
                hint = _ORCHESTRATOR_BLOCKED_RELPATHS.get(rel_lower)
                tool_guidance = f"use {hint}" if hint else "use the matching violin_* tool"
                return (
                    f"delegated child write blocked for orchestrator-owned file {rel!r}; "
                    f"{tool_guidance} or write under {allowed_prefix}"
                )
            parts = rel.split("/")
            if len(parts) >= 3 and parts[0].lower() == "evidence" and parts[2] != clean_lane:
                return (
                    f"delegated child write blocked: lane {clean_lane!r} cannot write into "
                    f"another lane's evidence directory {parts[2]!r}; write under {allowed_prefix}"
                )
        return (
            f"delegated child write blocked: path {rel or cleaned!r} is outside allowed lane "
            f"directory {allowed_prefix}; write under {allowed_prefix}"
        )

    if verified == 0:
        return (
            "delegated child write blocked: missing explicit destination path; "
            f"write under {allowed_prefix}"
        )
    return None


def _check_orchestrator_relpath(
    tool_name: str,
    rel: str,
    phase_key: str,
) -> str | None:
    rel_lower = _normalize_relpath_for_match(rel)
    if rel_lower in _ORCHESTRATOR_ALLOWLIST_RELPATHS:
        return None
    if rel_lower == "scope/scope.yaml":
        if phase_key == Phase.SCOPING.value:
            return None
        phase_label = phase_key or "unknown"
        return (
            "orchestrator write blocked for scope/scope.yaml: it may only be edited during "
            f"SCOPING (current phase: {phase_label}); ask the operator before re-scoping"
        )
    if rel_lower in _ORCHESTRATOR_BLOCKED_RELPATHS:
        guidance = _ORCHESTRATOR_BLOCKED_RELPATHS[rel_lower]
        return (
            f"orchestrator write blocked for guard-owned file {rel!r}; "
            f"use {guidance} instead of {tool_name}"
        )
    if rel_lower.startswith("evidence/executions/"):
        return (
            f"orchestrator write blocked for guard-owned receipt {rel!r}; "
            f"use Violin guard execution tools (violin_exec / execute_code) instead of {tool_name}"
        )
    return None


def check_orchestrator_state_write(
    tool_name: str,
    args: Any,
    *,
    eng_dir: str | Path = "",
    current_phase: str = "",
) -> str | None:
    """Block raw orchestrator writes to guard-owned files and ``scope.yaml`` outside SCOPING."""
    if tool_name not in _WRITE_GUARD_TOOLS:
        return None
    if not isinstance(args, dict):
        return "orchestrator write blocked: malformed tool arguments"

    raw_eng_dir = str(eng_dir or "").strip()
    eng_root: Path | None = None
    if raw_eng_dir:
        roots = _resolve_eng_root(raw_eng_dir)
        if roots is None:
            return "orchestrator write blocked: engagement directory could not be resolved"
        eng_root = roots[0]

    targets, _, error = _extract_candidate_paths(
        args, strict=True, scan_content_headers=(tool_name == "patch")
    )
    if error is not None:
        return f"orchestrator write blocked: {error}"

    phase_key = canonical_phase_key(current_phase)
    for raw_target in targets:
        cleaned = raw_target.strip().strip("\"'").replace("\\", "/")
        if not cleaned or cleaned == "/dev/null":
            continue
        if has_disallowed_path_syntax(cleaned):
            return (
                "orchestrator write blocked: alternate data streams, drive-relative paths, "
                f"and device-namespace paths are not allowed ({cleaned!r})"
            )
        candidate = Path(cleaned)
        if candidate.is_absolute():
            abs_candidates = [candidate]
        else:
            try:
                cwd_resolved = Path.cwd().resolve()
            except (OSError, RuntimeError, ValueError):
                return "orchestrator write blocked: destination path could not be resolved"
            abs_candidates = []
            if eng_root is not None:
                abs_candidates.append(eng_root / candidate)
            cwd_candidate = cwd_resolved / candidate
            if cwd_candidate not in abs_candidates:
                abs_candidates.append(cwd_candidate)

        for raw_abs in abs_candidates:
            try:
                resolved = raw_abs.resolve()
            except (OSError, RuntimeError, ValueError):
                return "orchestrator write blocked: destination path could not be resolved"
            check_root = eng_root
            rel = ""
            if check_root is not None:
                try:
                    rel = resolved.relative_to(check_root).as_posix()
                except ValueError:
                    check_root = _infer_eng_root(resolved)
                    if check_root is not None:
                        try:
                            rel = resolved.relative_to(check_root).as_posix()
                        except ValueError:
                            rel = ""
            else:
                check_root = _infer_eng_root(resolved)
                if check_root is not None:
                    try:
                        rel = resolved.relative_to(check_root).as_posix()
                    except ValueError:
                        rel = ""
            if not rel:
                continue
            blocked = _check_orchestrator_relpath(tool_name, rel, phase_key)
            if blocked:
                return blocked
    return None


_GUARD_STATE_FILENAMES = frozenset({"hypotheses.md", "ptt.md"})
_V4A_UPDATE_RE = re.compile(r"^\*\*\*[ \t]*(?:Update|Delete|Add)[ \t]+File:[ \t]*(.+?)[ \t]*$")
_V4A_MOVE_FILE_RE = re.compile(
    r"^\*\*\*[ \t]*Move[ \t]+File:[ \t]*(.+?)(?:[ \t]*->[ \t]*(.+?))?[ \t]*$"
)
_V4A_MOVE_TO_RE = re.compile(r"^\*\*\*[ \t]*Move[ \t]+to:[ \t]*(.+?)[ \t]*$")
_V4A_BOUNDARY_RE = re.compile(r"^\*\*\*[ \t]*(?:Begin|End)[ \t]+Patch[ \t]*$")
_DIFF_GIT_RE = re.compile(
    r'^diff[ \t]+--git[ \t]+("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|\S+)'
    r'[ \t]+("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|\S+)[ \t]*$'
)
_RENAME_COPY_RE = re.compile(r"^(?:rename|copy)[ \t]+(from|to)[ \t]+(.+?)[ \t]*$")
_UNIFIED_MINUS_RE = re.compile(r"^---[ \t]+([^\t\r\n]+?)(?:[ \t]*\t.*)?[ \t]*$")
_UNIFIED_PLUS_RE = re.compile(r"^\+\+\+[ \t]+([^\t\r\n]+?)(?:[ \t]*\t.*)?[ \t]*$")
_UNIFIED_HUNK_RE = re.compile(r"^@@[ \t]+-\d+(?:,(\d+))?[ \t]+\+\d+(?:,(\d+))?[ \t]+@@")
_V4A_HUNK_RE = re.compile(r"^@@(?:[ \t].*)?$")


def _strip_diff_header_prefix(raw_path: str, prefix: str) -> str:
    """Strip quotes and optional git ``a/`` or ``b/`` prefix from a diff-header path."""
    cleaned = raw_path.strip().strip("\"'")
    if prefix and cleaned.startswith(prefix):
        return cleaned[len(prefix) :]
    return cleaned


def _extract_patch_header_paths(text: str) -> list[str]:
    """Parse V4A and unified/git diff file headers statefully, ignoring hunk bodies."""
    paths: list[str] = []
    in_v4a = False
    in_diff_header = False
    in_hunk = False
    at_file_start = True
    remaining_old = 0
    remaining_new = 0
    pending_minus: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")

        if _V4A_BOUNDARY_RE.match(line):
            in_v4a = False
            in_diff_header = False
            in_hunk = False
            at_file_start = True
            remaining_old = 0
            remaining_new = 0
            pending_minus = None
            continue

        match = _V4A_UPDATE_RE.match(line)
        if match:
            value = match.group(1).strip()
            if value:
                paths.append(value)
            in_v4a = True
            in_diff_header = False
            in_hunk = False
            at_file_start = False
            remaining_old = 0
            remaining_new = 0
            pending_minus = None
            continue

        match = _V4A_MOVE_FILE_RE.match(line)
        if match:
            for group in match.groups():
                if group and group.strip():
                    paths.append(group.strip())
            in_v4a = True
            in_diff_header = False
            in_hunk = False
            at_file_start = False
            remaining_old = 0
            remaining_new = 0
            pending_minus = None
            continue

        match = _V4A_MOVE_TO_RE.match(line)
        if match:
            value = match.group(1).strip()
            if value:
                paths.append(value)
            in_v4a = True
            in_diff_header = False
            in_hunk = False
            at_file_start = False
            remaining_old = 0
            remaining_new = 0
            pending_minus = None
            continue

        match = _DIFF_GIT_RE.match(line)
        if match:
            paths.append(_strip_diff_header_prefix(match.group(1), "a/"))
            paths.append(_strip_diff_header_prefix(match.group(2), "b/"))
            in_v4a = False
            in_diff_header = True
            in_hunk = False
            at_file_start = False
            remaining_old = 0
            remaining_new = 0
            pending_minus = None
            continue

        if in_hunk:
            if in_v4a:
                continue
            if line.startswith(" "):
                remaining_old = max(0, remaining_old - 1)
                remaining_new = max(0, remaining_new - 1)
            elif line.startswith("-"):
                remaining_old = max(0, remaining_old - 1)
            elif line.startswith("+"):
                remaining_new = max(0, remaining_new - 1)
            elif line.startswith("\\"):
                continue
            if remaining_old == 0 and remaining_new == 0:
                in_hunk = False
                in_diff_header = False
                at_file_start = True
            continue

        hunk_match = _UNIFIED_HUNK_RE.match(line)
        if hunk_match:
            remaining_old = int(hunk_match.group(1)) if hunk_match.group(1) is not None else 1
            remaining_new = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            in_hunk = True
            in_diff_header = False
            at_file_start = False
            pending_minus = None
            if remaining_old == 0 and remaining_new == 0:
                in_hunk = False
                at_file_start = True
            continue

        if _V4A_HUNK_RE.match(line):
            in_hunk = True
            in_diff_header = False
            at_file_start = False
            pending_minus = None
            continue

        if in_v4a:
            continue

        match = _RENAME_COPY_RE.match(line)
        if match:
            direction = match.group(1)
            prefix = "a/" if direction == "from" else "b/"
            cleaned = _strip_diff_header_prefix(match.group(2), prefix)
            if cleaned:
                paths.append(cleaned)
            in_diff_header = True
            at_file_start = False
            pending_minus = None
            continue

        if pending_minus is not None:
            plus_match = _UNIFIED_PLUS_RE.match(line)
            if plus_match:
                paths.append(pending_minus)
                paths.append(_strip_diff_header_prefix(plus_match.group(1), "b/"))
                pending_minus = None
                in_diff_header = True
                at_file_start = False
                continue
            pending_minus = None

        if in_diff_header or at_file_start:
            minus_match = _UNIFIED_MINUS_RE.match(line)
            if minus_match:
                cleaned = _strip_diff_header_prefix(minus_match.group(1), "a/")
                if in_diff_header:
                    if cleaned:
                        paths.append(cleaned)
                else:
                    pending_minus = cleaned or None
                continue
            if in_diff_header:
                plus_match = _UNIFIED_PLUS_RE.match(line)
                if plus_match:
                    cleaned = _strip_diff_header_prefix(plus_match.group(1), "b/")
                    if cleaned:
                        paths.append(cleaned)
                    continue
        if line.strip():
            at_file_start = False

    return [p for p in paths if p]


def _extract_candidate_paths(
    args: dict[str, Any], *, strict: bool, scan_content_headers: bool = True
) -> tuple[list[str], str, str | None]:
    """Collect file paths referenced by patch/child-write tool arguments.

    ``strict=True`` (patch gate) fails closed: a wrongly-typed path argument
    yields an error message, and only non-empty patch text is scanned.
    ``strict=False`` (delegated child) silently skips malformed entries.
    Returns ``(targets, patch_text, error)``; ``patch_text`` feeds patch mode's
    ambiguous-payload fallback and ``error`` is non-None only in strict mode.
    """
    targets: list[str] = []
    for key in _PATH_ARG_KEYS:
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            targets.append(raw.strip())
        elif strict and raw is not None and not isinstance(raw, str):
            return (
                [],
                "",
                f"refusing malformed patch call: {key!r} must be a string path; "
                "use violin_record_hypothesis or violin_record_ptt for engagement state",
            )

    for list_key in ("files", "edits"):
        list_val = args.get(list_key)
        if strict and list_val is not None and not isinstance(list_val, list):
            return (
                [],
                "",
                f"refusing malformed patch call: {list_key!r} must be a list; "
                "use violin_record_hypothesis or violin_record_ptt for engagement state",
            )
        for item in list_val if isinstance(list_val, list) else ():
            if isinstance(item, str) and item.strip():
                targets.append(item.strip())
            elif isinstance(item, dict):
                found_path = False
                for path_key in _PATH_ARG_KEYS:
                    nested = item.get(path_key)
                    if isinstance(nested, str) and nested.strip():
                        targets.append(nested.strip())
                        found_path = True
                    elif strict and nested is not None and not isinstance(nested, str):
                        return (
                            [],
                            "",
                            f"refusing malformed patch call: {list_key} entry {path_key!r} "
                            "must be a string path; use violin_record_hypothesis or "
                            "violin_record_ptt for engagement state",
                        )
                if strict and list_key == "files" and not found_path:
                    return (
                        [],
                        "",
                        "refusing malformed patch call: files entry is missing a string path; "
                        "use violin_record_hypothesis or violin_record_ptt for engagement state",
                    )
            elif strict:
                return (
                    [],
                    "",
                    f"refusing malformed patch call: {list_key} entries must be strings or mappings",
                )

    patch_text = ""
    for key in ("patch", "diff", "content", "input"):
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            patch_text += "\n" + raw
            if scan_content_headers and key in ("patch", "diff"):
                targets.extend(_extract_patch_header_paths(raw))
        elif strict and raw is not None and not isinstance(raw, str):
            return (
                [],
                "",
                f"refusing malformed patch call: {key!r} must be a string; "
                "use violin_record_hypothesis or violin_record_ptt for engagement state",
            )
    return targets, patch_text, None


def _guard_state_name(target: Path) -> str | None:
    name = os.path.normcase(_normalize_segment(target.name))
    if name in _GUARD_STATE_FILENAMES:
        return name
    name = os.path.normcase(_normalize_segment(target.resolve().name))
    return name if name in _GUARD_STATE_FILENAMES else None


def check_state_file_patch(args: Any) -> str | None:
    """Block unguarded ``patch`` edits targeting ``hypotheses.md`` or ``state/ptt.md``.

    Fail closed whenever a patch target (or ambiguous/malformed patch payload
    referencing a guard-owned state file) would mutate guard-managed state outside
    ``violin_record_hypothesis`` / ``violin_record_board_log`` / ``violin_record_ptt``.
    """
    if not isinstance(args, dict):
        return (
            "refusing malformed patch call: patch arguments must be a mapping; "
            "use violin_record_hypothesis or violin_record_ptt for engagement state"
        )

    mode = args.get("mode")
    if mode is not None and not isinstance(mode, str):
        return (
            "refusing malformed patch call: 'mode' must be a string; "
            "use violin_record_hypothesis or violin_record_ptt for engagement state"
        )

    targets, patch_text, error = _extract_candidate_paths(args, strict=True)
    if error is not None:
        return error

    for candidate in targets:
        cleaned = candidate.strip().strip("\"'").replace("\\", "/")
        if not cleaned or cleaned == "/dev/null":
            continue
        try:
            name = _guard_state_name(Path(cleaned))
        except (OSError, RuntimeError, ValueError):
            return "refusing patch: the destination could not be resolved"
        if name is None:
            continue
        if name == "hypotheses.md":
            return (
                "refusing to patch hypotheses.md directly: it is a guard-owned board. "
                "Use violin_record_hypothesis (or violin_record_board_log) instead of patch"
            )
        return (
            "refusing to patch state/ptt.md directly: it is a guard-owned task tree. "
            "Use violin_record_ptt (or violin_review_batch) instead of patch"
        )

    if not targets and any(name in patch_text for name in _GUARD_STATE_FILENAMES):
        return (
            "refusing ambiguous patch targeting guard-owned state: missing explicit file path; "
            "use violin_record_hypothesis or violin_record_ptt instead"
        )
    return None


def check_state_file_write(
    path: str | Path,
    content: str,
    *,
    confirm: bool = False,
) -> str | None:
    """Return a block reason if writing ``content`` to ``path`` drops records.

    ``None`` means the write is safe (or the file is not guard-owned). The check
    is fail-closed: a board that cannot be parsed counts as protected.
    """
    if confirm:
        return None
    if not isinstance(path, (str, Path)):
        return "refusing malformed write_file call: path must be a string path"
    target = Path(path)
    try:
        name = _guard_state_name(target)
    except (OSError, RuntimeError, ValueError):
        return "refusing write_file call: the destination could not be resolved"
    if name is not None and not isinstance(content, str):
        return f"refusing to overwrite {target.name}: content must be text"
    if name == "hypotheses.md":
        return _check_hypothesis_board_write(target, content)
    if name == "ptt.md":
        return _check_ptt_write(target, content)
    return None


def _check_hypothesis_board_write(target: Path, content: str) -> str | None:
    if not target.exists():
        return None
    try:
        existing = hypotheses.parse_hypotheses(target)
    except (ValueError, OSError) as exc:
        return (
            f"refusing to overwrite {target.name}: the existing board cannot be parsed "
            f"({exc}); repair it with violin_record_hypothesis or pass explicit confirmation"
        )
    existing_ids = {record.id for record in existing}
    if not existing_ids:
        return None
    try:
        incoming = hypotheses.parse_hypotheses_from_text(content)
    except ValueError as exc:
        return (
            f"refusing to overwrite {target.name}: the new content is not a valid canonical "
            f"board ({exc}); this write would discard guard-written record(s) "
            f"{_format_ids(existing_ids)}. Preserve them and use the canonical "
            "'### H-<number>: <title>' shape"
        )
    discarded = sorted(existing_ids - {record.id for record in incoming})
    if discarded:
        return (
            f"refusing to overwrite {target.name}: it would discard guard-written "
            f"record(s) {', '.join(f'H-{identifier}' for identifier in discarded)}. Preserve "
            "the existing records in the new content, update them with "
            "violin_record_hypothesis, or pass explicit confirmation"
        )
    return None


def _check_ptt_write(target: Path, content: str) -> str | None:
    if not target.exists():
        return None
    try:
        existing_text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return f"refusing to overwrite {target.name}: existing file unreadable ({exc})"
    if not existing_text.strip():
        return None
    existing_ids = {task.id for task in ptt.parse_ptt_from_text(existing_text)}
    if not existing_ids:
        return (
            f"refusing to overwrite {target.name}: the existing task tree cannot be parsed as "
            "canonical phase tables; update it with violin_record_ptt or pass explicit confirmation"
        )
    incoming_ids = {task.id for task in ptt.parse_ptt_from_text(content)}
    if not incoming_ids:
        return (
            f"refusing to overwrite {target.name}: the new content contains no canonical PTT "
            f"phase tables and would drop guard-managed task(s) {', '.join(sorted(existing_ids))}. "
            "Preserve the existing tables, update them with violin_record_ptt, or pass explicit confirmation"
        )
    discarded = sorted(existing_ids - incoming_ids)
    if discarded:
        return (
            f"refusing to overwrite {target.name}: it would drop guard-managed task(s) "
            f"{', '.join(discarded)}. Preserve the existing rows, update them with "
            "violin_record_ptt, or pass explicit confirmation"
        )
    return None


def _format_ids(identifiers: set[str]) -> str:
    return ", ".join(f"H-{identifier}" for identifier in sorted(identifiers))
