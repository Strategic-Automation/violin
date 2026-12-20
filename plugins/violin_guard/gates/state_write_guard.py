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

import re
from pathlib import Path
from typing import Any

from ..core.engagement import hypotheses, ptt

__all__ = ["check_state_file_patch", "check_state_file_write"]

_GUARD_STATE_FILENAMES = frozenset({"hypotheses.md", "ptt.md"})
_PATCH_FILE_HEADER_RE = re.compile(
    r"^(?:"
    r"\*\*\*[ \t]*(?:Update|Delete|Add)[ \t]+File:[ \t]*(.+?)"
    r"|\*\*\*[ \t]*Move[ \t]+File:[ \t]*(.+?)(?:[ \t]*->[ \t]*(.+?))?"
    r"|\*\*\*[ \t]*Move[ \t]+to:[ \t]*(.+?)"
    r"|diff[ \t]+--git[ \t]+(?:a/)?(\S+)[ \t]+(?:b/)?(\S+)"
    r"|(?:rename|copy)[ \t]+(?:from|to)[ \t]+(.+?)"
    r"|---[ \t]+(?:a/)?([^\t\r\n]+?)(?:[ \t]*\t.*)?"
    r"|\+\+\+[ \t]+(?:b/)?([^\t\r\n]+?)(?:[ \t]*\t.*)?"
    r")[ \t\r]*$",
    re.MULTILINE,
)


def _is_guard_state_target(candidate: str) -> bool:
    cleaned = candidate.strip().strip("\"'").replace("\\", "/")
    if not cleaned or cleaned == "/dev/null":
        return False
    name = Path(cleaned).name
    if name == "hypotheses.md":
        return True
    if name == "ptt.md":
        parts = [part for part in cleaned.split("/") if part and part != "."]
        return len(parts) == 1 or "state" in parts[:-1]
    return False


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

    targets: list[str] = []
    for key in ("path", "file_path", "target", "file"):
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            targets.append(raw.strip())
        elif raw is not None and not isinstance(raw, str):
            return (
                f"refusing malformed patch call: {key!r} must be a string path; "
                "use violin_record_hypothesis or violin_record_ptt for engagement state"
            )

    files_arg = args.get("files")
    if files_arg is not None:
        if not isinstance(files_arg, list):
            return (
                "refusing malformed patch call: 'files' must be a list; "
                "use violin_record_hypothesis or violin_record_ptt for engagement state"
            )
        for item in files_arg:
            if isinstance(item, str) and item.strip():
                targets.append(item.strip())
            elif isinstance(item, dict):
                nested = item.get("path") or item.get("file_path")
                if isinstance(nested, str) and nested.strip():
                    targets.append(nested.strip())
                else:
                    return (
                        "refusing malformed patch call: files entry is missing a string path; "
                        "use violin_record_hypothesis or violin_record_ptt for engagement state"
                    )
            else:
                return "refusing malformed patch call: files entries must be strings or mappings"

    patch_text = ""
    for key in ("patch", "diff", "content", "input"):
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            patch_text += "\n" + raw
            for match in _PATCH_FILE_HEADER_RE.finditer(raw):
                for group in match.groups():
                    if group and group.strip():
                        targets.append(group.strip())
        elif raw is not None and not isinstance(raw, str):
            return (
                f"refusing malformed patch call: {key!r} must be a string; "
                "use violin_record_hypothesis or violin_record_ptt for engagement state"
            )

    for candidate in targets:
        if _is_guard_state_target(candidate):
            name = Path(candidate.strip().strip("\"'").replace("\\", "/")).name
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
    target = Path(path)
    if confirm:
        return None
    if target.name == "hypotheses.md":
        return _check_hypothesis_board_write(target, content)
    if target.name == "ptt.md":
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
    except OSError as exc:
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
