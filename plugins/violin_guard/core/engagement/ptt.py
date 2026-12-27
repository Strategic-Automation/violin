"""PTT (Pentesting Task Tree) parsing, validation, and mutation.

Pure functions — no subprocess.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ...core.engagement.markdown_structure import (
    MarkdownBlock,
    escape_table_cell,
    iter_markdown_blocks,
    pipe_cells,
    pipe_positions,
    read_markdown,
    update_pipe_row,
)
from ...core.engagement.phases import Phase, canonical_phase_key, normalize_phase
from ..results import GuardResult
from .storage import atomic_text, lock_file, read_text_retry, resolve_eng_dir

__all__ = [
    "PttTask",
    "PttValidationResult",
    "TASK_ID_RE",
    "allocate_and_create_task",
    "parse_ptt",
    "parse_ptt_from_text",
    "validate_ptt",
    "find_active_task",
    "find_task_by_id",
    "resolve_lane_task",
    "task_matches_phase",
    "update_task",
    "update_tasks",
    "sync_ptt",
]


TASK_ID_RE = re.compile(r"^PT-[\w-]+$")
_PAREN_SPLIT_RE = re.compile(r"\s*\(")

# Canonical status tokens accepted by the guard.
_VALID_STATUSES = ("[ ]", "[~]", "[x]", "[!]", "[-]")


@dataclass
class PttTask:
    id: str
    status: str
    title: str
    note: str = ""
    updated: str = ""
    phase: str = ""

    def to_markdown(self) -> str:
        return f"| {self.id} | {self.status} | {self.title} | {self.note} |"


@dataclass
class PttValidationResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    tasks: list[PttTask] = field(default_factory=list)
    active_task: str | None = None

    def add_error(self, msg: str) -> None:
        self.errors.append(msg)

    def add_warning(self, msg: str) -> None:
        self.warnings.append(msg)

    def exit_code(self) -> int:
        # Composition preserves the existing positional fields and serialized shape.
        return GuardResult(errors=self.errors, warnings=self.warnings).exit_code()


def parse_ptt_from_text(source: str) -> list[PttTask]:
    """Parse task rows from Markdown text inside recognized phase sections."""
    return [task for task, _line_index in _ptt_rows(source)]


def _parse_ptt_unlocked(path: Path) -> list[PttTask]:
    """Parse task rows without acquiring ``lock_file(path)``."""
    if not path.exists():
        return []
    return parse_ptt_from_text(read_text_retry(path))


def parse_ptt(path: Path) -> list[PttTask]:
    """Parse task rows from pipe tables inside recognized phase sections."""
    return _parse_ptt_unlocked(path)


def _phase_from_heading(heading_text: str, level: int) -> str | None:
    if level != 2 or not heading_text.casefold().startswith("phase:"):
        return None
    raw_phase = heading_text.partition(":")[2].strip()
    raw_phase = _PAREN_SPLIT_RE.split(raw_phase, maxsplit=1)[0].strip()
    return canonical_phase_key(raw_phase)


def _phase_tables(
    blocks: list[MarkdownBlock], lines: list[str]
) -> tuple[tuple[str, int, int], ...]:
    """Return real Markdown tables associated with their nearest level-two phase."""
    phase_tables: list[tuple[str, int, int]] = []
    phase_headings = [block for block in blocks if block.kind == "heading" and block.level <= 2]
    for table in (block for block in blocks if block.kind == "table"):
        table_start, table_end = table.start, table.end
        if not _is_task_table(lines, table_start, table_end):
            continue
        previous = next(
            (heading for heading in reversed(phase_headings) if heading.start < table_start),
            None,
        )
        if previous is None:
            continue
        phase = _phase_from_heading(previous.text, previous.level)
        if phase:
            phase_tables.append((phase, table_start, table_end))
    return tuple(phase_tables)


_pipe_cells = pipe_cells


def _is_task_table(lines: list[str], start: int, end: int) -> bool:
    if end - start < 2 or start + 1 >= len(lines):
        return False
    headers = [cell.casefold() for cell in _pipe_cells(lines[start])]
    divider = _pipe_cells(lines[start + 1])
    return (
        len(headers) >= 4
        and headers[:3] == ["id", "status", "task"]
        and all(re.fullmatch(r":?-{3,}:?", cell) for cell in divider)
        and len(divider) == len(headers)
    )


def _ptt_rows(source: str) -> list[tuple[PttTask, int]]:
    blocks = list(iter_markdown_blocks(source))
    lines = source.splitlines()
    rows: list[tuple[PttTask, int]] = []
    for phase, start, end in _phase_tables(blocks, lines):
        for line_index in range(start, min(end, len(lines))):
            cells = _pipe_cells(lines[line_index])
            if len(cells) < 4 or not TASK_ID_RE.fullmatch(cells[0]):
                continue
            rows.append(
                (
                    PttTask(
                        id=cells[0],
                        status=cells[1],
                        title=cells[2].replace(r"\|", "|"),
                        note=cells[-1].replace(r"\|", "|"),
                        phase=phase,
                    ),
                    line_index,
                )
            )
    return rows


def validate_ptt(
    tasks: list[PttTask], *, owned_active_tasks: set[str] | None = None
) -> PttValidationResult:
    """Validate PTT tasks.

    With no ``owned_active_tasks`` the single-lane contract holds: exactly one
    active ``[~]`` task is required. When ``owned_active_tasks`` is supplied
    (multi-lane mode) any number of concurrent lanes may hold an active task, but
    *every* ``[~]`` row's id must be owned by a lane or by the reviewing caller -
    an unowned extra active task is rejected fail-closed.
    """
    result = PttValidationResult(tasks=tasks)
    active_count = 0
    seen_ids = set()

    for task in tasks:
        if task.id in seen_ids:
            result.add_error(f"duplicate task ID: {task.id}")
        seen_ids.add(task.id)

        if task.status == "[~]":
            active_count += 1
            result.active_task = task.id
        elif task.status not in _VALID_STATUSES:
            valid = " ".join(_VALID_STATUSES)
            result.add_error(
                f"{task.id}: non-standard status '{task.status}'; valid statuses are "
                f"one of: {valid}. Use violin_record_ptt (or edit the phase table) to "
                "replace the status cell with one of those tokens."
            )

        if not task.title.strip():
            result.add_error(f"{task.id}: empty title")

    if owned_active_tasks is None:
        if active_count == 0:
            result.add_error(
                "no active task ([~]) — exactly one required; use violin_record_ptt to open or reuse one"
            )
        elif active_count > 1:
            result.add_error(f"multiple active tasks ({active_count}) — exactly one required")
    else:
        owned = {str(task_id) for task_id in owned_active_tasks}
        active_ids = [task.id for task in tasks if task.status == "[~]"]
        unowned = [task_id for task_id in active_ids if task_id not in owned]
        if not active_ids:
            result.add_error(
                "no active task ([~]) — at least one lane-owned active task is required"
            )
        if unowned:
            result.add_error(
                "active [~] task(s) not owned by an active lane: " + ", ".join(sorted(unowned))
            )

    return result


def find_task_by_id(tasks: list[PttTask], task_id: str) -> PttTask | None:
    """Return the task with the given id, or ``None`` when absent."""
    wanted = str(task_id or "").strip()
    if not wanted:
        return None
    for task in tasks:
        if task.id == wanted:
            return task
    return None


def find_active_task(tasks: list[PttTask]) -> PttTask | None:
    """Return the single active task ([~]) or None."""
    for task in tasks:
        if task.status == "[~]":
            return task
    return None


def resolve_lane_task(
    eng_dir: str | Path, lane_id: str, tasks: list[PttTask] | None = None
) -> PttTask | None:
    """Return the active PTT task for ``lane_id``.

    For non-default lanes, returns the task assigned to that lane in
    ``runtime.json["lanes"]`` (never falling back to another lane's task).
    For ``"default"``, returns the unowned active ``[~]`` task, or the sole
    active ``[~]`` task when only one exists.
    """
    from . import runtime

    root = resolve_eng_dir(eng_dir)
    all_tasks = tasks if tasks is not None else parse_ptt(root / "state" / "ptt.md")
    lane = runtime.normalize_lane(lane_id)
    if lane != runtime.DEFAULT_LANE:
        lane_info = runtime.get_lane(root, lane) or {}
        task_id = str(lane_info.get("task_id") or "").strip()
        if not task_id:
            return None
        return find_task_by_id(all_tasks, task_id)

    active_tasks = [task for task in all_tasks if task.status == "[~]"]
    if not active_tasks:
        return None
    if len(active_tasks) == 1:
        return active_tasks[0]
    active_lanes = runtime.list_active_lanes(root)
    owned_ids = {
        str(entry.get("task_id") or "").strip()
        for entry in active_lanes
        if str(entry.get("task_id") or "").strip()
    }
    unowned = [task for task in active_tasks if task.id not in owned_ids]
    if len(unowned) == 1:
        return unowned[0]
    return None


def task_matches_phase(task: PttTask, phase: Phase | str) -> bool:
    """Whether a task belongs to the requested execution phase."""
    requested = normalize_phase(phase) if isinstance(phase, str) else phase
    actual = normalize_phase(task.phase)
    return actual == requested


def update_tasks(path: Path, updates: dict[str, tuple[str, str]]) -> dict[str, PttTask]:
    """Validate and atomically update matching task rows, preserving other Markdown."""
    normalized: dict[str, tuple[str, str]] = {}
    for task_id, (status, note) in updates.items():
        status = status.strip()
        if status not in _VALID_STATUSES:
            raise ValueError(f"invalid PTT status {status!r}; expected one of {_VALID_STATUSES}")
        if "\n" in note or "\r" in note:
            raise ValueError("PTT note must be single-line")
        normalized[task_id] = (status, note.strip())

    path.parent.mkdir(parents=True, exist_ok=True)
    with lock_file(path):
        content = read_markdown(path) if path.exists() else ""
        lines = content.splitlines(keepends=True)
        row_indices: dict[str, int] = {}
        for task, line_index in _ptt_rows(content):
            if task.id in normalized:
                if task.id in row_indices:
                    raise ValueError(f"PTT task {task.id!r} appears in more than one phase table")
                row_indices[task.id] = line_index

        missing = sorted(set(normalized) - set(row_indices))
        if missing:
            raise ValueError(f"PTT task {missing[0]!r} not found; refusing to create it")

        for task_id, target_idx in row_indices.items():
            status, note = normalized[task_id]
            lines[target_idx] = _replace_task_row(lines[target_idx], status, note)

        candidate = _sync_summary_bullets(
            "".join(lines),
            {task.id: task.status for task, _ in _ptt_rows("".join(lines))},
        )
        candidate_tasks = [task for task, _ in _ptt_rows(candidate) if task.id in normalized]
        if len(candidate_tasks) != len(normalized) or any(
            (task.status, task.note) != normalized[task.id] for task in candidate_tasks
        ):
            raise ValueError("PTT update would lose a task or note; refusing to write")

        atomic_text(path, candidate)
        tasks = _parse_ptt_unlocked(path)
    result = {task.id: task for task in tasks if task.id in normalized}
    if len(result) != len(normalized):
        raise RuntimeError("internal error: updated PTT tasks were not found after rewrite")
    return result


_pipe_positions = pipe_positions


def _replace_pipe_cell(line: str, cell_index: int, value: str) -> str:
    separators = pipe_positions(line)
    if len(separators) < 5 or cell_index >= len(separators) - 1:
        raise ValueError("PTT row must contain an ID, status, task, and notes column")
    return update_pipe_row(line, {cell_index: value}, min_columns=4)


def _replace_task_row(line: str, status: str, note: str) -> str:
    """Replace the status and final notes cell without reformatting other source."""
    separators = _pipe_positions(line)
    cell_count = len(separators) - 1
    if cell_count < 4:
        raise ValueError("PTT row must contain at least four columns")
    updated = _replace_pipe_cell(line, 1, status)
    return _replace_pipe_cell(updated, cell_count - 1, escape_table_cell(note))


def update_task(path: Path, task_id: str, status: str, note: str) -> PttTask:
    """Validate and atomically update one PTT task row."""
    return update_tasks(path, {task_id: (status, note)})[task_id]


def _create_task_unlocked(
    path: Path, task_id: str, title: str, phase: str, note: str = ""
) -> PttTask:
    """Insert an explicitly requested untouched task without acquiring ``lock_file(path)``."""
    canonical_phase = normalize_phase(phase).value
    tasks = _parse_ptt_unlocked(path)
    if any(task.id == task_id for task in tasks):
        raise ValueError(f"PTT task {task_id!r} already exists")
    content = read_markdown(path) if path.exists() else "# Pentesting Task Tree\n"
    blocks = list(iter_markdown_blocks(content))
    phase_heading = next(
        (
            heading
            for heading in blocks
            if heading.kind == "heading"
            and heading.level == 2
            and _phase_from_heading(heading.text, heading.level) == canonical_phase
        ),
        None,
    )
    tables = [
        (start, end)
        for table_phase, start, end in _phase_tables(blocks, content.splitlines())
        if table_phase == canonical_phase
    ]
    if phase_heading is None:
        newline = "\r\n" if "\r\n" in content else "\n"
        clean_title = escape_table_cell(title)
        clean_note = escape_table_cell(note)
        separator = ""
        if content and not content.endswith(newline + newline):
            separator = newline if content.endswith(newline) else newline + newline
        addition = (
            separator
            + f"## Phase: {canonical_phase}{newline}{newline}"
            + "| ID | Status | Task | Notes |"
            + newline
            + "|---|---|---|---|"
            + newline
            + f"| {task_id} | [ ] | {clean_title} | {clean_note} |"
            + newline
        )
        candidate = content + addition
        candidate = _sync_summary_bullets(
            candidate,
            {task.id: task.status for task, _ in _ptt_rows(candidate)},
        )
        atomic_text(path, candidate)
        return next(task for task in _parse_ptt_unlocked(path) if task.id == task_id)
    if len(tables) != 1:
        raise ValueError(f"phase {canonical_phase} must contain exactly one Markdown task table")

    lines = content.splitlines(keepends=True)
    table_start, table_end = tables[0]
    header_line = lines[table_start]
    column_count = len(_pipe_positions(header_line)) - 1
    if column_count < 4:
        raise ValueError(f"phase {canonical_phase} task table must have at least four columns")

    def clean_cell(value: str) -> str:
        return escape_table_cell(value)

    cells = [task_id, "[ ]", clean_cell(title)]
    cells.extend([""] * (column_count - 4))
    cells.append(clean_cell(note))
    newline = "\r\n" if "\r\n" in content else "\n"
    if table_end > 0 and not lines[table_end - 1].endswith(("\n", "\r")):
        lines[table_end - 1] += newline
    lines.insert(table_end, "| " + " | ".join(cells) + " |" + newline)
    candidate = "".join(lines)
    candidate = _sync_summary_bullets(
        candidate,
        {task.id: task.status for task, _ in _ptt_rows(candidate)},
    )
    atomic_text(path, candidate)
    return next(task for task in _parse_ptt_unlocked(path) if task.id == task_id)


def create_task(path: Path, task_id: str, title: str, phase: str, note: str = "") -> PttTask:
    """Insert an explicitly requested untouched task into its canonical phase table."""
    if not TASK_ID_RE.fullmatch(task_id):
        raise ValueError("task id must use the PT- prefix")
    normalize_phase(phase)
    path.parent.mkdir(parents=True, exist_ok=True)
    with lock_file(path):
        return _create_task_unlocked(path, task_id, title, phase, note)


def allocate_and_create_task(
    path: Path, base_id: str, title: str, phase: str, note: str = ""
) -> PttTask:
    """Atomically allocate a free ``PT-`` task ID derived from ``base_id`` and insert it."""
    if not TASK_ID_RE.fullmatch(base_id):
        raise ValueError("task id must use the PT- prefix")
    normalize_phase(phase)
    path.parent.mkdir(parents=True, exist_ok=True)
    with lock_file(path):
        existing_ids = {task.id for task in _parse_ptt_unlocked(path)}
        candidate = base_id
        if candidate in existing_ids:
            for suffix in range(2, len(existing_ids) + 3):
                trial = f"{base_id}-{suffix}"
                if trial not in existing_ids:
                    candidate = trial
                    break
            else:
                raise RuntimeError(f"unable to allocate unique PTT task ID for {base_id}")
        return _create_task_unlocked(path, candidate, title, phase, note)


_SUMMARY_BULLET_RE = re.compile(
    r"^(?P<prefix>\s*-\s*)(?P<status>\[[ x~!-]\])(?P<rest>\s+(?P<id>PT-[\w-]+)\b.*)"
)


def _sync_summary_bullets(content: str, task_statuses: dict[str, str]) -> str:
    """Return ``content`` with top-level summary checklist items synced in memory."""
    if not task_statuses:
        return content
    lines = content.splitlines(keepends=True)
    blocks = list(iter_markdown_blocks(content))
    summary_end = min(
        (heading.start for heading in blocks if heading.kind == "heading" and heading.level >= 2),
        default=len(lines),
    )
    modified = False
    for i, line in enumerate(lines[:summary_end]):
        if any(block.kind == "protected" and block.start <= i < block.end for block in blocks):
            continue
        m = _SUMMARY_BULLET_RE.match(line)
        if m:
            t_id = m.group("id")
            if t_id in task_statuses:
                new_status = task_statuses[t_id]
                new_line = line[: m.start("status")] + new_status + line[m.end("status") :]
                if new_line != line:
                    lines[i] = new_line
                    modified = True
    return "".join(lines) if modified else content


def sync_ptt(path: Path) -> list[PttTask]:
    """Synchronize top-level summary checklist items (- [ ] PT-XXX) with table row statuses."""
    if not path.exists():
        return []
    with lock_file(path):
        tasks = _parse_ptt_unlocked(path)
        if not tasks:
            return []
        content = read_markdown(path)
        updated = _sync_summary_bullets(content, {task.id: task.status for task in tasks})
        if updated != content:
            atomic_text(path, updated)
            tasks = _parse_ptt_unlocked(path)
        return tasks
