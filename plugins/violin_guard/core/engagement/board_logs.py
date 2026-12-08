"""Structured updates for hypothesis-board Observations, Research Log, and Decoy Trail."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ...core.evidence.redaction import redact_single_line
from ..schema_base import MAX_RECORD_BATCH_SIZE
from ..schema_board_logs import (
    BOARD_LOG_PREFIXES,
    normalize_board_log_id,
    normalize_linked_hypotheses,
)
from . import hypotheses
from .markdown_structure import (
    MarkdownBlock,
    escape_table_cell,
    iter_markdown_blocks,
    pipe_cells,
    read_markdown,
    update_pipe_row,
)
from .state import atomic_text

__all__ = [
    "BoardLogResult",
    "record_board_logs",
]

_DIVIDER_CELL_RE = re.compile(r":?-{1,}:?")
_CANONICAL_HEADER_MAP: dict[str, str] = {
    "id": "id",
    "source": "source",
    "detail": "detail",
    "topic": "topic",
    "summary": "summary",
    "approach": "approach",
    "why killed": "why_killed",
    "why_killed": "why_killed",
    "evidence": "evidence",
    "linked hypotheses": "linked_hypotheses",
    "linked_hypotheses": "linked_hypotheses",
}


@dataclass(frozen=True)
class _SectionSpec:
    entry_kind: str
    section_label: str
    heading_re: re.Pattern[str]
    prefix: str
    headers: tuple[str, ...]
    fields: tuple[str, ...]
    required_fields: tuple[str, ...]


_SECTION_SPECS: dict[str, _SectionSpec] = {
    "observation": _SectionSpec(
        entry_kind="observation",
        section_label="Observations",
        heading_re=re.compile(r"^observations(?:\s*[\(\-—:].*)?$", re.IGNORECASE),
        prefix=BOARD_LOG_PREFIXES["observation"],
        headers=("ID", "Source", "Detail", "Linked Hypotheses"),
        fields=("id", "source", "detail", "linked_hypotheses"),
        required_fields=("source", "detail"),
    ),
    "research": _SectionSpec(
        entry_kind="research",
        section_label="Research Log",
        heading_re=re.compile(r"^research\s+log(?:\s*[\(\-—:].*)?$", re.IGNORECASE),
        prefix=BOARD_LOG_PREFIXES["research"],
        headers=("ID", "Topic", "Source", "Summary", "Linked Hypotheses"),
        fields=("id", "topic", "source", "summary", "linked_hypotheses"),
        required_fields=("topic", "source", "summary"),
    ),
    "decoy": _SectionSpec(
        entry_kind="decoy",
        section_label="Decoy Trail",
        heading_re=re.compile(r"^decoy\s+trail(?:\s*[\(\-—:].*)?$", re.IGNORECASE),
        prefix=BOARD_LOG_PREFIXES["decoy"],
        headers=("ID", "Approach", "Why Killed", "Evidence", "Linked Hypotheses"),
        fields=("id", "approach", "why_killed", "evidence", "linked_hypotheses"),
        required_fields=("approach", "why_killed"),
    ),
}


@dataclass(frozen=True)
class BoardLogResult:
    """Outcome for one recorded or updated board log entry."""

    index: int
    entry_kind: str
    id: str
    action: str


@dataclass(frozen=True)
class _PreparedEntry:
    index: int
    entry_kind: str
    explicit_id: str
    cells: dict[str, str]


@dataclass
class _SectionState:
    spec: _SectionSpec
    section_start: int
    section_end: int
    table_start: int | None
    table_end: int | None
    column_count: int
    field_columns: dict[str, int]
    existing_rows: dict[str, int]


def _sanitize_cell(value: str) -> str:
    """Redact credentials, collapse newlines, and escape pipe delimiters."""
    return escape_table_cell(redact_single_line(value))


def _entry_label(index: int, explicit_id: str, raw_id: Any) -> str:
    token = explicit_id or str(raw_id or "").strip()
    return f"entries[{index}] ({token})" if token else f"entries[{index}]"


def _prepare_entries(entries: Sequence[dict[str, Any]]) -> list[_PreparedEntry]:
    """Validate and sanitize all entries before touching any board structure."""
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)) or not entries:
        raise ValueError("at least one board log entry is required")
    if len(entries) > MAX_RECORD_BATCH_SIZE:
        raise ValueError(f"entries batch supports at most {MAX_RECORD_BATCH_SIZE} items")

    prepared: list[_PreparedEntry] = []
    seen_explicit: dict[tuple[str, str], int] = {}

    for index, raw_entry in enumerate(entries):
        if not isinstance(raw_entry, dict):
            raise ValueError(f"entries[{index}]: expected an object")
        entry_kind = str(raw_entry.get("entry_kind") or "").strip()
        spec = _SECTION_SPECS.get(entry_kind)
        if spec is None:
            raise ValueError(f"entries[{index}]: unsupported entry_kind {entry_kind!r}")

        raw_id = raw_entry.get("id", "")
        if not isinstance(raw_id, str):
            raise ValueError(f"entries[{index}]: id must be a string")
        try:
            explicit_id = normalize_board_log_id(entry_kind, raw_id)
        except ValueError as exc:
            raise ValueError(f"entries[{index}] (id={raw_id!r}): {exc}") from exc

        label = _entry_label(index, explicit_id, raw_id)
        if explicit_id:
            dup_key = (entry_kind, explicit_id)
            if dup_key in seen_explicit:
                raise ValueError(
                    f"{label}: duplicate explicit id in batch "
                    f"(already specified at entries[{seen_explicit[dup_key]}])"
                )
            seen_explicit[dup_key] = index

        cells: dict[str, str] = {}
        for field_name in spec.fields:
            if field_name == "id":
                continue
            if field_name == "linked_hypotheses":
                raw_links = raw_entry.get("linked_hypotheses", [])
                if not isinstance(raw_links, list) or not all(
                    isinstance(item, str) for item in raw_links
                ):
                    raise ValueError(f"{label}: linked_hypotheses must be a list of strings")
                try:
                    linked = normalize_linked_hypotheses(raw_links)
                except ValueError as exc:
                    raise ValueError(f"{label}: {exc}") from exc
                cells[field_name] = _sanitize_cell(", ".join(linked))
                continue

            raw_val = raw_entry.get(field_name, "")
            if not isinstance(raw_val, str):
                raise ValueError(f"{label}: {field_name} must be a string")
            if field_name in spec.required_fields and not raw_val.strip():
                raise ValueError(f"{label}: {field_name} must not be blank")
            sanitized = _sanitize_cell(raw_val)
            if field_name in spec.required_fields and not sanitized:
                raise ValueError(f"{label}: {field_name} must not be blank")
            cells[field_name] = sanitized

        prepared.append(
            _PreparedEntry(
                index=index,
                entry_kind=entry_kind,
                explicit_id=explicit_id,
                cells=cells,
            )
        )
    return prepared


def _is_pipe_bounded(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("|") and stripped.endswith("|")


def _parse_existing_table(
    spec: _SectionSpec,
    table: MarkdownBlock,
    raw_lines: list[str],
    context_label: str,
    heading_text: str,
) -> tuple[int, dict[str, int], dict[str, int]]:
    """Validate an existing Markdown table and map canonical columns and row IDs."""
    if table.end - table.start < 2 or table.start + 1 >= len(raw_lines):
        raise ValueError(
            f"{context_label}: malformed table in section '## {heading_text}' "
            f"near line {table.start + 1}"
        )
    header_line = raw_lines[table.start]
    divider_line = raw_lines[table.start + 1]
    if not (_is_pipe_bounded(header_line) and _is_pipe_bounded(divider_line)):
        raise ValueError(
            f"{context_label}: table header/divider in section '## {heading_text}' "
            "must use outer pipes"
        )
    headers = pipe_cells(header_line)
    divider = pipe_cells(divider_line)
    if len(headers) != len(divider) or not all(
        _DIVIDER_CELL_RE.fullmatch(cell) for cell in divider
    ):
        raise ValueError(f"{context_label}: malformed table divider in section '## {heading_text}'")

    field_columns: dict[str, int] = {}
    for col_index, raw_header in enumerate(headers):
        normalized = " ".join(raw_header.strip().casefold().replace("_", " ").split())
        canonical = _CANONICAL_HEADER_MAP.get(normalized)
        if canonical and canonical in spec.fields:
            if canonical in field_columns:
                raise ValueError(
                    f"{context_label}: duplicate column {raw_header!r} in section '## {heading_text}'"
                )
            field_columns[canonical] = col_index

    missing_columns = [field for field in spec.fields if field not in field_columns]
    if missing_columns:
        raise ValueError(
            f"{context_label}: table in section '## {heading_text}' is missing required "
            f"column(s): {', '.join(missing_columns)}"
        )

    id_col = field_columns["id"]
    existing_rows: dict[str, int] = {}
    for row_idx in range(table.start + 2, min(table.end, len(raw_lines))):
        row_line = raw_lines[row_idx]
        if not _is_pipe_bounded(row_line):
            raise ValueError(
                f"{context_label}: malformed table row on line {row_idx + 1} in section "
                f"'## {heading_text}'"
            )
        row_cells = pipe_cells(row_line)
        if len(row_cells) != len(headers):
            raise ValueError(
                f"{context_label}: table row on line {row_idx + 1} has {len(row_cells)} "
                f"column(s), expected {len(headers)}"
            )
        raw_row_id = row_cells[id_col].strip()
        if not raw_row_id:
            raise ValueError(
                f"{context_label}: table row on line {row_idx + 1} has a blank ID cell"
            )
        try:
            normalized_id = normalize_board_log_id(spec.entry_kind, raw_row_id)
        except ValueError as exc:
            raise ValueError(
                f"{context_label}: invalid row ID on line {row_idx + 1} ({raw_row_id!r}): {exc}"
            ) from exc
        if normalized_id in existing_rows:
            raise ValueError(
                f"{context_label}: duplicate row ID {normalized_id} in section '## {heading_text}'"
            )
        existing_rows[normalized_id] = row_idx

    return len(headers), field_columns, existing_rows


def _inspect_section(
    spec: _SectionSpec,
    first_entry: _PreparedEntry,
    board_name: str,
    headings: list[MarkdownBlock],
    tables: list[MarkdownBlock],
    protected: list[tuple[int, int]],
    raw_lines: list[str],
) -> _SectionState:
    """Locate and validate one target section and its optional existing pipe table."""
    label = f"entries[{first_entry.index}]" + (
        f" ({first_entry.explicit_id})" if first_entry.explicit_id else ""
    )
    matches = [
        heading
        for heading in headings
        if heading.level == 2 and spec.heading_re.fullmatch(heading.text.strip())
    ]
    if not matches:
        raise ValueError(
            f"{label}: missing required section '## {spec.section_label}' in {board_name}"
        )
    if len(matches) > 1:
        raise ValueError(
            f"{label}: {board_name} must contain exactly one '## {spec.section_label}' "
            f"section (found {len(matches)})"
        )

    heading = matches[0]
    section_start = heading.end
    section_end = next(
        (other.start for other in headings if other.start > heading.start and other.level <= 2),
        len(raw_lines),
    )

    section_tables = [table for table in tables if section_start <= table.start < section_end]
    if len(section_tables) > 1:
        raise ValueError(
            f"{label}: section '## {heading.text}' contains multiple tables; expected at most one"
        )

    for line_idx in range(section_start, min(section_end, len(raw_lines))):
        in_table = any(table.start <= line_idx < table.end for table in section_tables)
        in_protected = any(start <= line_idx < end for start, end in protected)
        if not in_table and not in_protected and raw_lines[line_idx].lstrip().startswith("|"):
            raise ValueError(
                f"{label}: malformed table syntax in section '## {heading.text}' "
                f"at line {line_idx + 1}"
            )

    if section_tables:
        table = section_tables[0]
        column_count, field_columns, existing_rows = _parse_existing_table(
            spec, table, raw_lines, label, heading.text
        )
        return _SectionState(
            spec=spec,
            section_start=section_start,
            section_end=section_end,
            table_start=table.start,
            table_end=table.end,
            column_count=column_count,
            field_columns=field_columns,
            existing_rows=existing_rows,
        )

    return _SectionState(
        spec=spec,
        section_start=section_start,
        section_end=section_end,
        table_start=None,
        table_end=None,
        column_count=len(spec.headers),
        field_columns={field: idx for idx, field in enumerate(spec.fields)},
        existing_rows={},
    )


def _allocate_ids(
    prepared: list[_PreparedEntry],
    sections: dict[str, _SectionState],
) -> list[tuple[_PreparedEntry, str, str]]:
    """Assign collision-free IDs and actions ('created'|'updated') for all entries."""
    reserved_by_kind: dict[str, set[str]] = {}
    next_numeric_by_kind: dict[str, int] = {}

    for entry_kind, state in sections.items():
        existing_ids = set(state.existing_rows)
        explicit_ids = {
            entry.explicit_id
            for entry in prepared
            if entry.entry_kind == entry_kind and entry.explicit_id
        }
        reserved_by_kind[entry_kind] = existing_ids | explicit_ids
        numeric_ids = [
            int(identifier.split("-", 1)[1])
            for identifier in existing_ids
            if identifier.split("-", 1)[1].isdigit()
        ]
        next_numeric_by_kind[entry_kind] = max(numeric_ids, default=0) + 1

    allocated: list[tuple[_PreparedEntry, str, str]] = []
    for entry in prepared:
        state = sections[entry.entry_kind]
        if entry.explicit_id:
            resolved_id = entry.explicit_id
            action = "updated" if resolved_id in state.existing_rows else "created"
            allocated.append((entry, resolved_id, action))
            continue

        reserved = reserved_by_kind[entry.entry_kind]
        next_num = next_numeric_by_kind[entry.entry_kind]
        candidate = f"{state.spec.prefix}{str(next_num).zfill(3)}"
        while candidate in reserved:
            next_num += 1
            candidate = f"{state.spec.prefix}{str(next_num).zfill(3)}"
        reserved.add(candidate)
        next_numeric_by_kind[entry.entry_kind] = next_num + 1
        allocated.append((entry, candidate, "created"))
    return allocated


def _format_row(state: _SectionState, resolved_id: str, cells: dict[str, str], newline: str) -> str:
    row = [""] * state.column_count
    row[state.field_columns["id"]] = resolved_id
    for field_name, value in cells.items():
        row[state.field_columns[field_name]] = value
    return "| " + " | ".join(row) + " |" + newline


def _section_insert_line(
    raw_lines: list[str],
    section_start: int,
    section_end: int,
    protected: list[tuple[int, int]],
) -> int:
    """Find the insertion index before trailing blank lines and horizontal rules."""
    content_end = min(section_end, len(raw_lines))
    while content_end > section_start:
        line_idx = content_end - 1
        if any(start <= line_idx < end for start, end in protected):
            break
        stripped = raw_lines[line_idx].strip()
        if not stripped or stripped == "---":
            content_end -= 1
            continue
        break
    return content_end


def _splice_board(
    source: str,
    sections: dict[str, _SectionState],
    allocated: list[tuple[_PreparedEntry, str, str]],
    protected: list[tuple[int, int]],
) -> str:
    """Apply all row replacements and table/row insertions to ``source`` in memory."""
    newline = "\r\n" if "\r\n" in source else "\n"
    raw_lines = source.splitlines()
    lines = source.splitlines(keepends=True)

    line_replacements: dict[int, str] = {}
    insertions: list[tuple[int, str]] = []
    created_by_kind: dict[str, list[tuple[_PreparedEntry, str]]] = {}

    for entry, resolved_id, action in allocated:
        state = sections[entry.entry_kind]
        if action == "updated":
            row_idx = state.existing_rows[resolved_id]
            updates = {state.field_columns["id"]: resolved_id}
            for field_name, value in entry.cells.items():
                updates[state.field_columns[field_name]] = value
            line_replacements[row_idx] = update_pipe_row(
                lines[row_idx], updates, min_columns=state.column_count
            )
        else:
            created_by_kind.setdefault(entry.entry_kind, []).append((entry, resolved_id))

    for entry_kind, created_items in created_by_kind.items():
        state = sections[entry_kind]
        rendered_rows = "".join(
            _format_row(state, resolved_id, entry.cells, newline)
            for entry, resolved_id in created_items
        )
        if state.table_end is not None:
            insert_idx = min(state.table_end, len(lines))
            prefix = ""
            if insert_idx > 0 and not lines[insert_idx - 1].endswith(("\n", "\r")):
                prefix = newline
            insertions.append((insert_idx, prefix + rendered_rows))
            continue

        insert_idx = _section_insert_line(
            raw_lines, state.section_start, state.section_end, protected
        )
        header_line = "| " + " | ".join(state.spec.headers) + " |" + newline
        divider_line = "|" + "|".join("---" for _ in state.spec.headers) + "|" + newline
        prefix = ""
        if insert_idx > 0:
            if not lines[insert_idx - 1].endswith(("\n", "\r")):
                prefix += newline
            if raw_lines[insert_idx - 1].strip():
                prefix += newline
        suffix = ""
        if insert_idx < len(raw_lines) and raw_lines[insert_idx].strip():
            suffix = newline
        insertions.append(
            (insert_idx, prefix + header_line + divider_line + rendered_rows + suffix)
        )

    insert_map: dict[int, list[str]] = {}
    for insert_idx, block in insertions:
        insert_map.setdefault(insert_idx, []).append(block)

    output: list[str] = []
    for idx in range(len(lines) + 1):
        if idx in insert_map:
            output.extend(insert_map[idx])
        if idx < len(lines):
            output.append(line_replacements.get(idx, lines[idx]))
    return "".join(output)


def record_board_logs(board_path: Path, entries: Sequence[dict[str, Any]]) -> list[BoardLogResult]:
    """Validate and atomically record structured log entries onto ``hypotheses.md``.

    All entries and required target sections (``Observations``, ``Research Log``,
    ``Decoy Trail``) are validated before any disk write. Hypothesis records,
    unrelated log rows, headings, and extra table columns are preserved.
    """
    prepared = _prepare_entries(entries)
    if not board_path.exists():
        first = prepared[0]
        spec = _SECTION_SPECS[first.entry_kind]
        raise ValueError(
            f"{_entry_label(first.index, first.explicit_id, '')}: {board_path.name} not found; "
            f"missing required section '## {spec.section_label}'"
        )

    source = read_markdown(board_path)
    existing_hypotheses = hypotheses.parse_hypotheses_from_text(source)

    blocks = list(iter_markdown_blocks(source))
    headings = [block for block in blocks if block.kind == "heading"]
    tables = [block for block in blocks if block.kind == "table"]
    protected = [(block.start, block.end) for block in blocks if block.kind == "protected"]
    raw_lines = source.splitlines()

    first_by_kind: dict[str, _PreparedEntry] = {}
    for item in prepared:
        first_by_kind.setdefault(item.entry_kind, item)

    sections = {
        entry_kind: _inspect_section(
            _SECTION_SPECS[entry_kind],
            first_entry,
            board_path.name,
            headings,
            tables,
            protected,
            raw_lines,
        )
        for entry_kind, first_entry in first_by_kind.items()
    }

    allocated = _allocate_ids(prepared, sections)
    candidate = _splice_board(source, sections, allocated, protected)

    # Verify hypothesis records remain completely untouched before persisting.
    if hypotheses.parse_hypotheses_from_text(candidate) != existing_hypotheses:
        raise ValueError(
            "board log update integrity check failed: hypothesis records changed unexpectedly; "
            "original board left untouched"
        )

    atomic_text(board_path, candidate)
    return [
        BoardLogResult(
            index=entry.index,
            entry_kind=entry.entry_kind,
            id=resolved_id,
            action=action,
        )
        for entry, resolved_id, action in allocated
    ]
