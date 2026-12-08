"""Source-positioned Markdown block structure used by guard documents."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from markdown_it import MarkdownIt

_UNESCAPED_PIPE_RE = re.compile(r"(\\*)(\|)")


@dataclass(frozen=True)
class MarkdownBlock:
    """One structural block mapped back to its original source lines."""

    kind: str
    start: int
    end: int
    level: int = 0
    text: str = ""


def iter_markdown_blocks(source: str) -> Iterator[MarkdownBlock]:
    """Yield headings, tables, and protected blocks with source line ranges.

    Parser maps are half-open line ranges. The parser normalizes newline spelling
    internally, but line indexes remain usable against ``source.splitlines()``; callers
    must splice the original text rather than render these tokens back to Markdown.
    """

    parser = MarkdownIt("commonmark", {"html": True}).enable("table")
    tokens = parser.parse(source)
    for index, token in enumerate(tokens):
        if token.map is None or len(token.map) != 2:
            continue
        start, end = int(token.map[0]), int(token.map[1])
        if token.type == "heading_open" and token.level == 0:
            inline = tokens[index + 1] if index + 1 < len(tokens) else None
            if inline is not None and inline.type == "inline":
                yield MarkdownBlock(
                    "heading", start, end, int(token.tag.removeprefix("h")), inline.content.strip()
                )
        elif token.type == "table_open" and token.level == 0:
            yield MarkdownBlock("table", start, end)
        elif token.type in {"fence", "code_block", "html_block"}:
            yield MarkdownBlock("protected", start, end)
        elif token.type == "inline" and any(
            child.type == "html_inline" and child.content.startswith("<!--")
            for child in token.children or ()
        ):
            # Inline HTML comments have no independent block token. Protect their
            # containing source line so comment examples cannot become records.
            yield MarkdownBlock("protected", start, end)


def read_markdown(path: Path) -> str:
    """Read UTF-8 Markdown without universal-newline conversion."""
    with path.open("r", encoding="utf-8", newline="") as source_file:
        return source_file.read()


def escape_table_cell(value: str) -> str:
    """Collapse newlines and escape unescaped pipes for a Markdown table cell."""
    single_line = " ".join(str(value).splitlines()).strip()
    return _UNESCAPED_PIPE_RE.sub(
        lambda match: match.group(1) + (r"\|" if len(match.group(1)) % 2 == 0 else "|"),
        single_line,
    )


def pipe_positions(line: str) -> list[int]:
    """Return indices of unescaped pipe delimiters in a Markdown table row."""
    positions: list[int] = []
    backslashes = 0
    for index, character in enumerate(line):
        if character == "|" and backslashes % 2 == 0:
            positions.append(index)
        if character == "\\":
            backslashes += 1
        else:
            backslashes = 0
    return positions


def pipe_cells(line: str) -> list[str]:
    """Return stripped cell values between unescaped pipe delimiters."""
    separators = pipe_positions(line)
    if len(separators) < 2:
        return []
    return [
        line[start + 1 : end].strip()
        for start, end in zip(separators, separators[1:], strict=False)
    ]


def update_pipe_row(line: str, updates: dict[int, str], *, min_columns: int = 1) -> str:
    """Replace selected pipe-table cells in place while preserving all other cells."""
    separators = pipe_positions(line)
    cell_count = len(separators) - 1
    if cell_count < min_columns:
        raise ValueError(f"table row must contain at least {min_columns} columns")
    if not updates:
        return line
    for cell_index in updates:
        if cell_index < 0 or cell_index >= cell_count:
            raise ValueError(f"table cell index {cell_index} out of range for {cell_count} columns")

    result = line
    for cell_index in sorted(updates, reverse=True):
        value = updates[cell_index]
        raw_start = separators[cell_index] + 1
        raw_end = separators[cell_index + 1]
        content_start = raw_start
        content_end = raw_end
        while content_start < content_end and result[content_start].isspace():
            content_start += 1
        while content_end > content_start and result[content_end - 1].isspace():
            content_end -= 1
        if content_start < content_end:
            if value:
                result = result[:content_start] + value + result[content_end:]
            else:
                result = result[:raw_start] + " " + result[raw_end:]
        else:
            replacement = f" {value} " if value else " "
            result = result[:raw_start] + replacement + result[raw_end:]
    return result
