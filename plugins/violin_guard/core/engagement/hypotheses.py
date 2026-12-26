"""Hypothesis board parsing, validation, and mutation.

Canonical states: Candidate, Likely, Validated, Rejected.
Legacy aliases: Researching->Candidate, Verified->Validated.

Records are scope/phase bound: a hypothesis must carry a canonical status, a
valid phase, and a target that is in scope (audit P1-hyp).
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ...core.commands.targets import normalize_target
from ...core.engagement.markdown_structure import (
    MarkdownBlock,
    iter_markdown_blocks,
    read_markdown,
)
from ...core.engagement.phases import normalize_phase
from ...core.engagement.state import atomic_text, ensure_dir
from .hypothesis_policy import (
    has_rendered_sink_confirmation,
    is_stored_xss_candidate,
    is_untested_not_implemented_rejection,
    not_implemented_rejection_close_warnings,
    stored_xss_rejection_errors,
)

__all__ = [
    "Hypothesis",
    "describe_hypotheses_board",
    "find_by_id",
    "has_rendered_sink_confirmation",
    "is_stored_xss_candidate",
    "is_untested_not_implemented_rejection",
    "not_implemented_rejection_close_warnings",
    "parse_hypotheses",
    "parse_hypotheses_from_text",
    "stored_xss_rejection_errors",
    "update_hypotheses_batch",
    "update_hypothesis",
    "validate_hypothesis_record",
]

from .hypothesis_record import (
    CANONICAL_STATES,
    FIELD_NAMES,
    LEGACY_ALIASES,
    Hypothesis,
    normalize_hypothesis_id,
    normalize_hypothesis_status,
)


def find_by_id(path: Path, hypothesis_id: str) -> Hypothesis | None:
    """Return the hypothesis addressed by ``H-007`` or ``007``, else ``None``.

    Deliberately tolerant: a stale or malformed id recorded in a binding must
    fall back to the caller's default rather than raise mid-resolution.
    """

    try:
        normalized = normalize_hypothesis_id(hypothesis_id)
    except ValueError:
        return None
    if not normalized:
        return None
    return next((item for item in parse_hypotheses(path) if item.id == normalized), None)


def parse_hypotheses(path: Path) -> list[Hypothesis]:
    """Parse canonical hypothesis records from the Active Theories section."""
    if not path.exists():
        return []
    return parse_hypotheses_from_text(read_markdown(path))


def parse_hypotheses_from_text(source: str) -> list[Hypothesis]:
    """Parse canonical hypothesis records from an in-memory board.

    Mirrors :func:`parse_hypotheses` so guard checks can parse prospective
    content before it reaches disk.
    """
    return [record for record, _start, _end in _hypothesis_record_spans(source)[1]]


_HYPOTHESIS_HEADING = re.compile(r"^H-(?P<id>\d+):\s*(?P<title>.+?)\s*$")
_HYPOTHESIS_SECTION = "active theories"


def _parse_heading_text(heading: MarkdownBlock) -> Hypothesis | None:
    if heading.level != 3:
        return None
    match = _HYPOTHESIS_HEADING.fullmatch(heading.text.strip())
    if not match:
        return None
    return Hypothesis(id=normalize_hypothesis_id(match.group("id")), title=match.group("title"))


def _apply_field(hypothesis: Hypothesis, line: str) -> None:
    line = line.removeprefix("- ").strip()
    if line.startswith("**"):
        line = line.removeprefix("**")
    if not line:
        return
    label, separator, value = line.partition(":")
    if not separator:
        return
    label = label.removesuffix("**")
    value = value.removeprefix("**")
    field = FIELD_NAMES.get(label.strip().lower())
    if field:
        setattr(
            hypothesis,
            field,
            normalize_hypothesis_status(value.strip()) if field == "status" else value.strip(),
        )


def _validate_rejection_fields(fields: dict[str, Any]) -> list[str]:
    """Keep uncertain or undocumented failures from becoming permanent rejections."""

    if normalize_hypothesis_status(str(fields.get("status") or "Candidate")) != "Rejected":
        return []

    errors: list[str] = []
    verification_status = str(fields.get("verification_status") or "").strip()
    if verification_status not in {"syntax_confirmed", "not_implemented"}:
        errors.append(
            "Rejected requires verification_status syntax_confirmed or not_implemented; "
            "syntax_uncertain/not_tested must remain active for re-test"
        )
    for field_name in ("test_command", "test_response", "rejection_reason"):
        if not str(fields.get(field_name) or "").strip():
            errors.append(f"Rejected requires {field_name}")
    if not errors:
        errors.extend(stored_xss_rejection_errors(fields))
    return errors


def validate_hypothesis_record(
    fields: dict[str, Any],
    in_scope_hosts: set[str] | None = None,
    engagement_dir: Path | None = None,
) -> list[str]:
    """Validate record status, phase, scope, and evidence before mutation."""
    errors: list[str] = []
    raw_status = (fields.get("status") or "Candidate").strip()
    if raw_status not in CANONICAL_STATES and raw_status not in LEGACY_ALIASES:
        errors.append(
            f"non-canonical status '{raw_status}'; allowed: {', '.join(CANONICAL_STATES)}"
        )
    if fields.get("phase"):
        try:
            normalize_phase(fields["phase"])
        except ValueError:
            errors.append(f"unknown phase '{fields['phase']}'")
    raw_target = (fields.get("target") or "").strip()
    target = normalize_target(raw_target)
    normalized_scope = {normalize_target(host) for host in in_scope_hosts or set()}
    in_scope = target in normalized_scope or any(
        host.startswith("*.") and target.endswith(host[1:]) and target != host[2:]
        for host in normalized_scope
    )
    if target and in_scope_hosts is not None and not in_scope:
        errors.append(
            f"target '{target}' is not in scope; record a hypothesis only for in-scope hosts"
        )
    errors.extend(_validate_rejection_fields(fields))
    if normalize_hypothesis_status(str(fields.get("status") or "Candidate")) == "Validated":
        raw_evidence = str(fields.get("runtime_evidence") or "").strip()
        if not raw_evidence:
            errors.append(
                "status='Validated' requires the 'runtime_evidence' field (e.g. "
                "'evidence/executions/001-command.json' or 'evidence/exploitation/poc.txt'); "
                "source evidence alone is not proof"
            )
        elif engagement_dir is not None:
            from .storage import ConfinedPathError, resolve_confined_path

            evidence_paths = [part.strip() for part in raw_evidence.split(",") if part.strip()]
            if not evidence_paths:
                errors.append(f"runtime_evidence must not be empty: {raw_evidence}")
            for raw_path in evidence_paths:
                try:
                    resolve_confined_path(
                        engagement_dir,
                        raw_path,
                        subdir="evidence",
                        reject_symlinks=True,
                        require_regular_file=True,
                        require_nonempty=True,
                    )
                except ConfinedPathError as exc:
                    if exc.reason in {"absolute", "escape"}:
                        errors.append(
                            "runtime_evidence must be an engagement-relative path beneath "
                            f"evidence/ (got: {raw_path})"
                        )
                    elif exc.reason == "empty":
                        errors.append(f"runtime_evidence must not be empty: {raw_path}")
                    else:
                        errors.append(
                            f"runtime_evidence does not name an existing regular file: {raw_path}"
                        )
    return errors


def _resolve_batch_ids(
    items: Sequence[dict[str, Any]],
    existing_ids: set[str],
    next_numeric_start: int,
    *,
    annotate_index: bool,
) -> list[str]:
    """Resolve explicit and sequential IDs for a batch, rejecting duplicate explicit IDs."""
    seen_explicit: dict[str, int] = {}
    explicit_by_index: dict[int, str] = {}
    for index, fields in enumerate(items):
        supplied_id = fields.get("id")
        if supplied_id is None or not str(supplied_id).strip():
            continue
        try:
            normalized_id = normalize_hypothesis_id(supplied_id)
        except ValueError as exc:
            if annotate_index:
                raise ValueError(f"hypotheses[{index}] (id={supplied_id!r}): {exc}") from exc
            raise
        if normalized_id in seen_explicit:
            first_index = seen_explicit[normalized_id]
            raise ValueError(
                f"hypotheses[{index}] (H-{normalized_id}): duplicate hypothesis id in batch "
                f"(already specified at hypotheses[{first_index}])"
            )
        seen_explicit[normalized_id] = index
        explicit_by_index[index] = normalized_id

    reserved_ids = set(existing_ids) | set(seen_explicit)
    next_numeric = next_numeric_start
    resolved: list[str] = []
    for index in range(len(items)):
        if index in explicit_by_index:
            resolved.append(explicit_by_index[index])
            continue
        candidate = str(next_numeric).zfill(3)
        while candidate in reserved_ids:
            next_numeric += 1
            candidate = str(next_numeric).zfill(3)
        reserved_ids.add(candidate)
        next_numeric += 1
        resolved.append(candidate)
    return resolved


def _apply_hypothesis_updates(
    path: Path,
    items: Sequence[dict[str, Any]],
    *,
    in_scope_hosts: set[str] | None = None,
    scope_resolver: Callable[[int, str, str], set[str] | None] | None = None,
    annotate_index: bool,
) -> list[tuple[Hypothesis, str]]:
    """Validate and apply one or more hypothesis updates in memory, then write once atomically."""
    if not items:
        raise ValueError("at least one hypothesis item is required")

    original = read_markdown(path) if path.exists() else ""
    hypotheses_list = parse_hypotheses_from_text(original)
    ids = [hypothesis.id for hypothesis in hypotheses_list]
    duplicate_ids = sorted({identifier for identifier in ids if ids.count(identifier) > 1})
    if duplicate_ids:
        raise ValueError(
            "hypotheses.md contains duplicate IDs; repair the board before updating: "
            + ", ".join(f"H-{identifier}" for identifier in duplicate_ids)
        )

    existing_ids = {hypothesis.id for hypothesis in hypotheses_list}
    working_list = [dataclasses.replace(hypothesis) for hypothesis in hypotheses_list]
    by_id = {hypothesis.id: hypothesis for hypothesis in working_list}
    numeric_ids = [int(hyp.id) for hyp in working_list if hyp.id.isdigit()]
    resolved_ids = _resolve_batch_ids(
        items,
        existing_ids,
        max(numeric_ids, default=0) + 1,
        annotate_index=annotate_index,
    )

    valid_fields = {field_obj.name for field_obj in dataclasses.fields(Hypothesis)}
    engagement_dir = path.resolve().parent
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M")
    results: list[tuple[Hypothesis, str]] = []
    touched_ids: list[str] = []

    for index, (fields, h_id) in enumerate(zip(items, resolved_ids, strict=True)):
        if not h_id:
            raise ValueError(
                f"hypotheses[{index}]: id is required" if annotate_index else "id is required"
            )
        normalized_fields = {**fields, "id": h_id}
        existing = by_id.get(h_id)
        action = "updated" if h_id in existing_ids else "created"
        existing_dict = existing.to_dict() if existing else {}
        merged_fields = {**existing_dict, **normalized_fields}

        init_kwargs = {
            field_key: (field_val.strip() if isinstance(field_val, str) else field_val)
            for field_key, field_val in merged_fields.items()
            if field_key in valid_fields
        }
        if not init_kwargs.get("title"):
            init_kwargs["title"] = f"Hypothesis {h_id}"
        if not init_kwargs.get("status"):
            init_kwargs["status"] = "Candidate"
        temp = Hypothesis(**init_kwargs)

        if scope_resolver is not None:
            try:
                item_scope = scope_resolver(index, h_id, temp.target)
            except ValueError as exc:
                if annotate_index:
                    raise ValueError(f"hypotheses[{index}] (H-{h_id}): {exc}") from exc
                raise
        else:
            item_scope = in_scope_hosts

        errors = validate_hypothesis_record(
            temp.to_dict(),
            in_scope_hosts=item_scope,
            engagement_dir=engagement_dir,
        )
        if errors:
            detail = "; ".join(errors)
            if annotate_index:
                raise ValueError(f"hypotheses[{index}] (H-{h_id}): {detail}")
            raise ValueError(detail)

        if existing is None:
            target = Hypothesis(id=h_id, title=temp.title)
            working_list.append(target)
            by_id[h_id] = target
        else:
            target = existing

        for key, value in normalized_fields.items():
            if key == "id":
                continue
            if hasattr(target, key):
                if key == "title" and isinstance(value, str):
                    value = value.strip() or temp.title
                setattr(target, key, value)
        if not str(target.title or "").strip():
            target.title = temp.title
        target.updated = now

        touched_ids.append(h_id)
        results.append((target, action))

    # Render and verify in memory before touching disk so invalid output never lands.
    candidate = _render_hypotheses(original, working_list)
    persisted_by_id: dict[str, list[Hypothesis]] = {}
    for hypothesis in parse_hypotheses_from_text(candidate):
        persisted_by_id.setdefault(hypothesis.id, []).append(hypothesis)
    for h_id in touched_ids:
        expected_record = by_id[h_id]
        persisted = persisted_by_id.get(h_id, [])
        if (
            len(persisted) != 1
            or persisted[0].title != expected_record.title
            or persisted[0].status != expected_record.status
        ):
            raise ValueError(
                f"hypothesis update integrity check failed for H-{h_id}; board was not modified. "
                "The record would not persist as a single block — inspect the board's "
                "hypothesis headings and HTML comments, then retry once they are consistent."
            )
    ensure_dir(path.parent)
    atomic_text(path, candidate)
    return results


def update_hypothesis(
    path: Path, in_scope_hosts: set[str] | None = None, **fields: Any
) -> Hypothesis:
    """Update a hypothesis in the file by ID (creates if missing).

    Audit P1-hyp: the record is scope/phase validated before any write. If
    validation fails, no file is touched and ``ValueError`` is raised.

    ``in_scope_hosts`` (a host set, or ``None`` to skip the scope check) is
    threaded into ``validate_hypothesis_record`` so an out-of-scope target is
    rejected fail-closed instead of being written to the board.
    """
    results = _apply_hypothesis_updates(
        path,
        [fields],
        in_scope_hosts=in_scope_hosts,
        annotate_index=False,
    )
    return results[0][0]


def update_hypotheses_batch(
    path: Path,
    items: Sequence[dict[str, Any]],
    *,
    in_scope_hosts: set[str] | None = None,
    scope_resolver: Callable[[int, str, str], set[str] | None] | None = None,
) -> list[tuple[Hypothesis, str]]:
    """Validate and persist an atomic batch of hypothesis creates/updates.

    Loads one board snapshot, resolves explicit and sequential IDs, validates every
    item (scope, phase, status, rejection, and runtime evidence rules) before any
    disk write, and writes ``hypotheses.md`` once via ``atomic_text``.
    """
    return _apply_hypothesis_updates(
        path,
        items,
        in_scope_hosts=in_scope_hosts,
        scope_resolver=scope_resolver,
        annotate_index=True,
    )


def _active_theories_bounds(
    source: str,
    *,
    allow_multiple: bool = False,
) -> tuple[list[MarkdownBlock], list[tuple[int, int]], int, tuple[int, int] | None]:
    """Locate the single ``## Active Theories`` heading block bounds."""
    blocks = list(iter_markdown_blocks(source))
    headings = [block for block in blocks if block.kind == "heading"]
    protected = [(block.start, block.end) for block in blocks if block.kind == "protected"]
    sections = [
        heading
        for heading in headings
        if heading.level == 2 and heading.text.casefold() == _HYPOTHESIS_SECTION
    ]
    if len(sections) > 1:
        if allow_multiple:
            return headings, protected, len(sections), None
        raise ValueError("hypotheses.md must contain exactly one ## Active Theories section")
    if not sections:
        return headings, protected, 0, None
    section_heading = sections[0]
    section_start = section_heading.end
    section_end = next(
        (
            heading.start
            for heading in headings
            if heading.start > section_heading.start and heading.level <= 2
        ),
        len(source.splitlines()),
    )
    return headings, protected, 1, (section_start, section_end)


def _hypothesis_record_spans(
    source: str,
) -> tuple[tuple[int, int] | None, list[tuple[Hypothesis, int, int]]]:
    headings, protected, _count, section = _active_theories_bounds(source)
    if section is None:
        return None, []
    section_start, section_end = section
    lines = source.splitlines()
    headings = [
        heading
        for heading in headings
        if section_start <= heading.start < section_end and heading.level > 2
    ]
    records: list[tuple[Hypothesis, int, int]] = []
    for index, heading in enumerate(headings):
        record = _parse_heading_text(heading)
        if record is None:
            if heading.text.strip().startswith("H-"):
                raise ValueError(
                    f"invalid hypothesis heading on line {heading.start + 1}; "
                    "expected ### H-<number>: <title> inside ## Active Theories"
                )
            continue
        record_end = next(
            (
                boundary.start
                for boundary in headings[index + 1 :]
                if boundary.level <= heading.level
            ),
            section_end,
        )
        for line_index in range(heading.end, record_end):
            if line_index < len(lines) and not any(
                start <= line_index < end for start, end in protected
            ):
                _apply_field(record, lines[line_index].strip())
        records.append((record, heading.start, record_end))
    return (section_start, section_end), records


def describe_hypotheses_board(path: Path) -> str:
    """Explain why a board yielded no records, without raising.

    ``parse_hypotheses`` returns ``[]`` for a board that simply lists nothing
    canonical, and raises for a structurally broken one. A caller that only saw
    "zero records" could not tell a missing section from a wrong heading shape,
    so this summarises what the file actually contains and the shape expected.
    """
    if not path.exists():
        return f"{path.name} not found"
    try:
        source = read_markdown(path)
    except OSError as exc:
        return f"could not read {path.name}: {exc}"
    expected_shape = "records must use '### H-<number>: <title>' with '- **Field:** value' lines"
    headings, _protected, section_count, section = _active_theories_bounds(
        source, allow_multiple=True
    )
    if section_count > 1:
        return (
            f"found {section_count} '## Active Theories' sections; exactly one is required "
            f"({expected_shape})"
        )
    if section is None:
        return "no '## Active Theories' section found; add exactly one and " + expected_shape
    section_start, section_end = section
    inner = [h for h in headings if section_start <= h.start < section_end and h.level > 2]
    matched = [heading for heading in inner if _parse_heading_text(heading) is not None]
    if matched:
        return f"{len(matched)} canonical record(s) parsed under '## Active Theories'"
    unmatched = [heading.text.strip() for heading in inner]
    if unmatched:
        sample = ", ".join(f"'{text}'" for text in unmatched[:3])
        more = " ..." if len(unmatched) > 3 else ""
        return (
            f"found {len(unmatched)} sub-heading(s) under '## Active Theories' but none "
            f"matched the expected '### H-<number>: <title>' shape (saw: {sample}{more}); "
            + expected_shape
        )
    return "no hypothesis records under '## Active Theories'; " + expected_shape


def _render_hypotheses(original: str, hypotheses_list: list[Hypothesis]) -> str:
    """Splice canonical record blocks into ``original`` while preserving surrounding text."""
    source = original if original else "# Hypothesis Board\n\n"
    newline = "\r\n" if "\r\n" in source else "\n"
    section, existing = _hypothesis_record_spans(source)
    requested: dict[str, Hypothesis] = {}
    for hypothesis in hypotheses_list:
        if hypothesis.id in requested:
            raise ValueError(f"duplicate hypothesis id: H-{hypothesis.id}")
        requested[hypothesis.id] = hypothesis

    lines = source.splitlines(keepends=True)
    if section is None:
        if not hypotheses_list:
            return source
        suffix = "" if not source else ("" if source.endswith(("\n", "\r")) else newline)
        if source and not source.endswith((newline + newline,)):
            suffix += newline
        rendered = "".join(
            hypothesis.to_markdown().replace("\n", newline) + newline
            for hypothesis in hypotheses_list
        )
        return source + suffix + "## Active Theories" + newline + newline + rendered

    _section_start, section_end = section
    trailing_keep_ranges = [
        (block.start, block.end)
        for block in iter_markdown_blocks(source)
        if block.kind == "table"
        or (
            block.kind == "protected"
            and block.start < len(lines)
            and lines[block.start].lstrip().startswith(("<!--", "```", "~~~"))
        )
    ]
    edits: list[tuple[int, int, str]] = []
    emitted: set[str] = set()
    for record, start, end in existing:
        replacement = ""
        updated = requested.get(record.id)
        if updated is not None and record.id not in emitted:
            replacement = updated.to_markdown().replace("\n", newline)
            emitted.add(record.id)
        # Preserve blank lines, trailing Markdown tables, standalone protected blocks,
        # and separators owned by the document rather than the record.
        content_end = end
        while content_end > start:
            line_idx = content_end - 1
            stripped = lines[line_idx].strip()
            if not stripped:
                content_end -= 1
                continue
            containing = next(
                (
                    (b_start, b_end)
                    for b_start, b_end in trailing_keep_ranges
                    if b_start <= line_idx < b_end and b_start > start
                ),
                None,
            )
            if containing is not None:
                content_end = containing[0]
                continue
            if stripped == "---":
                content_end -= 1
                continue
            break
        edits.append((start, content_end, replacement))

    pending = newline.join(
        requested[identifier].to_markdown().replace("\n", newline)
        for identifier in requested
        if identifier not in emitted
    )
    if pending:
        # Keep the source's existing blank space before the next section intact.
        prefix = "".join(lines[:section_end])
        if prefix and not prefix.endswith(("\n", "\r")):
            pending = newline + newline + pending
        elif prefix and not prefix.endswith(newline + newline):
            pending = newline + pending
        edits.append((section_end, section_end, pending))

    output: list[str] = []
    cursor = 0
    for start, end, replacement in sorted(edits, key=lambda edit: (edit[0], edit[1])):
        output.extend(lines[cursor:start])
        output.append(replacement)
        cursor = end
    output.extend(lines[cursor:])
    return "".join(output)


def _rewrite_hypotheses(path: Path, hypotheses_list: list[Hypothesis]) -> None:
    """Splice canonical record blocks while preserving all surrounding source text."""
    ensure_dir(path.parent)
    source = read_markdown(path) if path.exists() else "# Hypothesis Board\n\n"
    atomic_text(path, _render_hypotheses(source, hypotheses_list))
