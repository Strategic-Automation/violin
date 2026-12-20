#!/usr/bin/env python3
"""Keep the published tool reference honest against the plugin manifest.

``plugins/violin_guard/plugin.yaml`` ``provides_tools`` is the single source of
truth for the Hermes tools Violin registers. This script keeps it and the
published reference in step:

* ``--check`` (the default) fails when a declared tool is missing from
  ``docs/TOOL_REFERENCE.md``, when the reference lists a tool the manifest does
  not declare, or when a tool is listed more than once. Missing and extra tool
  names are both named so one run explains the whole drift.
* ``--write`` regenerates ``docs/TOOL_REFERENCE.md`` from the manifest plus the
  tool schema summaries, so the reference never drifts behind the manifest.

The check deliberately tolerates editorial changes: row ordering and summary
wording may change freely. Only the set of tool names is contractual.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

PLUGIN_MANIFEST = REPO_ROOT / "plugins" / "violin_guard" / "plugin.yaml"
TOOL_REFERENCE = REPO_ROOT / "docs" / "TOOL_REFERENCE.md"

# Tool names as they appear inside a reference table cell, e.g. `violin_exec`.
_TOOL_TOKEN = re.compile(r"violin_[a-z0-9_]+")
# Split on sentence boundaries that look like prose, not dotted identifiers
# (``state/checkpoint.json`` must not end a sentence).
_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9`])")


@dataclass
class InventoryReport:
    """Outcome of comparing the manifest's tools with the reference's tools."""

    declared: list[str]
    documented: list[str]
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.missing or self.extra or self.duplicates)

    def errors(self) -> list[str]:
        messages: list[str] = []
        if self.missing:
            messages.append("missing from docs/TOOL_REFERENCE.md: " + ", ".join(self.missing))
        if self.extra:
            messages.append(
                "listed in docs/TOOL_REFERENCE.md but not declared in "
                "plugin.yaml provides_tools: " + ", ".join(self.extra)
            )
        if self.duplicates:
            messages.append(
                "listed more than once in docs/TOOL_REFERENCE.md: " + ", ".join(self.duplicates)
            )
        return messages


def declared_tools(manifest: Path | str = PLUGIN_MANIFEST) -> list[str]:
    """Tool names declared by the plugin manifest, in manifest order."""
    import yaml

    data = yaml.safe_load(Path(manifest).read_text(encoding="utf-8")) or {}
    tools = data.get("provides_tools") or []
    return [str(name) for name in tools]


def documented_tools(reference: Path | str = TOOL_REFERENCE) -> list[str]:
    """Tool names listed as reference table rows, in document order.

    Only table rows are inspected, so a tool name mentioned in prose does not
    count as a documented entry.
    """
    names: list[str] = []
    for line in Path(reference).read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = stripped.split("|")
        if len(cells) < 2:
            continue
        first_cell = cells[1]
        match = _TOOL_TOKEN.search(first_cell)
        if match:
            names.append(match.group(0))
    return names


def check_inventory(declared: Sequence[str], documented: Sequence[str]) -> InventoryReport:
    """Compare declared and documented tool names, naming every drifted tool."""
    report = InventoryReport(declared=list(declared), documented=list(documented))

    declared_set = set(declared)
    documented_set = set(documented)
    report.missing = sorted(declared_set - documented_set)
    report.extra = sorted(documented_set - declared_set)

    repeated = {name for name, count in Counter(documented).items() if count > 1}
    repeated |= {name for name, count in Counter(declared).items() if count > 1}
    report.duplicates = sorted(repeated)
    return report


def _summary(description: str) -> str:
    """Reduce a tool description to a single concise sentence."""
    text = " ".join(description.split())
    if not text:
        return ""
    return _SENTENCE_BREAK.split(text, maxsplit=1)[0]


def tool_summaries() -> dict[str, str]:
    """Summaries keyed by tool name, read from the trusted tool registry."""
    try:
        from plugins.violin_guard.registry import TOOL_DEFINITIONS
    except Exception:  # pragma: no cover - only when the plugin cannot import
        return {}
    return {
        definition.name: _summary(str(definition.schema.get("description", "")))
        for definition in TOOL_DEFINITIONS
    }


def render_reference(tools: Iterable[str], summaries: Mapping[str, str] | None = None) -> str:
    """Render ``docs/TOOL_REFERENCE.md`` from the declared tools."""
    summaries = summaries or {}
    lines = [
        "# Tool Reference",
        "",
        "`plugins/violin_guard/plugin.yaml` is the single source of truth for the",
        "Hermes tools Violin registers. This table is generated from that manifest",
        "and the tool schemas in `plugins/violin_guard/core/schemas.py`; edit the",
        "manifest, not the tool names below.",
        "",
        "Regenerate with `python scripts/check_tool_inventory.py --write` and verify",
        "in CI with `python scripts/check_tool_inventory.py --check`.",
        "",
        "| Tool | Summary |",
        "|---|---|",
    ]
    for name in tools:
        lines.append(f"| `{name}` | {summaries.get(name, '')} |")
    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write",
        action="store_true",
        help="regenerate docs/TOOL_REFERENCE.md from the manifest",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the reference matches the manifest (default action)",
    )
    parser.add_argument(
        "--manifest", type=Path, default=PLUGIN_MANIFEST, help="plugin.yaml to read"
    )
    parser.add_argument(
        "--reference",
        type=Path,
        default=TOOL_REFERENCE,
        help="tool reference markdown file",
    )
    args = parser.parse_args(argv)

    declared = declared_tools(args.manifest)

    if args.write:
        text = render_reference(declared, tool_summaries())
        args.reference.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.reference} ({len(declared)} tools)")
        return 0

    report = check_inventory(declared, documented_tools(args.reference))
    if report.ok:
        print(f"tool reference matches plugin.yaml ({len(declared)} tools)")
        return 0

    for message in report.errors():
        print(f"error: {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
