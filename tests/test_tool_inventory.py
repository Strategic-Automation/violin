"""Contracts for the tool reference and its manifest source of truth (#400).

``plugins/violin_guard/plugin.yaml`` ``provides_tools`` is the single source of
truth for the tools Violin registers. ``docs/TOOL_REFERENCE.md`` is generated
from it, so the reference must list every declared tool exactly once and nothing
else. The check tolerates editorial changes (row order and summary wording) but
not name drift.
"""

from __future__ import annotations

from pathlib import Path

import check_tool_inventory as cti

ROOT = Path(__file__).resolve().parent.parent


def test_live_repository_reference_matches_the_manifest() -> None:
    report = cti.check_inventory(cti.declared_tools(), cti.documented_tools())

    assert report.ok, report.errors()


def test_manifest_declares_the_live_violin_tools() -> None:
    declared = cti.declared_tools()

    assert declared, "plugin.yaml declares no tools"
    assert all(name.startswith("violin_") for name in declared)


def test_documented_tools_reads_rows_and_ignores_prose(tmp_path: Path) -> None:
    reference = tmp_path / "TOOL_REFERENCE.md"
    reference.write_text(
        "# Tool Reference\n\n"
        "Prose may mention `violin_prose_name` but only rows count.\n\n"
        "| Tool | Summary |\n"
        "|---|---|\n"
        "| `violin_alpha` | first |\n"
        "| `violin_beta` | second |\n",
        encoding="utf-8",
    )

    assert cti.documented_tools(reference) == ["violin_alpha", "violin_beta"]


def test_missing_and_extra_tools_are_both_identified() -> None:
    declared = ["violin_alpha", "violin_beta"]
    documented = ["violin_alpha", "violin_gamma"]

    report = cti.check_inventory(declared, documented)

    assert not report.ok
    assert report.missing == ["violin_beta"]
    assert report.extra == ["violin_gamma"]
    messages = "\n".join(report.errors())
    assert "violin_beta" in messages and "violin_gamma" in messages


def test_manifest_and_reference_files_drive_the_check(tmp_path: Path) -> None:
    manifest = tmp_path / "plugin.yaml"
    manifest.write_text("provides_tools:\n  - violin_alpha\n  - violin_beta\n", encoding="utf-8")
    reference = tmp_path / "TOOL_REFERENCE.md"
    reference.write_text(
        "| Tool | Summary |\n|---|---|\n| `violin_alpha` | kept |\n| `violin_gamma` | stale |\n",
        encoding="utf-8",
    )

    declared = cti.declared_tools(manifest)
    documented = cti.documented_tools(reference)
    report = cti.check_inventory(declared, documented)

    assert declared == ["violin_alpha", "violin_beta"]
    assert documented == ["violin_alpha", "violin_gamma"]
    assert report.missing == ["violin_beta"]
    assert report.extra == ["violin_gamma"]


def test_duplicate_tool_is_rejected() -> None:
    report = cti.check_inventory(["violin_alpha"], ["violin_alpha", "violin_alpha"])

    assert not report.ok
    assert report.duplicates == ["violin_alpha"]
    assert any("violin_alpha" in message for message in report.errors())


def test_duplicate_manifest_entry_is_rejected() -> None:
    report = cti.check_inventory(["violin_alpha", "violin_alpha"], ["violin_alpha"])

    assert not report.ok
    assert report.duplicates == ["violin_alpha"]


def test_reordered_rows_and_edited_summaries_still_pass() -> None:
    declared = ["violin_alpha", "violin_beta", "violin_gamma"]
    documented = ["violin_gamma", "violin_alpha", "violin_beta"]

    report = cti.check_inventory(declared, documented)

    assert report.ok, report.errors()


def test_generated_reference_reparses_to_the_same_tools(tmp_path: Path) -> None:
    tools = ["violin_alpha", "violin_beta"]
    reference = tmp_path / "TOOL_REFERENCE.md"
    reference.write_text(
        cti.render_reference(tools, {"violin_alpha": "One.", "violin_beta": "Two."}),
        encoding="utf-8",
    )

    assert cti.documented_tools(reference) == tools


def test_check_and_write_actions_round_trip(tmp_path: Path) -> None:
    manifest = tmp_path / "plugin.yaml"
    manifest.write_text("provides_tools:\n  - violin_alpha\n  - violin_beta\n", encoding="utf-8")
    reference = tmp_path / "TOOL_REFERENCE.md"

    assert cti.main(["--write", "--manifest", str(manifest), "--reference", str(reference)]) == 0
    assert cti.main(["--check", "--manifest", str(manifest), "--reference", str(reference)]) == 0

    reference.write_text(
        reference.read_text(encoding="utf-8") + "| `violin_stale` | obsolete |\n",
        encoding="utf-8",
    )
    assert cti.main(["--check", "--manifest", str(manifest), "--reference", str(reference)]) == 1
