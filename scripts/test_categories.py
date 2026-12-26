#!/usr/bin/env python3
"""Classify the repository's pytest tests for review and release evidence.

Every test file is exactly one of:

* ``release_contract`` — it asserts on a release surface: version strings, the
  plugin manifest, the README inventory, the landing page, packaging, or a
  generated contract document; or
* ``behavioural`` — it exercises runtime behaviour.

The classifier reads the test tree with the :mod:`ast` module, so it never
imports or executes the tests. The report names the revision, the Python and OS
environment, per-category counts, and the checks this run cannot verify (live
benchmarks, network access, and manual review steps).
"""

from __future__ import annotations

import argparse
import ast
import json
import platform
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

BEHAVIOURAL = "behavioural"
RELEASE_CONTRACT = "release_contract"

# File names that assert on a release surface rather than runtime behaviour.
RELEASE_CONTRACT_FILES = frozenset(
    {
        "test_release.py",
        "test_readme_inventory.py",
        "test_landing_page.py",
        "test_yaml_contracts.py",
        "test_dockerfile_deps.py",
        "test_tool_inventory.py",
        "test_plugin_dependency_declaration.py",
    }
)

UNVERIFIED = (
    "Published benchmark scores: require a live agent, isolated target, and provider.",
    "Network-dependent checks: external services and package indexes are not reached.",
    "Manual review steps: authorisation, scope approval, and evidence handling are human.",
    "Other platforms and Python versions than the one this run reports.",
)


def classify(path: Path | str) -> str:
    """Return the review category for a test file or path."""
    name = Path(path).name
    return RELEASE_CONTRACT if name in RELEASE_CONTRACT_FILES else BEHAVIOURAL


@dataclass(frozen=True)
class TestFile:
    """One collected test file with its category and test function names."""

    path: str
    category: str
    tests: tuple[str, ...]


def _test_functions(tree: ast.AST) -> list[str]:
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(
            "test"
        ):
            names.append(node.name)
    return names


def collect(root: Path | str = REPO_ROOT) -> list[TestFile]:
    """Collect test files under ``root/tests`` with their categories."""
    root = Path(root)
    files: list[TestFile] = []
    pattern = "**/test_*.py"
    tests_root = root / "tests"
    if not tests_root.is_dir():
        return files
    for path in sorted(tests_root.glob(pattern)):
        if not path.is_file():
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):  # pragma: no cover - bad file
            continue
        files.append(
            TestFile(
                path=path.relative_to(root).as_posix(),
                category=classify(path),
                tests=tuple(_test_functions(tree)),
            )
        )
    return files


def _git_revision(root: Path | str = REPO_ROOT) -> str:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return completed.stdout.strip() or "unknown"


def build_report(
    root: Path | str = REPO_ROOT,
    *,
    revision: str | None = None,
    python_version: str | None = None,
    platform_name: str | None = None,
) -> dict:
    """Assemble the classification report as plain data."""
    root = Path(root)
    files = collect(root)
    categories = {BEHAVIOURAL: 0, RELEASE_CONTRACT: 0}
    for test_file in files:
        categories[test_file.category] += len(test_file.tests)
    return {
        "revision": revision if revision is not None else _git_revision(root),
        "environment": {
            "python": python_version or platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "platform": platform_name or platform.platform(),
        },
        "categories": categories,
        "files": [
            {
                "path": test_file.path,
                "category": test_file.category,
                "tests": list(test_file.tests),
            }
            for test_file in files
        ],
        "unverified": list(UNVERIFIED),
    }


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def render_markdown(report: dict) -> str:
    environment = report["environment"]
    categories = report["categories"]
    total = categories[BEHAVIOURAL] + categories[RELEASE_CONTRACT]
    lines = [
        "# Test category report",
        "",
        f"- Revision: `{report['revision']}`",
        f"- Python: {environment['python']} ({environment['python_implementation']})",
        f"- OS: {environment['platform']}",
        "",
        "## Category counts",
        "",
        "| Category | Tests |",
        "|---|---|",
        f"| behavioural | {categories[BEHAVIOURAL]} |",
        f"| release_contract | {categories[RELEASE_CONTRACT]} |",
        f"| total | {total} |",
        "",
        "## Not verified by this report",
        "",
    ]
    lines.extend(f"- {item}" for item in report["unverified"])
    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root to inspect")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="output format (default: markdown)",
    )
    parser.add_argument("--revision", default=None, help="revision to record")
    args = parser.parse_args(argv)

    report = build_report(args.root, revision=args.revision)
    output = render_json(report) if args.format == "json" else render_markdown(report)
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
