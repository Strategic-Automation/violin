"""Contract checks for tracked YAML files and cleaned packaging surfaces (#357)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _tracked_yaml_files() -> list[Path]:
    completed = subprocess.run(
        ["git", "ls-files", "*.yaml", "*.yml"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [
        REPO_ROOT / line.strip()
        for line in completed.stdout.splitlines()
        if line.strip() and (REPO_ROOT / line.strip()).is_file()
    ]


def test_all_tracked_yaml_files_parse_with_explicit_utf8() -> None:
    files = _tracked_yaml_files()
    assert files, "expected tracked YAML files in the repository"
    for path in files:
        with path.open("r", encoding="utf-8") as handle:
            yaml.safe_load(handle)


def test_phantom_tirith_dependency_is_absent_from_packaging() -> None:
    for rel in ("pyproject.toml", "uv.lock", "Dockerfile", "scripts/cli_environment.py"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "tirith" not in text.casefold(), f"unexpected tirith reference in {rel}"


def test_redundant_guard_check_and_lint_workflows_are_removed() -> None:
    assert not (REPO_ROOT / ".github" / "workflows" / "guard-check.yml").exists()
    assert not (REPO_ROOT / ".github" / "workflows" / "lint.yml").exists()
