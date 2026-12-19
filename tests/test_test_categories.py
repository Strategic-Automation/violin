"""Contracts for the test-category classifier (#396).

``scripts/test_categories.py`` splits the suite into ``behavioural`` and
``release_contract`` files and reports the revision, environment, category
counts, and what a local run cannot verify. These checks pin the classification
rules and both output formats.
"""

from __future__ import annotations

import json
from pathlib import Path

import test_categories as tc

ROOT = Path(__file__).resolve().parent.parent


def test_release_contract_files_classify_as_release_contract() -> None:
    for name in sorted(tc.RELEASE_CONTRACT_FILES):
        assert tc.classify(f"tests/{name}") == tc.RELEASE_CONTRACT
        assert tc.classify(f"tests/guard/engine/{name}") == tc.RELEASE_CONTRACT


def test_other_files_classify_as_behavioural() -> None:
    for name in (
        "test_cli_surface.py",
        "test_executor.py",
        "test_runtime_backend.py",
        "test_install_surfaces.py",
    ):
        assert tc.classify(f"tests/{name}") == tc.BEHAVIOURAL


def test_classify_accepts_path_objects() -> None:
    assert tc.classify(Path("tests/test_release.py")) == tc.RELEASE_CONTRACT
    assert tc.classify(Path("tests/test_cli_surface.py")) == tc.BEHAVIOURAL


def test_collect_finds_live_release_contract_files() -> None:
    files = {test_file.path: test_file.category for test_file in tc.collect()}

    assert files, "no test files collected"
    assert files.get("tests/guard/engine/test_release.py") == tc.RELEASE_CONTRACT
    assert files.get("tests/test_readme_inventory.py") == tc.RELEASE_CONTRACT
    assert files.get("tests/test_cli_surface.py") == tc.BEHAVIOURAL


def test_collect_uses_ast_without_importing_tests(tmp_path: Path) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_sample.py").write_text(
        "def test_one():\n    pass\n\n\ndef helper():\n    pass\n",
        encoding="utf-8",
    )

    collected = tc.collect(tmp_path)

    assert len(collected) == 1
    assert collected[0].path == "tests/test_sample.py"
    assert collected[0].tests == ("test_one",)


def test_build_report_shape_and_counts() -> None:
    report = tc.build_report(
        revision="deadbeef",
        python_version="3.11.0",
        platform_name="Test-OS",
    )

    assert report["revision"] == "deadbeef"
    assert report["environment"]["python"] == "3.11.0"
    assert report["environment"]["platform"] == "Test-OS"
    categories = report["categories"]
    assert set(categories) == {tc.BEHAVIOURAL, tc.RELEASE_CONTRACT}
    assert sum(categories.values()) > 0
    assert report["files"]
    assert report["unverified"]


def test_report_counts_match_collected_tests() -> None:
    report = tc.build_report()
    files = report["files"]

    behavioural = sum(len(f["tests"]) for f in files if f["category"] == tc.BEHAVIOURAL)
    release_contract = sum(len(f["tests"]) for f in files if f["category"] == tc.RELEASE_CONTRACT)

    assert report["categories"][tc.BEHAVIOURAL] == behavioural
    assert report["categories"][tc.RELEASE_CONTRACT] == release_contract


def test_render_json_is_valid_and_round_trips() -> None:
    report = tc.build_report(revision="cafef00d")
    payload = json.loads(tc.render_json(report))

    assert payload["revision"] == "cafef00d"
    assert "categories" in payload
    assert "unverified" in payload


def test_render_markdown_names_revision_environment_and_counts() -> None:
    report = tc.build_report(revision="abc123", python_version="3.11.5", platform_name="Linux")
    markdown = tc.render_markdown(report)

    assert "abc123" in markdown
    assert "3.11.5" in markdown
    assert "Linux" in markdown
    assert "behavioural" in markdown
    assert "release_contract" in markdown
    assert "Not verified" in markdown


def test_main_returns_zero_for_both_formats(capsys) -> None:
    assert tc.main(["--format", "json"]) == 0
    json_output = capsys.readouterr().out
    json.loads(json_output)

    assert tc.main(["--format", "markdown"]) == 0
    markdown_output = capsys.readouterr().out
    assert "Category counts" in markdown_output
