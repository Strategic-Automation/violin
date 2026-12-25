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


def test_bundled_skill_front_matter_is_valid_metadata() -> None:
    skill_files = sorted((REPO_ROOT / "skills").glob("*/SKILL.md"))
    assert skill_files, "expected bundled skill files"
    for path in skill_files:
        lines = path.read_text(encoding="utf-8").splitlines()
        assert lines and lines[0] == "---", f"{path}: missing front matter"
        assert "---" in lines[1:], f"{path}: unclosed front matter"
        end = lines.index("---", 1)
        metadata = yaml.safe_load("\n".join(lines[1:end]))
        assert isinstance(metadata, dict), f"{path}: front matter must be a mapping"
        assert metadata.get("name") == path.parent.name, f"{path}: name must match directory"
        description = metadata.get("description")
        assert isinstance(description, str) and description.strip(), f"{path}: missing description"

        hermes = metadata.get("metadata", {}).get("hermes", {})
        requirements = hermes.get("requires_toolsets")
        assert isinstance(requirements, list) and "violin_guard" in requirements, (
            f"{path}: the skill must require the violin_guard toolset"
        )


def test_phantom_tirith_dependency_is_absent_from_packaging() -> None:
    for rel in ("pyproject.toml", "uv.lock", "Dockerfile", "scripts/cli_environment.py"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "tirith" not in text.casefold(), f"unexpected tirith reference in {rel}"


def test_redundant_guard_check_and_lint_workflows_are_removed() -> None:
    assert not (REPO_ROOT / ".github" / "workflows" / "guard-check.yml").exists()
    assert not (REPO_ROOT / ".github" / "workflows" / "lint.yml").exists()


def test_config_yaml_enforces_v420_defaults() -> None:
    raw = (REPO_ROOT / "config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(raw)

    assert config["prompt_caching"]["cache_ttl"] == "auto"
    assert config["memory"]["nudge_interval"] == 0
    assert config["skills"]["creation_nudge_interval"] == 0

    approvals = config["approvals"]
    assert approvals["mode"] == "manual"
    assert approvals["timeout"] == 300
    assert approvals["single_query_mode"] == "deny"
    assert approvals["unattended_mode"] == "deny"
    assert approvals["cron_mode"] == "deny"

    privacy_block = raw.split("privacy:", maxsplit=1)[1].split("memory:", maxsplit=1)[0]
    assert "gateway-only" in privacy_block.casefold()
    assert "redact_secrets" in privacy_block


def test_config_yaml_disables_browser_toolset_and_removes_unsafe_evaluate() -> None:
    config = yaml.safe_load((REPO_ROOT / "config.yaml").read_text(encoding="utf-8"))
    assert "browser" not in config
    assert "browser" in config["agent"]["disabled_toolsets"]
    assert "browser" not in config["platform_toolsets"]["cli"]


def test_config_yaml_removes_retired_and_unknown_hermes_keys() -> None:
    config = yaml.safe_load((REPO_ROOT / "config.yaml").read_text(encoding="utf-8"))
    assert "session_reset" not in config
    assert "verbose" not in config["agent"]
    assert "flush_min_turns" not in config["memory"]
    assert "web_search" not in config
    assert config["web"]["search_backend"] == "ddgs"
    assert int(config["_config_version"]) >= 46


def test_config_yaml_disables_hermes_v107_non_pentest_bundled_skills() -> None:
    config = yaml.safe_load((REPO_ROOT / "config.yaml").read_text(encoding="utf-8"))
    disabled = set(config["skills"]["disabled"])
    expected_v107_non_pentest = {
        "apple-notes",
        "apple-reminders",
        "blocked-page-recovery",
        "competitor-news-monitor",
        "document-to-action-items",
        "email-inbox-triage",
        "findmy",
        "github",
        "grounded-citations",
        "imessage",
        "meeting-action-items",
        "microsoft-office",
        "pdf",
        "product-price-monitor",
        "sdlc-review",
        "weekly-review-planning",
        "xurl",
    }
    assert expected_v107_non_pentest <= disabled
