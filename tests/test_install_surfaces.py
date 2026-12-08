"""Install surfaces must re-enable the CLI toolset after plugin admission.

On current Hermes, the documented ``plugins disable`` / ``plugins enable``
dependency-admission cycle removes ``violin_guard`` from
``platform_toolsets.cli``. Every documented install path therefore has to follow
it with ``hermes -p <profile> tools enable violin_guard`` or CLI chat sessions
expose no ``violin_*`` tools. The install docs also have to tell operators to
restart an already-running multiplexed gateway so it reloads newly admitted
plugin dependencies.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_PLUGINS_ENABLE = re.compile(r"plugins\s+enable\s+violin_guard")
_TOOLS_ENABLE = re.compile(r"tools\s+enable\s+violin_guard")


def _assert_tools_enable_follows_plugins_enable(text: str, *, label: str) -> None:
    plugins = _PLUGINS_ENABLE.search(text)
    tools = _TOOLS_ENABLE.search(text)

    assert plugins, f"{label} never runs the plugin dependency-admission command"
    assert tools, f"{label} never re-enables the violin_guard toolset"
    assert tools.start() > plugins.start(), (
        f"{label} must enable the toolset after plugins enable restores registration"
    )


def test_smoke_test_reenables_the_guard_toolset_after_admission() -> None:
    _assert_tools_enable_follows_plugins_enable(
        (ROOT / "scripts" / "smoke-test.sh").read_text(encoding="utf-8"),
        label="scripts/smoke-test.sh",
    )


def test_dockerfile_reenables_the_guard_toolset_after_admission() -> None:
    _assert_tools_enable_follows_plugins_enable(
        (ROOT / "Dockerfile").read_text(encoding="utf-8"),
        label="Dockerfile",
    )


def test_readme_reenables_the_guard_toolset_after_admission() -> None:
    _assert_tools_enable_follows_plugins_enable(
        (ROOT / "README.md").read_text(encoding="utf-8"),
        label="README.md",
    )


def test_docs_guide_reenables_the_guard_toolset_and_notes_gateway_restart() -> None:
    guide = (ROOT / "docs" / "guide.html").read_text(encoding="utf-8")

    _assert_tools_enable_follows_plugins_enable(guide, label="docs/guide.html")
    assert re.search(
        r"hermes gateway restart|restart (the|your) .*gateway", guide, re.IGNORECASE
    ), "docs/guide.html must document restarting an already-running multiplexed gateway"


def test_readme_notes_restarting_a_running_gateway() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "gateway" in readme.lower() and re.search(
        r"hermes gateway restart|restart the service", readme, re.IGNORECASE
    ), "README must document restarting an already-running multiplexed gateway"


def test_distributed_profile_omits_pytest_hints_and_ships_runtime_contract_in_soul() -> None:
    import yaml

    distribution = yaml.safe_load((ROOT / "distribution.yaml").read_text(encoding="utf-8"))
    owned = set(distribution.get("distribution_owned") or [])
    assert "pyproject.toml" not in owned
    assert "pytest.ini" not in owned
    assert "SOUL.md" in owned

    pyproject_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.pytest.ini_options]" not in pyproject_text
    assert (ROOT / "pytest.ini").is_file()

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "python_dependencies" in dockerfile
    assert "sed -i" not in dockerfile

    soul = (ROOT / "SOUL.md").read_text(encoding="utf-8")
    for token in (
        "violin_exec",
        "violin_record_ptt",
        "violin_review_batch",
        "violin_submit_finding",
        "execute_code",
        "state/checkpoint.json",
    ):
        assert token in soul, f"SOUL.md must carry runtime contract token {token!r}"
