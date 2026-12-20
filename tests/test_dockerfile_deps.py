"""Dockerfile Hermes environment must enforce plugin.yaml dependency floors."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_installs_plugin_python_dependencies_with_specifiers() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "COPY plugins/violin_guard/plugin.yaml /tmp/violin_guard_plugin.yaml" in dockerfile
    assert "python_dependencies" in dockerfile
    assert "ARG HERMES_TAG=v1.0.7" in dockerfile
    assert "ARG HERMES_COMMIT=364f6582025d4c9c85690e1030924699f175b02d" in dockerfile
    assert (
        "UV_PROJECT_ENVIRONMENT=/opt/hermes uv sync --project /opt/hermes-agent "
        "--frozen --no-dev --extra ddgs --python 3.14" in dockerfile
    )
    assert (
        "uv pip freeze --python /opt/hermes/bin/python | grep -Ev '^-e | @ file://' > /tmp/hermes_constraints.txt"
        in dockerfile
    )
    assert (
        "uv pip install --python /opt/hermes/bin/python --no-upgrade "
        "-c /tmp/hermes_constraints.txt -r /tmp/violin_guard_reqs.txt" in dockerfile
    )
    assert (
        "rm -f /tmp/violin_guard_plugin.yaml /tmp/violin_guard_reqs.txt /tmp/hermes_constraints.txt"
        in dockerfile
    )


def test_dockerfile_does_not_install_unpinned_guard_dependencies() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    for pkg in ("filelock", "bashlex", "netaddr", "yarl", "ddgs"):
        assert not re.search(rf"^\s*{re.escape(pkg)}\s*\\?$", dockerfile, re.MULTILINE), (
            f"Dockerfile must not install unpinned bare {pkg}"
        )


def test_plugin_manifest_python_dependencies_have_version_floors() -> None:
    manifest = yaml.safe_load(
        (ROOT / "plugins" / "violin_guard" / "plugin.yaml").read_text(encoding="utf-8")
    )
    deps = manifest["python_dependencies"]
    assert isinstance(deps, list) and deps

    by_name = {Requirement(spec).name: Requirement(spec) for spec in deps}
    for pkg in ("filelock", "bashlex", "netaddr", "yarl"):
        assert pkg in by_name
        assert str(by_name[pkg].specifier), f"{pkg} must declare a version specifier"

    assert "filelock>=4.3.0,<5" in deps
    assert by_name["filelock"].specifier == SpecifierSet(">=4.3.0,<5")
    assert "cryptography>=50.0.0,<52" in deps
    assert by_name["cryptography"].specifier == SpecifierSet(">=50.0.0,<52")
