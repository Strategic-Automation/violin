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
    assert (
        "uv pip install --python /opt/hermes/bin/python -r /tmp/violin_guard_reqs.txt" in dockerfile
    )
    assert '"duckduckgo-search>=6.0.0"' in dockerfile
    assert "rm -f /tmp/violin_guard_plugin.yaml /tmp/violin_guard_reqs.txt" in dockerfile


def test_dockerfile_does_not_install_unpinned_guard_dependencies() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    for pkg in ("filelock", "bashlex", "netaddr", "yarl", "duckduckgo-search"):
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
