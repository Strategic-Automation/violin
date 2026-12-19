"""Guard dependencies must be visible to Hermes without the root project."""

import ast
import tomllib
from pathlib import Path

import yaml
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet


def test_plugin_declares_imported_runtime_dependencies():
    root = Path(__file__).resolve().parents[3]
    plugin = root / "plugins" / "violin_guard"
    manifest = yaml.safe_load((plugin / "plugin.yaml").read_text(encoding="utf-8"))
    assert "pip_dependencies" not in manifest, "use Hermes Manifest v2 python_dependencies"
    declared = {Requirement(spec).name: spec for spec in manifest["python_dependencies"]}
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    development = {Requirement(spec).name: spec for spec in project["project"]["dependencies"]}
    distributions = {"yaml": "pyyaml", "markdown_it": "markdown-it-py"}
    imports = set()
    for source in plugin.rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imports.add(node.module.split(".")[0])
    required = {distributions.get(name, name) for name in imports} & development.keys()
    assert required <= declared.keys()
    assert all(spec == development[name] for name, spec in declared.items())


def test_plugin_allows_hermes_android_psutil_source_version():
    # Hermes resolves all platform branches, including its Android Git build.
    root = Path(__file__).resolve().parents[3]
    manifest = yaml.safe_load(
        (root / "plugins/violin_guard/plugin.yaml").read_text(encoding="utf-8")
    )
    requirement = next(
        Requirement(spec)
        for spec in manifest["python_dependencies"]
        if Requirement(spec).name == "psutil"
    )
    assert requirement.specifier.contains("8.0.0")


def test_plugin_manifest_uses_hermes_v2_fields():
    root = Path(__file__).resolve().parents[3]
    plugin = root / "plugins" / "violin_guard"
    manifest = yaml.safe_load((plugin / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 2
    assert manifest["api_version"] == 1
    assert manifest["requires_hermes"]
    assert manifest["license"] == "MIT"
    assert "provides_hooks" in manifest and "hooks" not in manifest
    assert "toolsets" not in manifest and "app_style" not in manifest


def test_packaged_plugin_identity_matches_dependency_discovery_directory():
    root = Path(__file__).resolve().parents[3]
    plugin = root / "plugins" / "violin_guard"
    manifest = yaml.safe_load((plugin / "plugin.yaml").read_text(encoding="utf-8"))
    config = yaml.safe_load((root / "config.yaml").read_text(encoding="utf-8"))
    assert manifest["name"] == plugin.name
    assert manifest["name"] in config["plugins"]["enabled"]


def test_project_requires_python_supports_hermes_python_range() -> None:
    root = Path(__file__).resolve().parents[3]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    spec = SpecifierSet(project["requires-python"])
    for version in ("3.11.0", "3.13.0", "3.14.0"):
        assert spec.contains(version), f"requires-python {spec} must allow Python {version}"
    assert not spec.contains("3.10.0")
    assert not spec.contains("3.15.0")


def test_plugin_dependencies_accept_hermes_v107_pinned_versions() -> None:
    root = Path(__file__).resolve().parents[3]
    manifest = yaml.safe_load(
        (root / "plugins" / "violin_guard" / "plugin.yaml").read_text(encoding="utf-8")
    )
    plugin_specs = {
        Requirement(spec).name: Requirement(spec).specifier
        for spec in manifest["python_dependencies"]
    }
    hermes_v107_pins = {
        "cryptography": "50.0.2",
        "filelock": "4.3.2",
        "pydantic": "2.14.1",
        "psutil": "7.2.2",
        "pyyaml": "6.0.3",
        "yarl": "1.25.1",
        "markdown-it-py": "4.2.0",
    }
    for package, version in hermes_v107_pins.items():
        assert plugin_specs[package].contains(version), (
            f"{package} spec {plugin_specs[package]} must accept Hermes v1.0.7 pin {version}"
        )
    assert plugin_specs["psutil"].contains("8.0.0")
    assert plugin_specs["cryptography"].contains("50.0.0")  # Hermes v0.21.5 exact pin
    assert plugin_specs["cryptography"].contains("51.0.1")
    assert not plugin_specs["cryptography"].contains("49.9.9")
    assert plugin_specs["filelock"].contains("4.5.0")
    assert not plugin_specs["filelock"].contains("4.2.9")
