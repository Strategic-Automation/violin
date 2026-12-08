"""Readiness checks for Hermes plugin-catalog submission of violin_guard."""

import ast
import re
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]


def test_plugin_has_no_private_agent_imports() -> None:
    """No plugin module may import private Hermes ``agent.*`` internals."""
    plugin_dir = _REPO_ROOT / "plugins" / "violin_guard"
    offenders: list[str] = []

    for source in sorted(plugin_dir.rglob("*.py")):
        text = source.read_text(encoding="utf-8")
        rel = source.relative_to(_REPO_ROOT).as_posix()
        if "from agent." in text or "import agent." in text:
            offenders.append(rel)
            continue
        tree = ast.parse(text, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(
                alias.name == "agent" or alias.name.startswith("agent.") for alias in node.names
            ):
                offenders.append(rel)
                break
            if (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and node.module
                and (node.module == "agent" or node.module.startswith("agent."))
            ):
                offenders.append(rel)
                break

    assert offenders == [], f"Private agent.* imports found: {offenders}"


def test_plugin_catalog_doc_documents_submission_contract() -> None:
    """Catalog submission docs exist and document manifest & catalog template."""
    doc_path = _REPO_ROOT / "docs" / "PLUGIN_CATALOG.md"
    assert doc_path.is_file(), f"Missing {doc_path}"
    content = doc_path.read_text(encoding="utf-8")
    assert "requires_hermes" in content
    assert "plugin-catalog/violin-guard.yaml" in content

    match = re.search(r"```yaml\s*\n(.*?)\n```", content, re.DOTALL)
    assert match is not None, "Missing YAML template block in docs/PLUGIN_CATALOG.md"
    catalog_template = yaml.safe_load(match.group(1))
    manifest = yaml.safe_load(
        (_REPO_ROOT / "plugins" / "violin_guard" / "plugin.yaml").read_text(encoding="utf-8")
    )
    capabilities = catalog_template["capabilities"]
    assert capabilities["provides_tools"] == manifest["provides_tools"]
    assert capabilities["provides_hooks"] == manifest["provides_hooks"]
