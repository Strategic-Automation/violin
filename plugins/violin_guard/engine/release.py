"""Release gate checks for the Violin plugin.

The checker is a REAL gate: it runs an isolated plugin import, compares the
manifest's provides_tools against the tools actually registered, and (unless
disabled) shells out to ruff and pytest. Failures surface as errors and cause
a non-zero exit code — so CI cannot pass a broken tree.

Heavy checks (ruff/pytest) are gated behind VIOLIN_CHECK_RELEASE_SKIP_HEAVY=1
(default: run them).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..core.results import GuardResult
from ..core.skills.skill_catalog import catalog_snapshot, validate_catalog
from ..core.skills.tool_registry import validate_tool_registry

__all__ = [
    "GuardResult",
    "ReleaseCheckResult",
    "check_release",
    "main",
    "resolve_reference",
]


def _project_python(repo_root: Path) -> str:
    """Prefer the repository virtualenv when a profile runtime invokes the CLI."""

    candidates = (
        repo_root / ".venv" / "Scripts" / "python.exe",
        repo_root / ".venv" / "bin" / "python",
    )
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return sys.executable


@dataclass
class ReleaseCheckResult(GuardResult):
    pass


def _plugin_root() -> Path:
    # plugins/violin_guard/engine/release.py -> plugins/violin_guard
    return Path(__file__).resolve().parents[1]


def _pytest_basetemp(repo_path: Path) -> str:
    """Create pytest's private temp directory under the ignored .pytest-tmp tree."""

    tmp_root = repo_path / ".pytest-tmp"
    tmp_root.mkdir(parents=True, exist_ok=True)
    return tempfile.mkdtemp(prefix="release-", dir=tmp_root)


def resolve_reference(source: Path, reference: str) -> Path:
    """Resolve a pentest skill reference from the skill package root."""
    source = source.resolve()
    for parent in (source.parent, *source.parents):
        if parent.name == "pentest" and parent.parent.name == "skills":
            return (parent / reference).resolve()
    raise ValueError(f"source is not inside skills/pentest: {source}")


def _check_manifest_and_changelog(
    root: Path, result: ReleaseCheckResult
) -> tuple[list[str], list[str]]:
    """Require exact SemVer equality across every published version surface."""
    plugin_yaml = root / "plugin.yaml"
    provides_tools: list[str] = []
    provides_hooks: list[str] = []
    versions: dict[str, str] = {}
    if plugin_yaml.exists():
        data = yaml.safe_load(plugin_yaml.read_text(encoding="utf-8"))
        version = str(data.get("version", "0.0.0"))
        versions["plugin manifest"] = version
        provides_tools = list(data.get("provides_tools", []) or [])
        if "provides_hooks" not in data:
            result.add_error("plugin.yaml must declare provides_hooks (Hermes Manifest v2)")
        else:
            provides_hooks = list(data.get("provides_hooks", []) or [])
        if "hooks" in data:
            result.add_error("plugin.yaml must use provides_hooks instead of legacy hooks")
        if "pip_dependencies" in data:
            result.add_error(
                "plugin.yaml must use python_dependencies instead of legacy pip_dependencies"
            )
        if not data.get("requires_hermes"):
            result.add_error("plugin.yaml must declare requires_hermes")
        if int(data.get("manifest_version") or 0) < 2:
            result.add_error("plugin.yaml must declare manifest_version: 2")
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            result.add_error(f"plugin.yaml version '{version}' is not a valid semver")
    else:
        result.add_error("plugin.yaml not found")

    repo = root.parent.parent
    pyproject = repo / "pyproject.toml"
    if pyproject.exists():
        project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
        versions["project"] = str(project.get("version", ""))
        dependencies = [str(value).lower() for value in project.get("dependencies", [])]
        if not any(value.startswith("pyyaml") for value in dependencies):
            result.add_error("PyYAML must be a runtime project dependency")
        else:
            result.add_info("PyYAML is declared as a runtime dependency")
    else:
        result.add_error("pyproject.toml not found")

    distribution = repo / "distribution.yaml"
    if distribution.exists():
        versions["distribution"] = str(
            yaml.safe_load(distribution.read_text(encoding="utf-8")).get("version", "")
        )
    else:
        result.add_error("distribution.yaml not found")

    changelog = repo / "CHANGELOG.md"
    if changelog.exists():
        match = re.search(
            r"(?m)^## (\d+\.\d+\.\d+)(?: \(Unreleased\))?\s*$",
            changelog.read_text(encoding="utf-8"),
        )
        if match:
            versions["changelog"] = match.group(1)
        else:
            result.add_error("CHANGELOG.md has no top SemVer entry")
    else:
        result.add_error("CHANGELOG.md not found")

    invalid = {
        name: value for name, value in versions.items() if not re.fullmatch(r"\d+\.\d+\.\d+", value)
    }
    for name, value in invalid.items():
        result.add_error(f"{name} version '{value}' is not exact SemVer")
    if versions and len(set(versions.values())) != 1:
        result.add_error(
            "version mismatch: " + ", ".join(f"{name}={value}" for name, value in versions.items())
        )
    elif versions:
        result.add_info(f"all version surfaces match {next(iter(versions.values()))}")

    return provides_tools, provides_hooks


def _check_isolated_import_and_tools(
    root: Path,
    provides_tools: list[str],
    result: ReleaseCheckResult,
    provides_hooks: list[str] | None = None,
) -> None:
    """Verify isolated plugin import in a clean subprocess and manifest/registry parity."""
    probe = """import importlib.util, json, sys
root, parent = sys.argv[1], sys.argv[2]
sys.path.insert(0, parent)
spec = importlib.util.spec_from_file_location(
    "violin_guard_release_check", root + "/__init__.py", submodule_search_locations=[root]
)
mod = importlib.util.module_from_spec(spec)
sys.modules["violin_guard_release_check"] = mod
spec.loader.exec_module(mod)
from violin_guard_release_check.core import schemas
defs = list(getattr(mod, "TOOL_DEFINITIONS", []) or [])
drift = [
    d.name for d in defs
    if d.schema.get("parameters") != schemas.to_tool_schema(d.model)["parameters"]
]
ctx_tools, ctx_hooks = [], []
class Ctx:
    def register_tool(self, name, *a, **k):
        ctx_tools.append(str(name))
    def register_hook(self, hook_name, cb):
        ctx_hooks.append(str(hook_name))
reg = getattr(mod, "register", None)
has_reg = callable(reg)
if has_reg:
    reg(Ctx())
print(json.dumps({
    "registered": sorted(getattr(mod, "REGISTERED_TOOLS", []) or []),
    "def_count": len(defs),
    "schema_drift": drift,
    "has_register": has_reg,
    "ctx_tools": sorted(ctx_tools),
    "ctx_hooks": sorted(ctx_hooks),
}))
"""
    proc = subprocess.run(
        [_project_python(root.parent.parent), "-c", probe, str(root), str(root.parent)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        result.add_error(
            f"plugin import failed: {detail[-1] if detail else f'exit {proc.returncode}'}"
        )
        return
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        result.add_error(f"plugin import probe returned invalid output: {exc}")
        return
    result.add_info("isolated plugin import OK")
    registered = sorted(payload["registered"])
    if not registered:
        result.add_warning("plugin exposes no REGISTERED_TOOLS list")
    elif sorted(provides_tools) != registered:
        result.add_error(
            f"provides_tools mismatch: manifest={sorted(provides_tools)} registered={registered}"
        )
    else:
        result.add_info("provides_tools matches registered tools")
    for name in payload["schema_drift"]:
        result.add_error(f"tool schema drift for {name}")
    if payload["def_count"] == len(registered):
        result.add_info("tool registry models and exported schemas are consistent")
    if provides_hooks is not None:
        if not payload["has_register"]:
            result.add_error("plugin exposes no callable register(ctx)")
        else:
            if sorted(provides_hooks) != sorted(payload["ctx_hooks"]):
                result.add_error(
                    "provides_hooks mismatch: manifest="
                    f"{sorted(provides_hooks)} registered={sorted(payload['ctx_hooks'])}"
                )
            else:
                result.add_info("provides_hooks matches registered hooks")
            if sorted(provides_tools) != sorted(payload["ctx_tools"]):
                result.add_error(
                    "register(ctx) tools mismatch: manifest="
                    f"{sorted(provides_tools)} ctx={sorted(payload['ctx_tools'])}"
                )


def _check_skill_snapshot(root: Path, result: ReleaseCheckResult) -> None:
    """Verify checked-in external-skill dependency manifest against approved catalog."""
    snapshot_path = root.parent.parent / "skills.snapshot.json"
    catalog_errors = validate_catalog()
    if catalog_errors:
        result.errors.extend(catalog_errors)
    elif not snapshot_path.exists():
        result.add_error("skills.snapshot.json not found")
    else:
        try:
            checked_in = json.loads(snapshot_path.read_text(encoding="utf-8"))
            expected = catalog_snapshot(root.parent.parent)
            for entry in expected["skills"]:
                entry.pop("path", None)
            if checked_in != expected:
                result.add_error("skills.snapshot.json does not match the approved skill catalog")
            else:
                result.add_info("external skill dependency snapshot matches catalog")
        except (OSError, json.JSONDecodeError) as exc:
            result.add_error(f"skills.snapshot.json is invalid: {exc}")


def _check_tool_registry(root: Path, result: ReleaseCheckResult) -> None:
    """Validate tool-registry.yaml schema, integrity, and sync against tool-catalog.md."""
    repo_root = root.parent.parent
    registry_path = repo_root / "skills" / "pentest" / "references" / "tool-registry.yaml"
    catalog_path = repo_root / "skills" / "pentest" / "references" / "tool-catalog.md"
    errors = validate_tool_registry(
        registry_path=registry_path,
        catalog_path=catalog_path,
        check_catalog_coverage=True,
    )
    if errors:
        result.errors.extend(errors)
    else:
        result.add_info("tool-registry.yaml is valid and synchronized with tool-catalog.md")


def _check_heavy_linter_and_tests(root: Path, result: ReleaseCheckResult) -> None:
    """Execute ruff and pytest heavy release gates unless opted out via env."""
    if os.environ.get("VIOLIN_CHECK_RELEASE_SKIP_HEAVY") == "1":
        result.add_info("heavy checks skipped (VIOLIN_CHECK_RELEASE_SKIP_HEAVY=1)")
        return

    repo_path = root.parent.parent
    repo_root = str(repo_path)
    python = _project_python(repo_path)
    try:
        ruff = subprocess.run(
            [python, "-m", "ruff", "check", "."],
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if ruff.returncode != 0:
            result.add_error("ruff check failed:\n" + (ruff.stdout or ruff.stderr).strip()[:2000])
        else:
            result.add_info("ruff check passed")
    except FileNotFoundError:
        result.add_warning("ruff not installed; skipped")

    basetemp = _pytest_basetemp(repo_path)
    try:
        pytest = subprocess.run(
            [
                python,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "--basetemp",
                basetemp,
            ],
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if pytest.returncode != 0:
            result.add_error(
                "test suite failed:\n" + (pytest.stdout or pytest.stderr).strip()[:2000]
            )
        else:
            result.add_info("test suite passed")
    except FileNotFoundError:
        result.add_warning("pytest not installed; skipped")
    finally:
        shutil.rmtree(basetemp, ignore_errors=True)


def _check_stale_skill_docs(root: Path, result: ReleaseCheckResult) -> None:
    """Scan skill documentation for stale or deprecated guard surface references."""
    profile_root = root.parent.parent
    skills_root = profile_root / "skills"
    forbidden = {
        "scripts/guard/": "removed legacy guard package",
        "hypothesis_guard.py": "removed hypothesis wrapper",
        "session_search": "unavailable session-search tool",
        "violin_record_history": "removed executor-owned history tool",
        "violin_message_tick": "removed model-visible message tool",
        "violin_guard.py close": "nonexistent close subcommand",
        "check-closeout": "nonexistent closeout subcommand",
        "sync-clear": "nonexistent sync-clear subcommand",
        "validate_scope_data": "private legacy scope validator",
        "violin_worker_spawn": "removed async worker tool",
        "violin_worker_status": "removed async worker tool",
        "violin_worker_steer": "removed async worker tool",
        "violin_worker_cancel": "removed async worker tool",
        "violin_worker_collect": "removed async worker tool",
        "violin_manage_deferred": "removed deferred testing tool",
        "handoff-graph.yaml": "removed scenario handoff graph",
        "handoff_trigger": "removed scenario handoff argument",
        "handoff_evidence": "removed scenario handoff argument",
        "parent_task_id": "removed scenario handoff argument",
        "VULN_RESEARCH": "removed legacy phase (use TESTING)",
        "PRIVESC": "removed legacy phase (use POST_EXPLOITATION)",
        "evidence/vuln-research/": "legacy phase directory (use evidence/testing/)",
        "vuln-research.md": "merged into playbooks/testing.md",
        "playbooks/exploitation.md": "merged into playbooks/testing.md",
    }
    if not skills_root.exists():
        return

    docs = [*skills_root.rglob("*.md"), *skills_root.rglob("*.yaml")]
    for doc in docs:
        try:
            text = doc.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            result.add_error(f"unreadable skill doc {doc.relative_to(profile_root)}: {exc}")
            continue
        for token, reason in forbidden.items():
            if token in text:
                result.add_error(
                    f"stale skill reference in {doc.relative_to(profile_root)}: "
                    f"{token!r} ({reason})"
                )
    if not any("stale skill reference" in error for error in result.errors):
        result.add_info("skill documentation matches the current guard surface")


def _check_active_documentation_contracts(root: Path, result: ReleaseCheckResult) -> None:
    repo = root.parent.parent
    docs = [repo / "README.md", *sorted((repo / "skills").rglob("*.md"))]
    stale_credit = re.compile(
        r"\b(?:Recon|RECON):?\s*5\s*(?:credits?|commands?|sync)|\b(?:Exploitation|EXPLOITATION):?\s*10\s*(?:credits?|commands?|sync)",
        re.IGNORECASE,
    )
    for path in docs:
        text = path.read_text(encoding="utf-8")
        if stale_credit.search(text):
            result.add_error(f"stale sync-credit contract in {path.relative_to(repo)}")
    if not any("contract in" in error for error in result.errors):
        result.add_info("active documentation contracts are current")


def check_release() -> ReleaseCheckResult:
    """Run all release gate checks. This is a REAL gate — failures add errors
    and cause a non-zero exit code (see CLI cmd_check_release)."""
    result = ReleaseCheckResult()
    root = _plugin_root()

    provides_tools, provides_hooks = _check_manifest_and_changelog(root, result)
    _check_isolated_import_and_tools(root, provides_tools, result, provides_hooks=provides_hooks)
    _check_skill_snapshot(root, result)
    _check_tool_registry(root, result)
    _check_heavy_linter_and_tests(root, result)

    tests_dir = root.parent.parent / "tests"
    if tests_dir.exists():
        result.add_info(f"tests directory found: {tests_dir}")
    else:
        result.add_warning("tests directory not found")

    _check_stale_skill_docs(root, result)
    _check_active_documentation_contracts(root, result)
    return result


def main() -> int:
    """Print release diagnostics and return nonzero only when errors exist."""
    result = check_release()
    for item in result.errors:
        print(f"ERROR: {item}")
    for item in result.warnings:
        print(f"WARN: {item}")
    for item in result.infos:
        print(f"OK: {item}")
    return 1 if result.errors else 0


if __name__ == "__main__":
    sys.exit(main())
