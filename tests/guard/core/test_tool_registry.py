"""Unit and integration tests for the structured, load-on-demand tool selection registry."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from plugins.violin_guard import handlers, registry
from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.core.skills.tool_registry import (
    MAX_SELECT_RESULTS,
    REQUIRED_TOOL_CATEGORIES,
    SLICE_FIELDS,
    ToolEntryModel,
    ToolRegistryModel,
    default_catalog_path,
    load_tool_registry,
    select_tools,
    validate_tool_registry,
)

ROOT = Path(__file__).resolve().parents[3]
CLI_SCRIPT = ROOT / "scripts" / "violin_guard.py"

CORE_REQUIRED_TOOLS = {
    "nmap",
    "masscan",
    "subfinder",
    "httpx",
    "feroxbuster",
    "ffuf",
    "gobuster",
    "nuclei",
    "nikto",
    "sqlmap",
    "hydra",
    "nxc",
    "evil-winrm",
    "impacket",
    "curl",
    "openssl",
    "testssl",
}


def _sample_entry(tool_id: str = "nmap", **overrides) -> dict:
    base = {
        "id": tool_id,
        "categories": ["recon"],
        "capabilities": ["tcp-port-scan"],
        "preferred_for": ["Port discovery"],
        "alternatives": [],
        "noninteractive": True,
        "structured_outputs": ["-oX (XML)"],
        "requirements": [],
        "avoid_when": [],
        "evidence_hint": "Save -oX under evidence/recon/",
        "skill_ref": "pentest/playbooks/recon.md",
    }
    base.update(overrides)
    return base


def test_shipped_registry_validates_and_covers_core_tools_and_categories() -> None:
    model = load_tool_registry()
    errors = validate_tool_registry(model)
    assert errors == ()

    ids = {entry.id for entry in model.tools}
    assert ids >= CORE_REQUIRED_TOOLS

    categories = {cat for entry in model.tools for cat in entry.categories}
    assert categories >= REQUIRED_TOOL_CATEGORIES

    # Single execution boundary remains violin_exec; no per-tool execution wrappers.
    for tool_id in CORE_REQUIRED_TOOLS:
        assert f"violin_{tool_id.replace('-', '_')}" not in registry.REGISTERED_TOOLS


def test_schema_forbids_extra_fields_and_malformed_capabilities() -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        ToolEntryModel.model_validate({**_sample_entry(), "unexpected_field": 123})

    with pytest.raises(ValidationError, match="extra_forbidden"):
        ToolRegistryModel.model_validate({"tools": [_sample_entry()], "unexpected": True})

    # Empty capabilities list, blank strings, punctuation-only, or non-string items are rejected.
    for bad_caps in ([], [""], ["   "], ["---"], [{"name": "scan"}], ["dup", "dup"]):
        with pytest.raises(ValidationError):
            ToolEntryModel.model_validate(_sample_entry(capabilities=bad_caps))

    errors = validate_tool_registry({"tools": [_sample_entry(capabilities=[""])]})
    assert errors
    assert any("capabilities" in err for err in errors)


def test_duplicate_ids_and_broken_alternatives_are_rejected() -> None:
    dup_payload = {"tools": [_sample_entry("nmap"), _sample_entry("nmap")]}
    with pytest.raises(ValidationError, match="duplicate tool id"):
        ToolRegistryModel.model_validate(dup_payload)

    dup_errors = validate_tool_registry(dup_payload, check_catalog_coverage=False)
    assert any("duplicate tool id" in err for err in dup_errors)

    broken_alt_payload = {"tools": [_sample_entry("nmap", alternatives=["nonexistent-scanner"])]}
    with pytest.raises(ValidationError, match="unknown alternative"):
        ToolRegistryModel.model_validate(broken_alt_payload)

    broken_errors = validate_tool_registry(broken_alt_payload, check_catalog_coverage=False)
    assert any("unknown alternative" in err for err in broken_errors)

    self_alt_payload = {"tools": [_sample_entry("nmap", alternatives=["nmap"])]}
    with pytest.raises(ValidationError, match="cannot list itself"):
        ToolRegistryModel.model_validate(self_alt_payload)


def test_select_tools_filters_noninteractive_structured_and_bounds_slice() -> None:
    interactive_web = select_tools(
        goal="intercept proxy",
        category="web-discovery",
        require_noninteractive=False,
    )
    assert any(item["id"] == "burpsuite" for item in interactive_web)

    noninteractive_web = select_tools(
        goal="intercept proxy",
        category="web-discovery",
        require_noninteractive=True,
    )
    assert all(item["noninteractive"] is True for item in noninteractive_web)
    assert all(item["id"] != "burpsuite" for item in noninteractive_web)

    structured_tls = select_tools(
        goal="tls cipher audit",
        category="network-services",
        require_noninteractive=True,
        require_structured_output=True,
    )
    assert structured_tls
    assert structured_tls[0]["id"] == "testssl"
    assert all(item["structured_outputs"] for item in structured_tls)

    # Exact compact slice contract and hard upper bound.
    bounded = select_tools(category="recon", max_results=50)
    assert len(bounded) <= MAX_SELECT_RESULTS
    for item in bounded:
        assert tuple(item.keys()) == SLICE_FIELDS


def test_doc_drift_detection_against_tool_catalog(tmp_path: Path) -> None:
    model = load_tool_registry()
    original_catalog = default_catalog_path().read_text(encoding="utf-8")

    # Missing coverage: tool added to tool-catalog.md without registry entry.
    drifted_catalog = tmp_path / "tool-catalog.md"
    drifted_catalog.write_text(
        original_catalog + "\n| **phantomscan** | `phantomscan` | Unregistered tool |\n",
        encoding="utf-8",
    )
    errors = validate_tool_registry(model, catalog_path=drifted_catalog)
    assert any("phantomscan" in err and "missing from tool-registry.yaml" in err for err in errors)

    # Reverse drift: tool in registry absent from tool-catalog.md.
    trimmed_catalog = tmp_path / "tool-catalog-trimmed.md"
    trimmed_catalog.write_text(
        "\n".join(line for line in original_catalog.splitlines() if "**testssl**" not in line),
        encoding="utf-8",
    )
    reverse_errors = validate_tool_registry(model, catalog_path=trimmed_catalog)
    assert any("testssl" in err and "missing from tool-catalog.md" in err for err in reverse_errors)


def test_load_tool_registry_rejects_broken_yaml_file(tmp_path: Path) -> None:
    bad_file = tmp_path / "tool-registry.yaml"
    bad_file.write_text(
        yaml.safe_dump({"tools": [_sample_entry("nmap", alternatives=["missing"])]}),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_tool_registry(bad_file)


def test_violin_status_on_demand_tool_selection_keeps_default_compact(tmp_path: Path) -> None:
    eng_dir = tmp_path / "eng"
    assert bootstrap.init_engagement(eng_dir, host="10.0.0.1") == 0

    default_validated = schemas.validate_args(
        schemas.StatusArgsModel, {"eng_dir": str(eng_dir)}, strict=True
    )
    default_out = json.loads(handlers.handle_status(default_validated.model_dump()))
    assert "tool_selection" not in default_out

    with pytest.raises(ValidationError):
        schemas.validate_args(
            schemas.StatusArgsModel,
            {"eng_dir": str(eng_dir), "unknown_flag": "x"},
            strict=True,
        )

    for removed_key in ("tool_goal", "tool_category"):
        with pytest.raises(ValidationError):
            schemas.validate_args(
                schemas.StatusArgsModel,
                {"eng_dir": str(eng_dir), removed_key: "recon"},
                strict=True,
            )


def test_cli_select_tool_command() -> None:
    completed = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "select-tool",
            "--goal",
            "http directory fuzzing",
            "--category",
            "web-discovery",
            "--noninteractive",
            "--structured",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=20,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["require_noninteractive"] is True
    assert payload["require_structured_output"] is True
    tools = payload["tools"]
    assert 1 <= len(tools) <= 5
    assert all(item["noninteractive"] is True for item in tools)
    assert all(item["structured_outputs"] for item in tools)
    assert any(item["id"] in {"ffuf", "feroxbuster"} for item in tools)


def test_goal_slice_is_substantially_smaller_than_full_tool_catalog() -> None:
    catalog_text = default_catalog_path().read_text(encoding="utf-8")
    registry_text = (ROOT / "skills" / "pentest" / "references" / "tool-registry.yaml").read_text(
        encoding="utf-8"
    )
    slice_payload = select_tools(
        goal="http directory fuzzing",
        category="web-discovery",
        require_noninteractive=True,
        require_structured_output=True,
        max_results=5,
    )
    serialized_slice = json.dumps(slice_payload, ensure_ascii=False)
    assert len(slice_payload) <= 5
    assert slice_payload[0]["id"] in {"ffuf", "feroxbuster"}
    assert len(serialized_slice) < len(catalog_text) * 0.35
    assert len(serialized_slice) < len(registry_text) * 0.15


def test_dead_orchestration_tools_and_modules_removed() -> None:
    import importlib

    from plugins.violin_guard.core.engagement import state
    from plugins.violin_guard.core.schema_tasks import RecordPttArgsModel
    from plugins.violin_guard.registry import REGISTERED_TOOLS

    retired = {
        "violin_manage_deferred",
        "violin_worker_spawn",
        "violin_worker_status",
        "violin_worker_steer",
        "violin_worker_cancel",
        "violin_worker_collect",
    }
    assert not (set(REGISTERED_TOOLS) & retired)
    assert len(REGISTERED_TOOLS) == 14
    for mod in (
        "plugins.violin_guard.core.engagement.handoffs",
        "plugins.violin_guard.core.engagement.handoff_graph",
        "plugins.violin_guard.core.engagement.deferred",
        "plugins.violin_guard.handlers.worker_handlers",
        "plugins.violin_guard.handlers.deferred_handlers",
    ):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(mod)
    assert not (
        {"parent_task_id", "handoff_trigger", "handoff_evidence"}
        & set(RecordPttArgsModel.model_fields)
    )
    assert (
        callable(state.register_lane)
        and callable(state.stop_lane)
        and callable(state.list_active_lanes)
    )
