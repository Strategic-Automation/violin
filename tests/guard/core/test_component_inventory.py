from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement.component_inventory import (
    COMPONENT_INVENTORY_RELATIVE_PATH,
    discover_component_lanes,
    discover_component_obligations,
    read_component_inventory,
)
from plugins.violin_guard.core.engagement.disposition_policy import collect_coverage_obligations
from plugins.violin_guard.handlers.ptt_handlers import _attach_recommended_lanes


def _write_components(eng: Path, rows: list[dict[str, str]]) -> Path:
    path = eng / COMPONENT_INVENTORY_RELATIVE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def test_read_component_inventory_dedupes_and_validates_layers(tmp_path: Path) -> None:
    path = _write_components(
        tmp_path,
        [
            {"layer": "api", "name": "GraphQL API", "entrypoint": "api/graphql"},
            {"layer": "api", "name": "graphql api", "entrypoint": "api/graphql"},
            {"layer": "worker", "name": "Media Scanner", "entrypoint": "api/scanner"},
        ],
    )

    items = read_component_inventory(path)

    assert [(i.layer, i.slug) for i in items] == [
        ("api", "graphql-api"),
        ("worker", "media-scanner"),
    ]


def test_read_component_inventory_rejects_unknown_layer(tmp_path: Path) -> None:
    path = _write_components(tmp_path, [{"layer": "magic", "name": "unknown"}])

    with pytest.raises(ValueError, match="invalid component layer"):
        read_component_inventory(path)


def test_component_obligations_flow_into_required_coverage(tmp_path: Path) -> None:
    _write_components(
        tmp_path,
        [
            {"layer": "transport", "name": "http-server"},
            {"layer": "api", "name": "graphql"},
            {"layer": "worker", "name": "scanner"},
        ],
    )

    assert discover_component_obligations(tmp_path) == (
        "component:transport:http-server",
        "component:api:graphql",
        "component:worker:scanner",
    )
    required = collect_coverage_obligations({}, engagement=tmp_path)
    assert "component:api:graphql" in required
    assert "component:worker:scanner" in required
    assert "component:transport:http-server" in required


def test_discover_component_lanes_routes_skills_and_skips_dispositioned(tmp_path: Path) -> None:
    _write_components(
        tmp_path,
        [
            {"layer": "api", "name": "graphql"},
            {"layer": "auth", "name": "sessions"},
            {"layer": "worker", "name": "ingest"},
        ],
    )
    matrix = tmp_path / "state" / "coverage-matrix.yaml"
    matrix.parent.mkdir(parents=True, exist_ok=True)
    matrix.write_text(
        "coverage:\n"
        "  component:auth:sessions:\n"
        "    status: tested\n"
        "    evidence_or_reason: evidence/vuln-research/auth.txt\n",
        encoding="utf-8",
    )

    lanes = discover_component_lanes(tmp_path)
    assert {lane["lane_id"]: lane["skill"] for lane in lanes} == {
        "component-api-graphql": "api-testing",
        "component-worker-ingest": "web-app",
    }

    payload: dict[str, object] = {}
    _attach_recommended_lanes(payload, str(tmp_path), "VULN_RESEARCH")
    assert any(lane["lane_id"] == "component-api-graphql" for lane in payload["recommended_lanes"])


def test_component_tested_requires_explicit_result_disposition(tmp_path: Path) -> None:
    from plugins.violin_guard.core.engagement.disposition_policy import disposition_entry_errors

    ev = tmp_path / "evidence" / "vuln-research" / "worker.txt"
    ev.parent.mkdir(parents=True)
    ev.write_text("probed\n", encoding="utf-8")

    missing = disposition_entry_errors(
        "component:worker:scanner",
        {"status": "tested", "evidence_or_reason": "evidence/vuln-research/worker.txt"},
        eng_dir=tmp_path,
    )
    assert missing and "result_disposition" in missing[0]

    negative_without_conf = disposition_entry_errors(
        "component:worker:scanner",
        {
            "status": "tested",
            "result_disposition": "negative",
            "evidence_or_reason": "evidence/vuln-research/worker.txt",
        },
        eng_dir=tmp_path,
    )
    assert negative_without_conf and "negative_confidence" in negative_without_conf[0]

    positive_ok = disposition_entry_errors(
        "component:worker:scanner",
        {
            "status": "tested",
            "result_disposition": "positive",
            "evidence_or_reason": "evidence/vuln-research/worker.txt",
        },
        eng_dir=tmp_path,
    )
    assert positive_ok == ()
