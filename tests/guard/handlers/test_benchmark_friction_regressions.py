"""Regression coverage for benchmark-observed guard friction (lanes, API9 matcher, titles)."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

from plugins.violin_guard import orchestrator
from plugins.violin_guard.core.engagement import ptt
from plugins.violin_guard.core.evidence import findings
from plugins.violin_guard.handlers import ptt_handlers
from plugins.violin_guard.handlers.ptt_gates import pending_close_errors

_SPEC = {
    "openapi": "3.1.0",
    "paths": {
        "/api/v1/auth/login": {"post": {}},
        "/api/v1/users/{user_uuid}": {"get": {}},
        "/api/v1/testimonials/": {"put": {}},
        "/api/v1/testimonials-extra": {"delete": {}},
    },
}


def _engagement(tmp_path: Path, commands: list[str]) -> Path:
    eng = tmp_path / "eng"
    (eng / "evidence" / "executions").mkdir(parents=True)
    (eng / "evidence" / "recon").mkdir(parents=True)
    (eng / "evidence" / "recon" / "openapi.json").write_text(json.dumps(_SPEC), encoding="utf-8")
    for index, command in enumerate(commands):
        (eng / "evidence" / "executions" / f"r{index}.json").write_text(
            json.dumps({"command": command}), encoding="utf-8"
        )
    return eng


def _untested(eng: Path) -> set[str]:
    return {
        op for family in orchestrator.discover_schema_families(eng) for op in family["untested_ops"]
    }


def _tested(eng: Path) -> set[str]:
    families = orchestrator.discover_schema_families(eng)
    tested: set[str] = set()
    for family in families:
        tested |= set(family["all_ops"]) - set(family["untested_ops"])
    return tested


def test_recommended_lanes_attach_on_existing_task_transition() -> None:
    """The lane hint must live in the reachable ``[~]`` branch, not a dead ``elif``."""
    source = inspect.getsource(ptt_handlers.handle_record_ptt)
    after = source.split('if status == "[~]":', 1)[1]
    live_branch = after.split("elif", 1)[0]
    assert "_attach_recommended_lanes" in live_branch
    assert source.count('elif status == "[~]":') == 0


def test_infer_http_method_handles_flags_before_heuristics() -> None:
    assert orchestrator._infer_http_method("curl -X POST https://t/api") == "post"
    assert orchestrator._infer_http_method("curl --request=DELETE https://t/api") == "delete"
    assert orchestrator._infer_http_method("curl -XPUT https://t/api") == "put"
    assert orchestrator._infer_http_method("curl -G --data-urlencode 'a=1' https://t/api") == "get"
    assert orchestrator._infer_http_method("curl -I https://t/api") == "head"
    assert orchestrator._infer_http_method("curl -sSI https://t/api") == "head"
    assert orchestrator._infer_http_method("curl --head https://t/api") == "head"
    assert orchestrator._infer_http_method("curl -sS -i https://t/api") == "get"
    assert orchestrator._infer_http_method("curl -sSi https://t/api") == "get"
    assert orchestrator._infer_http_method("curl --include https://t/api") == "get"
    assert orchestrator._infer_http_method("curl -sS -i -d 'a=1' https://t/api") == "post"
    assert orchestrator._infer_http_method("curl -sS -i -X DELETE https://t/api") == "delete"
    assert orchestrator._infer_http_method("curl -d 'a=1' https://t/api") == "post"
    assert (
        orchestrator._infer_http_method("curl -sS -H 'If-None-Match: x' -o /tmp/I https://t/api")
        == "get"
    )
    assert orchestrator._infer_http_method("curl -sS -d 'k=v' -G https://t/api") == "get"
    assert orchestrator._infer_http_method("curl -sS -d '-I' https://t/api") == "post"
    assert orchestrator._infer_http_method("curl https://t/api") == "get"


def test_compound_command_records_each_segment_method(tmp_path: Path) -> None:
    eng = _engagement(
        tmp_path,
        [
            "T=$(curl -X POST https://t/api/v1/auth/login -d '{}') && "
            "curl -isS https://t/api/v1/users/abc-123"
        ],
    )
    untested = _untested(eng)
    assert "POST /api/v1/auth/login" not in untested
    assert "GET /api/v1/users/{user_uuid}" not in untested


def test_get_data_urlencode_is_not_treated_as_post(tmp_path: Path) -> None:
    eng = _engagement(
        tmp_path,
        ["curl -G --data-urlencode 'u=http://x' https://t/api/v1/users/abc-123"],
    )
    assert "GET /api/v1/users/{user_uuid}" in _tested(eng)


def test_trailing_slash_path_matches_without_extra_prefix(tmp_path: Path) -> None:
    eng = _engagement(
        tmp_path,
        [
            "curl -X PUT https://t/api/v1/testimonials/7",
            "curl -X DELETE https://t/api/v1/testimonials-extra",
        ],
    )
    tested = _tested(eng)
    assert "PUT /api/v1/testimonials/" in tested
    assert "DELETE /api/v1/testimonials-extra" in tested


def test_closeout_checkpoint_hint_flags_stale_active_checkpoint(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    (eng / "state" / "checkpoint.json").write_text(
        json.dumps({"engagement_state": "active", "active_task_id": "PT-105"}), encoding="utf-8"
    )
    payload: dict[str, object] = {}
    ptt_handlers._attach_closeout_checkpoint_hint(payload, str(eng), "PT-105")
    assert payload["checkpoint_stale"] is True
    assert "checkpoint" in str(payload["next_action"]).lower()

    fresh: dict[str, object] = {}
    (eng / "state" / "checkpoint.json").write_text(
        json.dumps({"engagement_state": "completed", "active_task_id": ""}), encoding="utf-8"
    )
    ptt_handlers._attach_closeout_checkpoint_hint(fresh, str(eng), "PT-105")
    assert "checkpoint_stale" not in fresh


def test_credential_pair_titles_are_not_bundling_warnings() -> None:
    assert (
        findings.bundling_warnings("Default administrative credentials (admin/admin) accepted")
        == []
    )
    assert findings.bundling_warnings("Weak password (root/root) grants admin") == []


def test_multi_surface_parenthetical_titles_still_warn() -> None:
    warnings = findings.bundling_warnings("SQL injection in filter (color/sort)")
    assert any("slash-separated" in warning for warning in warnings)
    assert "(color/sort)" in " ".join(warnings)
    assert findings.bundling_warnings("Coupon abuse (price/quantity/coupon tamper)")


def _scoped(eng: Path) -> Path:
    (eng / "scope").mkdir(parents=True, exist_ok=True)
    (eng / "scope" / "scope.yaml").write_text(
        """targets:
  urls:
    - https://t.example
""",
        encoding="utf-8",
    )
    return eng


def test_recon_activation_names_the_missing_exit_categories(tmp_path: Path) -> None:
    eng = _scoped(_engagement(tmp_path, ["curl -isS https://t/api/v1/auth/login"]))
    payload: dict[str, object] = {}

    ptt_handlers._attach_recommended_lanes(payload, str(eng), "RECON")

    assert payload["exit_requirements"], "RECON activation must name what still blocks the close"
    assert "evidence/recon/" in str(payload["exit_requirement_hint"])


def test_other_phases_get_no_recon_exit_hint(tmp_path: Path) -> None:
    eng = _engagement(tmp_path, ["curl -isS https://t/api/v1/auth/login"])
    payload: dict[str, object] = {}

    ptt_handlers._attach_recommended_lanes(payload, str(eng), "EXPLOITATION")

    assert "exit_requirements" not in payload


def test_pending_close_errors_names_the_gate_without_raising(tmp_path: Path) -> None:
    eng = _scoped(_engagement(tmp_path, []))
    (eng / "state").mkdir(parents=True, exist_ok=True)
    ptt_path = eng / "state" / "ptt.md"
    ptt.create_task(ptt_path, "PT-101", "Recon sweep", "RECON")

    errors = pending_close_errors(eng, "PT-101")

    assert errors, "an unsatisfied RECON close must report its requirements"
    assert "evidence/recon" in errors[0] or "PTT" in errors[0]


def test_depth_reminder_mentions_non_rest_agent_surfaces(tmp_path: Path) -> None:
    eng = _engagement(tmp_path, [])
    payload: dict[str, object] = {}

    ptt_handlers._attach_recommended_lanes(payload, str(eng), "VULN_RESEARCH")

    reminder = str(payload.get("depth_reminder") or "").lower()
    assert "mcp" in reminder and "tools/list" in reminder


def test_recon_exit_requires_non_rest_surface_probe_even_with_openapi(tmp_path: Path) -> None:
    from plugins.violin_guard.handlers.ptt_gates import recon_exit_missing

    eng = _scoped(_engagement(tmp_path, []))
    missing_before = recon_exit_missing(eng)
    assert any("non-REST/RPC/agent" in item for item in missing_before)

    (eng / "evidence" / "recon" / "mcp-probe.txt").write_text("absent\n", encoding="utf-8")
    missing_after = recon_exit_missing(eng)
    assert not any("non-REST/RPC/agent" in item for item in missing_after)
