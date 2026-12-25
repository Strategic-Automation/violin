"""Overhead benchmark and shared contract tests for the 4 cohesive record tools (#240)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from plugins.violin_guard import handlers, registry
from plugins.violin_guard.core.engagement import (
    board_logs,
    bootstrap,
    continuity,
    dispositions,
    hypotheses,
    state,
)
from plugins.violin_guard.core.engagement.disposition_policy import EXPECTED_METHODOLOGY_GATES

RECORD_TOOL_NAMES = (
    "violin_record_hypothesis",
    "violin_record_board_log",
    "violin_record_dispositions",
    "violin_record_checkpoint",
)

DIRECT_HANDLERS = {
    "violin_record_hypothesis": handlers.handle_record_hypothesis,
    "violin_record_board_log": handlers.handle_record_board_log,
    "violin_record_dispositions": handlers.handle_record_dispositions,
    "violin_record_checkpoint": handlers.handle_record_checkpoint,
}


def _tool_def(name: str) -> registry.ToolDefinition:
    return next(defn for defn in registry.TOOL_DEFINITIONS if defn.name == name)


def _tool(name: str):
    return registry._validated_handler(_tool_def(name))


def _compact_json(payload: Any) -> str:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def _setup_synthetic_engagement(eng_dir: Path, obligations: list[str]) -> None:
    assert bootstrap.init_engagement(eng_dir, host="10.10.10.10", ctf=False, session_id="s1") == 0
    scope_path = eng_dir / "scope" / "scope.yaml"
    scope_data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    scope_data["engagement"] = {
        "audit_mode": True,
        "require_methodology_gates": True,
        "coverage_obligations": obligations,
    }
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    bootstrap._seed_coverage_matrix(eng_dir, scope_data)

    ev_dir = eng_dir / "evidence" / "vuln-research"
    ev_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(1, 3):
        (ev_dir / f"probe-{idx}.txt").write_text(
            f"HTTP/1.1 200 OK\nX-Probe: synthetic-{idx}\n",
            encoding="utf-8",
        )


@dataclass(frozen=True)
class WorkflowMeasurement:
    calls: int
    request_chars: int
    response_chars: int
    schema_chars: int

    @property
    def roundtrip_chars(self) -> int:
        return self.request_chars + self.response_chars

    @property
    def total_with_schema_chars(self) -> int:
        return self.roundtrip_chars + self.schema_chars


@pytest.mark.parametrize("tool_name", RECORD_TOOL_NAMES)
def test_all_record_tools_share_schema_and_error_payload_conventions(
    tmp_path: Path, tool_name: str
) -> None:
    definition = _tool_def(tool_name)
    assert definition.model.model_config.get("extra") == "forbid"
    invoke = registry._validated_handler(definition)
    direct = DIRECT_HANDLERS[tool_name]

    base_payloads: dict[str, dict[str, Any]] = {
        "violin_record_hypothesis": {"eng_dir": str(tmp_path), "title": "Auth bypass"},
        "violin_record_board_log": {
            "eng_dir": str(tmp_path),
            "entries": [{"entry_kind": "observation", "source": "/api", "detail": "200 OK"}],
        },
        "violin_record_dispositions": {
            "eng_dir": str(tmp_path),
            "document": "methodology",
            "entries": [{"key": "api-testing", "status": "pending"}],
        },
        "violin_record_checkpoint": {
            "eng_dir": str(tmp_path),
            "summary": "Recon snapshot",
            "next_action": "Start vuln research",
        },
    }

    # Extra fields fail closed with invalid_arguments.
    extra_resp = json.loads(invoke({**base_payloads[tool_name], "unexpected_extra": True}))
    assert extra_resp["status"] == "invalid_arguments"
    assert isinstance(extra_resp["errors"], list) and extra_resp["errors"]

    # Blank eng_dir fails closed with invalid_arguments via schema and error via direct handler.
    for blank in ("", "   "):
        blank_schema = json.loads(invoke({**base_payloads[tool_name], "eng_dir": blank}))
        assert blank_schema["status"] == "invalid_arguments"

        blank_direct = json.loads(direct({**base_payloads[tool_name], "eng_dir": blank}))
        assert blank_direct["schema_version"] == 2
        assert blank_direct["status"] == "refused"
        assert isinstance(blank_direct["error"], str) and blank_direct["error"]

    # Non-existent engagement directory fails closed without creating state/ artifacts.
    missing_dir = tmp_path / "does_not_exist"
    missing_payload = {**base_payloads[tool_name], "eng_dir": str(missing_dir)}
    for caller in (invoke, direct):
        resp = json.loads(caller(missing_payload))
        assert resp["schema_version"] == 2
        assert resp["status"] == "refused"
        assert isinstance(resp["error"], str) and resp["error"]
        assert not missing_dir.exists()


def test_all_record_tools_enforce_bounded_batch_limit_25_without_mutation(tmp_path: Path) -> None:
    _setup_synthetic_engagement(tmp_path, obligations=["GET /api/v1/health"])
    board_before = (tmp_path / "hypotheses.md").read_bytes()
    gates_before = (tmp_path / "state" / "methodology-gates.yaml").read_bytes()
    ckpt_before = (tmp_path / "state" / "checkpoint.json").read_bytes()

    oversized_cases: list[tuple[str, dict[str, Any]]] = [
        (
            "violin_record_hypothesis",
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {"title": f"Theory {i}", "target": "10.10.10.10", "phase": "RECON"}
                    for i in range(26)
                ],
            },
        ),
        (
            "violin_record_board_log",
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {"entry_kind": "observation", "source": f"/ep/{i}", "detail": "note"}
                    for i in range(26)
                ],
            },
        ),
        (
            "violin_record_dispositions",
            {
                "eng_dir": str(tmp_path),
                "document": "methodology",
                "entries": [
                    {"key": "api-testing", "status": "pending", "evidence_or_reason": f"n{i}"}
                    for i in range(26)
                ],
            },
        ),
        (
            "violin_record_checkpoint",
            {
                "eng_dir": str(tmp_path),
                "summary": "Too many items",
                "next_action": "Trim open_items",
                "open_items": [f"item-{i}" for i in range(26)],
            },
        ),
        (
            "violin_record_checkpoint",
            {
                "eng_dir": str(tmp_path),
                "summary": "Too many highlights",
                "next_action": "Trim completed_highlights",
                "completed_highlights": [f"highlight-{i}" for i in range(26)],
            },
        ),
    ]

    for tool_name, payload in oversized_cases:
        validated_resp = json.loads(_tool(tool_name)(payload))
        assert validated_resp["status"] == "invalid_arguments", tool_name

        direct_resp = json.loads(DIRECT_HANDLERS[tool_name](payload))
        assert direct_resp["schema_version"] == 2
        assert direct_resp["status"] == "refused", tool_name
        assert "25" in direct_resp["error"]

    assert (tmp_path / "hypotheses.md").read_bytes() == board_before
    assert (tmp_path / "state" / "methodology-gates.yaml").read_bytes() == gates_before
    assert (tmp_path / "state" / "checkpoint.json").read_bytes() == ckpt_before
    assert not (tmp_path / "state" / "phase-summary.md").exists()


def test_all_record_tools_reject_invalid_late_item_with_zero_mutation(tmp_path: Path) -> None:
    _setup_synthetic_engagement(tmp_path, obligations=["GET /api/v1/health"])
    board = tmp_path / "hypotheses.md"
    matrix = tmp_path / "state" / "coverage-matrix.yaml"
    ckpt = tmp_path / "state" / "checkpoint.json"
    summary = tmp_path / "state" / "phase-summary.md"

    board_before = board.read_bytes()
    matrix_before = matrix.read_bytes()
    ckpt_before = ckpt.read_bytes()

    hyp_err = json.loads(
        _tool("violin_record_hypothesis")(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {
                        "id": "H-001",
                        "title": "Valid item",
                        "target": "10.10.10.10",
                        "phase": "RECON",
                    },
                    {
                        "id": "H-002",
                        "title": "Out-of-scope item",
                        "target": "192.168.99.99",
                        "phase": "RECON",
                    },
                ],
            }
        )
    )
    assert hyp_err["schema_version"] == 2
    assert hyp_err["status"] == "refused"
    assert "hypotheses[1]" in hyp_err["error"]
    assert "H-002" in hyp_err["error"]
    assert board.read_bytes() == board_before

    log_err = json.loads(
        _tool("violin_record_board_log")(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "decoy",
                        "id": "DEC-002",
                        "approach": "Time-based SQLi",
                        "why_killed": "WAF blocks sleep",
                    },
                    {
                        "entry_kind": "decoy",
                        "id": "dec-2",
                        "approach": "Duplicate normalized ID",
                        "why_killed": "Same path",
                    },
                ],
            }
        )
    )
    assert log_err["schema_version"] == 2
    assert log_err["status"] == "refused"
    assert "entries[1]" in log_err["error"]
    assert "DEC-002" in log_err["error"]
    assert board.read_bytes() == board_before

    log_blank_direct = json.loads(
        DIRECT_HANDLERS["violin_record_board_log"](
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {"entry_kind": "observation", "source": "/ok", "detail": "valid first"},
                    {
                        "entry_kind": "decoy",
                        "id": "DEC-003",
                        "approach": "SQLi probe",
                        "why_killed": "   ",
                    },
                ],
            }
        )
    )
    assert log_blank_direct["schema_version"] == 2
    assert log_blank_direct["status"] == "refused"
    assert "entries[1]" in log_blank_direct["error"]
    assert "DEC-003" in log_blank_direct["error"]
    assert board.read_bytes() == board_before

    disp_err = json.loads(
        _tool("violin_record_dispositions")(
            {
                "eng_dir": str(tmp_path),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/v1/health",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/probe-1.txt",
                    },
                    {
                        "key": "get /api/v1/unknown",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/probe-1.txt",
                    },
                ],
            }
        )
    )
    assert disp_err["schema_version"] == 2
    assert disp_err["status"] == "refused"
    assert "entries[1]" in disp_err["error"]
    assert "get /api/v1/unknown" in disp_err["error"]
    assert matrix.read_bytes() == matrix_before

    ckpt_err = json.loads(
        _tool("violin_record_checkpoint")(
            {
                "eng_dir": str(tmp_path),
                "summary": "Valid summary",
                "next_action": "Valid next action",
                "expected_revision": 99,
            }
        )
    )
    assert ckpt_err["schema_version"] == 2
    assert ckpt_err["status"] == "refused"
    assert "expected_revision=99" in ckpt_err["error"]
    assert ckpt.read_bytes() == ckpt_before
    assert not summary.exists()


def test_all_record_tools_use_locking_and_atomic_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_synthetic_engagement(tmp_path, obligations=["GET /api/v1/health"])
    events: list[tuple[str, str]] = []

    real_wf = state.workflow_lock
    real_lf = state.lock_file
    real_at = state.atomic_text

    def tracking_wf(eng_dir):
        events.append(("workflow_lock", Path(eng_dir).name))
        return real_wf(eng_dir)

    def tracking_lf(path):
        events.append(("lock_file", Path(path).name))
        return real_lf(path)

    def tracking_at(path, content):
        events.append(("atomic_text", Path(path).name))
        return real_at(path, content)

    monkeypatch.setattr(state, "workflow_lock", tracking_wf)
    monkeypatch.setattr(state, "lock_file", tracking_lf)
    monkeypatch.setattr(state, "atomic_text", tracking_at)
    monkeypatch.setattr(hypotheses, "atomic_text", tracking_at)
    monkeypatch.setattr(board_logs, "atomic_text", tracking_at)
    monkeypatch.setattr(continuity, "workflow_lock", tracking_wf)
    monkeypatch.setattr(continuity, "lock_file", tracking_lf)
    monkeypatch.setattr(continuity, "atomic_text", tracking_at)

    calls = [
        (
            "violin_record_hypothesis",
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {"title": "Locked theory", "target": "10.10.10.10", "phase": "RECON"}
                ],
            },
            [
                ("workflow_lock", tmp_path.name),
                ("lock_file", "hypotheses.md"),
                ("atomic_text", "hypotheses.md"),
            ],
        ),
        (
            "violin_record_board_log",
            {
                "eng_dir": str(tmp_path),
                "entries": [{"entry_kind": "observation", "source": "/api", "detail": "observed"}],
            },
            [
                ("workflow_lock", tmp_path.name),
                ("lock_file", "hypotheses.md"),
                ("atomic_text", "hypotheses.md"),
            ],
        ),
        (
            "violin_record_dispositions",
            {
                "eng_dir": str(tmp_path),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/v1/health",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/probe-1.txt",
                    }
                ],
            },
            [
                ("workflow_lock", tmp_path.name),
                ("lock_file", "coverage-matrix.yaml"),
                ("atomic_text", "coverage-matrix.yaml"),
            ],
        ),
        (
            "violin_record_checkpoint",
            {
                "eng_dir": str(tmp_path),
                "summary": "Locked checkpoint",
                "next_action": "Continue",
            },
            [
                ("workflow_lock", tmp_path.name),
                ("lock_file", "checkpoint.json"),
                ("lock_file", "phase-summary.md"),
                ("atomic_text", "checkpoint.json"),
                ("atomic_text", "phase-summary.md"),
            ],
        ),
    ]

    for tool_name, payload, expected_events in calls:
        events.clear()
        resp = json.loads(_tool(tool_name)(payload))
        assert resp["status"] == "ok", resp
        assert events == expected_events

    assert list(tmp_path.rglob("*.tmp")) == []


def test_reproducible_record_workflow_measures_call_and_payload_reduction(tmp_path: Path) -> None:
    obligations = [f"GET /api/v1/resource-{i}" for i in range(1, 13)]
    before_eng = tmp_path / "eng_before"
    after_eng = tmp_path / "eng_after_"
    assert len(str(before_eng)) == len(str(after_eng))

    _setup_synthetic_engagement(before_eng, obligations=obligations)
    _setup_synthetic_engagement(after_eng, obligations=obligations)

    hypothesis_items = [
        {
            "id": f"H-{i:03d}",
            "title": f"Access control check on resource-{i}",
            "status": "Likely",
            "phase": "VULN_RESEARCH",
            "target": "10.10.10.10",
            "confidence": "0.7",
            "vuln_class": "idor",
            "cheapest_test": f"Compare owner vs non-owner on /api/v1/resource-{i}",
            "kill_criteria": "Identical 403 across non-owner contexts",
            "cve_research": "Vendor docs + NVD checked; custom API handler",
            "exploit_research": "ExploitDB checked; manual probe required",
        }
        for i in range(1, 7)
    ]
    board_log_items = [
        {
            "entry_kind": "observation",
            "source": "GET /api/v1/resource-1",
            "detail": "Returns tenant metadata without role filtering",
            "linked_hypotheses": ["H-001"],
        },
        {
            "entry_kind": "observation",
            "source": "GET /api/v1/resource-2",
            "detail": "Exposes sequential numeric identifier in response",
            "linked_hypotheses": ["H-002"],
        },
        {
            "entry_kind": "research",
            "topic": "FastAPI router dependency order",
            "source": "Framework docs",
            "summary": "Per-route Depends guard required on sub-routers",
            "linked_hypotheses": ["H-003"],
        },
        {
            "entry_kind": "research",
            "topic": "JWT library validation defaults",
            "source": "Vendor advisory",
            "summary": "Algorithms parameter rejects none by default",
            "linked_hypotheses": ["H-004"],
        },
        {
            "entry_kind": "decoy",
            "approach": "PUT /api/v1/resource-5 mass assignment",
            "why_killed": "Schema strips unknown fields before persistence",
            "evidence": "evidence/vuln-research/probe-1.txt",
            "linked_hypotheses": ["H-005"],
        },
        {
            "entry_kind": "decoy",
            "approach": "GET /api/v1/resource-6 header spoofing",
            "why_killed": "Reverse proxy overwrites X-Forwarded-For",
            "evidence": "evidence/vuln-research/probe-2.txt",
            "linked_hypotheses": ["H-006"],
        },
    ]
    coverage_entries = [
        {
            "key": obligation.lower(),
            "status": "tested",
            "evidence_or_reason": f"evidence/vuln-research/probe-{(idx % 2) + 1}.txt verified",
        }
        for idx, obligation in enumerate(obligations)
    ]
    methodology_entries = [
        {
            "key": gate,
            "status": "tested",
            "evidence_or_reason": f"evidence/vuln-research/probe-{(idx % 2) + 1}.txt checked",
        }
        for idx, gate in enumerate(sorted(EXPECTED_METHODOLOGY_GATES))
    ]
    checkpoint_calls = [
        {
            "summary": "Completed recon inventory across 12 API routes",
            "open_items": [
                "Validate resource-1..6 IDOR hypotheses",
                "Complete WSTG methodology gates",
            ],
            "next_action": "Execute paired owner/non-owner probes",
            "completed_highlights": ["Enumerated 12 API routes", "Seeded 6 candidate hypotheses"],
            "expected_phase": "SCOPING",
        },
        {
            "summary": "Completed coverage matrix and methodology gate dispositions",
            "open_items": ["Prepare final reporting exports"],
            "next_action": "Transition to reporting closeout",
            "completed_highlights": [
                "All 12 coverage cells tested",
                "All 10 methodology gates tested",
            ],
            "expected_phase": "SCOPING",
        },
    ]

    # --- BEFORE: individual record calls + manual whole-file YAML/JSON/Markdown writes ---
    before_calls = 0
    before_req_chars = 0
    before_resp_chars = 0
    hyp_tool = _tool("violin_record_hypothesis")

    for item in hypothesis_items:
        req = {"eng_dir": str(before_eng), **item}
        raw_resp = hyp_tool(req)
        assert json.loads(raw_resp)["status"] == "ok"
        before_calls += 1
        before_req_chars += len(_compact_json(req))
        before_resp_chars += len(raw_resp)

    for entry in board_log_items:
        board_logs.record_board_logs(before_eng / "hypotheses.md", [entry])
        full_board = (before_eng / "hypotheses.md").read_text(encoding="utf-8")
        req = {"path": str(before_eng / "hypotheses.md"), "content": full_board}
        resp = _compact_json({"status": "ok", "bytes": len(full_board.encode("utf-8"))})
        before_calls += 1
        before_req_chars += len(_compact_json(req))
        before_resp_chars += len(resp)

    for entry in coverage_entries:
        dispositions.record_dispositions(before_eng, document="coverage", entries=[entry])
        cov_path = before_eng / "state" / "coverage-matrix.yaml"
        full_yaml = cov_path.read_text(encoding="utf-8")
        req = {"path": str(cov_path), "content": full_yaml}
        resp = _compact_json({"status": "ok", "bytes": len(full_yaml.encode("utf-8"))})
        before_calls += 1
        before_req_chars += len(_compact_json(req))
        before_resp_chars += len(resp)

    for entry in methodology_entries:
        dispositions.record_dispositions(before_eng, document="methodology", entries=[entry])
        gates_path = before_eng / "state" / "methodology-gates.yaml"
        full_yaml = gates_path.read_text(encoding="utf-8")
        req = {"path": str(gates_path), "content": full_yaml}
        resp = _compact_json({"status": "ok", "bytes": len(full_yaml.encode("utf-8"))})
        before_calls += 1
        before_req_chars += len(_compact_json(req))
        before_resp_chars += len(resp)

    for ckpt_req in checkpoint_calls:
        continuity.record_checkpoint(before_eng, **ckpt_req)
        for rel in ("state/checkpoint.json", "state/phase-summary.md"):
            target_path = before_eng / rel
            full_text = target_path.read_text(encoding="utf-8")
            req = {"path": str(target_path), "content": full_text}
            resp = _compact_json({"status": "ok", "bytes": len(full_text.encode("utf-8"))})
            before_calls += 1
            before_req_chars += len(_compact_json(req))
            before_resp_chars += len(resp)

    legacy_write_file_schema = {
        "name": "write_file",
        "description": "Write complete file contents to disk.",
        "parameters": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
    }
    before_schema_chars = len(_compact_json(_tool_def("violin_record_hypothesis").schema)) + len(
        _compact_json(legacy_write_file_schema)
    )
    before = WorkflowMeasurement(
        calls=before_calls,
        request_chars=before_req_chars,
        response_chars=before_resp_chars,
        schema_chars=before_schema_chars,
    )

    # --- AFTER: batched & cohesive registered record tools ---
    after_calls = 0
    after_req_chars = 0
    after_resp_chars = 0

    after_steps: list[tuple[str, dict[str, Any]]] = [
        ("violin_record_hypothesis", {"eng_dir": str(after_eng), "hypotheses": hypothesis_items}),
        ("violin_record_board_log", {"eng_dir": str(after_eng), "entries": board_log_items}),
        (
            "violin_record_dispositions",
            {"eng_dir": str(after_eng), "document": "coverage", "entries": coverage_entries},
        ),
        (
            "violin_record_dispositions",
            {"eng_dir": str(after_eng), "document": "methodology", "entries": methodology_entries},
        ),
        *[("violin_record_checkpoint", {"eng_dir": str(after_eng), **c}) for c in checkpoint_calls],
    ]
    for tool_name, payload in after_steps:
        raw_resp = _tool(tool_name)(payload)
        assert json.loads(raw_resp)["status"] == "ok", raw_resp
        after_calls += 1
        after_req_chars += len(_compact_json(payload))
        after_resp_chars += len(raw_resp)

    after_schema_chars = sum(
        len(_compact_json(_tool_def(name).schema)) for name in RECORD_TOOL_NAMES
    )
    after = WorkflowMeasurement(
        calls=after_calls,
        request_chars=after_req_chars,
        response_chars=after_resp_chars,
        schema_chars=after_schema_chars,
    )

    # Exact call-count and measured round-trip reductions.
    assert before.calls == 38
    assert after.calls == 6
    assert before.calls - after.calls == 32

    assert after.schema_chars > 0
    assert after.request_chars < before.request_chars
    assert after.response_chars < before.response_chars
    assert after.roundtrip_chars < before.roundtrip_chars
    assert after.total_with_schema_chars < before.total_with_schema_chars

    # State parity between legacy and cohesive tool workflows.
    assert len(hypotheses.parse_hypotheses(after_eng / "hypotheses.md")) == 6
    assert len(hypotheses.parse_hypotheses(before_eng / "hypotheses.md")) == 6
    for kind_row in (
        "| OBS-001 |",
        "| OBS-002 |",
        "| RES-001 |",
        "| RES-002 |",
        "| DEC-001 |",
        "| DEC-002 |",
    ):
        assert kind_row in (after_eng / "hypotheses.md").read_text(encoding="utf-8")
    assert yaml.safe_load((after_eng / "state" / "coverage-matrix.yaml").read_text("utf-8")) == (
        yaml.safe_load((before_eng / "state" / "coverage-matrix.yaml").read_text("utf-8"))
    )
    assert yaml.safe_load((after_eng / "state" / "methodology-gates.yaml").read_text("utf-8")) == (
        yaml.safe_load((before_eng / "state" / "methodology-gates.yaml").read_text("utf-8"))
    )
    assert continuity.verify_phase_summary(after_eng)["consistent"] is True
    after_ckpt = json.loads((after_eng / "state" / "checkpoint.json").read_text("utf-8"))
    assert after_ckpt["revision"] == 2
