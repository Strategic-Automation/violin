"""Tests for the violin_record_dispositions batch tool and pending-cell gate diagnostics."""

from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path

import pytest
import yaml

from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.core.engagement.disposition_policy import EXPECTED_METHODOLOGY_GATES
from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler


def _record_dispositions_tool():
    definition = next(
        tool for tool in TOOL_DEFINITIONS if tool.name == "violin_record_dispositions"
    )
    return _validated_handler(definition)


def _init_audit_engagement(
    tmp_path: Path,
    *,
    obligations: list[str] | None = None,
    require_methodology_gates: bool = True,
) -> Path:
    eng = tmp_path / "engagement"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    scope_path = eng / "scope" / "scope.yaml"
    scope_data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    engagement_cfg: dict[str, object] = {
        "audit_mode": True,
        "require_methodology_gates": require_methodology_gates,
    }
    if obligations is not None:
        engagement_cfg["coverage_obligations"] = obligations
    scope_data["engagement"] = engagement_cfg
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    if obligations:
        bootstrap._seed_coverage_matrix(eng, scope_data)
    return eng


def test_fresh_methodology_gates_seeded_as_pending_and_preserves_existing(tmp_path: Path) -> None:
    eng = tmp_path / "engagement"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0

    gates_path = eng / "state" / "methodology-gates.yaml"
    data = yaml.safe_load(gates_path.read_text(encoding="utf-8"))
    gates = data["gates"]
    assert set(gates) == set(EXPECTED_METHODOLOGY_GATES)
    assert len(gates) == 10
    for category, cell in gates.items():
        assert cell == {"status": "pending", "evidence_or_reason": ""}, category

    # Existing completed entries must be preserved across re-init / re-seed.
    tool = _record_dispositions_tool()
    resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "methodology",
                "entries": [
                    {
                        "key": "information-gathering",
                        "status": "tested",
                        "evidence_or_reason": "evidence/recon/headers.txt captured server headers",
                    }
                ],
            }
        )
    )
    assert resp["status"] == "ok"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    assert bootstrap.seed_guard_state(eng, "10.10.10.10") == []

    reloaded = yaml.safe_load(gates_path.read_text(encoding="utf-8"))["gates"]
    assert reloaded["information-gathering"]["status"] == "tested"
    assert reloaded["api-testing"]["status"] == "pending"


def test_incremental_coverage_and_methodology_batches_satisfy_close_gate(tmp_path: Path) -> None:
    obligations = ["GET /api/v1/health", "POST /api/v1/auth/login", "POST /api/v1/admin/export"]
    eng = _init_audit_engagement(tmp_path, obligations=obligations)
    tool = _record_dispositions_tool()

    # Record partial coverage batch (leaving third key pending).
    cov_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "  GET /api/v1/health  ",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/health.txt HTTP 200",
                    },
                    {
                        "key": "post /api/v1/auth/login",
                        "status": "not_applicable",
                        "evidence_or_reason": "evidence/vuln-research/login-probe.txt SSO disabled",
                    },
                ],
            }
        )
    )
    assert cov_resp == {
        "schema_version": 2,
        "status": "ok",
        "document": "coverage",
        "updated": [
            {"index": 0, "key": "get /api/v1/health", "status": "tested"},
            {"index": 1, "key": "post /api/v1/auth/login", "status": "not_applicable"},
        ],
    }

    # Unrelated pending entry remains untouched.
    matrix = yaml.safe_load((eng / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8"))
    assert matrix["coverage"]["post /api/v1/admin/export"] == {
        "status": "pending",
        "evidence_or_reason": "",
    }

    # Close gate fails while one coverage cell and methodology gates remain pending.
    with pytest.raises(ValueError, match="status is pending"):
        _validate_phase_exit(eng, "PT-030", "[x]")

    # Complete remaining coverage cell and all 10 methodology gates.
    cov_finish = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "post /api/v1/admin/export",
                        "status": "blocked",
                        "evidence_or_reason": "guard blocked admin export out of scope",
                    }
                ],
            }
        )
    )
    assert cov_finish["status"] == "ok"

    meth_entries = [
        {
            "key": gate,
            "status": "tested",
            "evidence_or_reason": f"evidence/vuln-research/{gate}.txt probed",
        }
        for gate in sorted(EXPECTED_METHODOLOGY_GATES)
    ]
    meth_resp = json.loads(
        tool({"eng_dir": str(eng), "document": "methodology", "entries": meth_entries})
    )
    assert meth_resp["status"] == "ok"
    assert len(meth_resp["updated"]) == 10

    # Writer and close gate agree: phase exit succeeds cleanly.
    _validate_phase_exit(eng, "PT-030", "[x]")


def test_dynamic_service_obligations_accepted_for_coverage(tmp_path: Path) -> None:
    eng = _init_audit_engagement(
        tmp_path,
        obligations=["GET /health"],
        require_methodology_gates=False,
    )
    inventory = eng / "state" / "service-inventory.jsonl"
    inventory.write_text(
        json.dumps(
            {
                "type": "service_observation",
                "host": "10.10.10.10",
                "transport": "tcp",
                "port": 12345,
                "service": "tcpwrapped",
                "confidence": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    tool = _record_dispositions_tool()
    resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /health",
                        "status": "tested",
                        "evidence_or_reason": "evidence/recon/health.txt HTTP 200",
                    },
                    {
                        "key": "service:10.10.10.10:tcp:12345:unknown-identification",
                        "status": "tested",
                        "evidence_or_reason": "evidence/recon/banner.txt tcpwrapped confirmed",
                    },
                ],
            }
        )
    )
    assert resp["status"] == "ok"
    _validate_phase_exit(eng, "PT-030", "[x]")


def test_pending_cell_close_gate_diagnostic_distinguishes_absent_from_pending(
    tmp_path: Path,
) -> None:
    eng = _init_audit_engagement(
        tmp_path,
        obligations=["GET /api/present-pending", "POST /api/missing-cell"],
        require_methodology_gates=False,
    )
    tool = _record_dispositions_tool()

    # Explicitly keep only one cell as pending (with non-empty note), and remove the second
    # from the matrix to simulate one pending cell and one absent cell.
    matrix_path = eng / "state" / "coverage-matrix.yaml"
    matrix_path.write_text(
        yaml.safe_dump(
            {
                "coverage": {
                    "get /api/present-pending": {"status": "pending", "evidence_or_reason": ""}
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    pending_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/present-pending",
                        "status": "pending",
                        "evidence_or_reason": "queued for next batch",
                    }
                ],
            }
        )
    )
    assert pending_resp["status"] == "ok"

    with pytest.raises(ValueError) as exc:
        _validate_phase_exit(eng, "PT-030", "[x]")
    message = str(exc.value)
    assert "post /api/missing-cell (no coverage-matrix cell)" in message
    assert "get /api/present-pending (no coverage-matrix cell)" not in message
    assert (
        "get /api/present-pending (status is pending; complete with evidence before closing"
        in message
    )

    # When ALL obligations exist in coverage-matrix.yaml as pending, NO '(no coverage-matrix cell)' appears.
    matrix_path.write_text(
        yaml.safe_dump(
            {
                "coverage": {
                    "get /api/present-pending": {"status": "pending", "evidence_or_reason": ""},
                    "post /api/missing-cell": {"status": "pending", "evidence_or_reason": ""},
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as only_pending_exc:
        _validate_phase_exit(eng, "PT-030", "[x]")
    only_pending_msg = str(only_pending_exc.value)
    assert "no coverage-matrix cell" not in only_pending_msg
    assert "status is pending; complete with evidence before closing" in only_pending_msg


@pytest.mark.parametrize(
    "bad_reason",
    [
        "evidence/../../etc/passwd",
        "evidence/../scope/scope.yaml",
        "../evidence/leak.txt",
        "/tmp/evidence/leak.txt",
        "/evidence/leak.txt",
        "C:/outside/evidence/leak.txt",
    ],
)
def test_path_escape_rejected_by_writer_and_close_gate(tmp_path: Path, bad_reason: str) -> None:
    eng = _init_audit_engagement(
        tmp_path,
        obligations=["GET /api/v1/health"],
        require_methodology_gates=False,
    )
    tool = _record_dispositions_tool()
    matrix_path = eng / "state" / "coverage-matrix.yaml"
    before = matrix_path.read_bytes()

    for status in ("tested", "not_applicable", "pending"):
        resp = json.loads(
            tool(
                {
                    "eng_dir": str(eng),
                    "document": "coverage",
                    "entries": [
                        {
                            "key": "get /api/v1/health",
                            "status": status,
                            "evidence_or_reason": bad_reason,
                        }
                    ],
                }
            )
        )
        assert resp["status"] == "refused"
        assert "entries[0]" in resp["error"]
        assert matrix_path.read_bytes() == before

    # Even if written manually on disk, close gate rejects the same escaping path.
    matrix_path.write_text(
        yaml.safe_dump(
            {
                "coverage": {
                    "get /api/v1/health": {"status": "tested", "evidence_or_reason": bad_reason}
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="evidence path"):
        _validate_phase_exit(eng, "PT-030", "[x]")


def test_duplicate_unknown_and_late_invalid_items_leave_file_unchanged(tmp_path: Path) -> None:
    eng = _init_audit_engagement(
        tmp_path,
        obligations=["GET /api/a", "POST /api/b"],
    )
    tool = _record_dispositions_tool()
    matrix_path = eng / "state" / "coverage-matrix.yaml"
    gates_path = eng / "state" / "methodology-gates.yaml"
    matrix_before = matrix_path.read_bytes()
    gates_before = gates_path.read_bytes()

    # Duplicate normalized keys within a batch.
    dup_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "GET /api/a",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/a.txt",
                    },
                    {
                        "key": "  get /api/a  ",
                        "status": "blocked",
                        "evidence_or_reason": "guard blocked",
                    },
                ],
            }
        )
    )
    assert dup_resp["status"] == "refused"
    assert "entries[1]" in dup_resp["error"]
    assert "get /api/a" in dup_resp["error"]
    assert matrix_path.read_bytes() == matrix_before

    # Unknown coverage key lists accepted keys and leaves file untouched.
    unknown_cov = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/a",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/a.txt",
                    },
                    {
                        "key": "get /api/nonexistent",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/x.txt",
                    },
                ],
            }
        )
    )
    assert unknown_cov["status"] == "refused"
    assert "entries[1]" in unknown_cov["error"]
    assert "get /api/nonexistent" in unknown_cov["error"]
    assert "get /api/a" in unknown_cov["error"]
    assert "post /api/b" in unknown_cov["error"]
    assert matrix_path.read_bytes() == matrix_before

    # Unknown methodology key lists accepted keys and leaves file untouched.
    unknown_meth = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "methodology",
                "entries": [
                    {
                        "key": "api-testing",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/api.txt",
                    },
                    {
                        "key": "not-a-wstg-category",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/x.txt",
                    },
                ],
            }
        )
    )
    assert unknown_meth["status"] == "refused"
    assert "entries[1]" in unknown_meth["error"]
    assert "not-a-wstg-category" in unknown_meth["error"]
    assert "authentication-session" in unknown_meth["error"]
    assert gates_path.read_bytes() == gates_before

    # Late invalid item (item 0 valid, item 1 missing guard reference for blocked).
    late_invalid = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/a",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/a.txt",
                    },
                    {
                        "key": "post /api/b",
                        "status": "blocked",
                        "evidence_or_reason": "skipped due to time",
                    },
                ],
            }
        )
    )
    assert late_invalid["status"] == "refused"
    assert "entries[1]" in late_invalid["error"]
    assert "post /api/b" in late_invalid["error"]
    assert "blocked without guard reference" in late_invalid["error"]
    assert matrix_path.read_bytes() == matrix_before


def test_schema_rejects_extra_fields_and_invalid_batch_bounds(tmp_path: Path) -> None:
    eng = _init_audit_engagement(tmp_path, obligations=["GET /api/a"])
    tool = _record_dispositions_tool()

    empty_resp = json.loads(tool({"eng_dir": str(eng), "document": "coverage", "entries": []}))
    assert empty_resp["status"] == "invalid_arguments"

    extra_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [{"key": "get /api/a", "status": "pending", "unexpected": True}],
            }
        )
    )
    assert extra_resp["status"] == "invalid_arguments"


def test_concurrent_updates_preserve_all_dispositions(tmp_path: Path) -> None:
    gates = sorted(EXPECTED_METHODOLOGY_GATES)
    eng = _init_audit_engagement(
        tmp_path, obligations=[f"GET /api/r{i}" for i in range(len(gates))]
    )
    tool = _record_dispositions_tool()

    def _update(index: int, gate: str) -> dict:
        return json.loads(
            tool(
                {
                    "eng_dir": str(eng),
                    "document": "methodology",
                    "entries": [
                        {
                            "key": gate,
                            "status": "tested",
                            "evidence_or_reason": f"evidence/vuln-research/{gate}-{index}.txt",
                        }
                    ],
                }
            )
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda pair: _update(*pair), enumerate(gates)))

    assert all(result["status"] == "ok" for result in results)
    stored = yaml.safe_load((eng / "state" / "methodology-gates.yaml").read_text(encoding="utf-8"))[
        "gates"
    ]
    assert set(stored) == set(EXPECTED_METHODOLOGY_GATES)
    for gate in gates:
        assert stored[gate]["status"] == "tested"
        assert "evidence/vuln-research/" in stored[gate]["evidence_or_reason"]
