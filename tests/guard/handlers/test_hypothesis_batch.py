"""Tests for atomic batch hypothesis recording via violin_record_hypothesis."""

from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path

import pytest

from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.engagement import bootstrap, hypotheses
from plugins.violin_guard.handlers.hypothesis_handlers import handle_record_hypothesis
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler

ROOT = Path(__file__).resolve().parents[3]


def _record_tool():
    definition = next(tool for tool in TOOL_DEFINITIONS if tool.name == "violin_record_hypothesis")
    return _validated_handler(definition)


def test_batch_multi_create_returns_distinct_sequential_ids_in_input_order(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()

    response = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {
                        "title": "IDOR on user profile",
                        "target": "10.10.10.10",
                        "phase": "VULN_RESEARCH",
                        "vuln_class": "IDOR",
                        "confidence": 0.7,
                        "port": 443,
                    },
                    {
                        "title": "SQLi in search filter",
                        "status": "Likely",
                        "target": "10.10.10.10",
                        "phase": "VULN_RESEARCH",
                        "vuln_class": "sqli",
                    },
                    {
                        "id": "H-005",
                        "title": "Explicitly numbered SSRF",
                        "target": "10.10.10.10",
                        "phase": "RECON",
                        "vuln_class": "ssrf",
                    },
                    {
                        "title": "Fourth auto-allocated item",
                        "target": "10.10.10.10",
                        "phase": "RECON",
                    },
                ],
            }
        )
    )

    assert response["status"] == "ok"
    assert response["count"] == 4
    assert response["results"] == [
        {
            "index": 0,
            "id": "001",
            "action": "created",
            "status": "Candidate",
            "routed_skill": "identity-auth",
        },
        {
            "index": 1,
            "id": "002",
            "action": "created",
            "status": "Likely",
            "routed_skill": "web-app",
        },
        {
            "index": 2,
            "id": "005",
            "action": "created",
            "status": "Candidate",
            "routed_skill": "web-app",
        },
        {
            "index": 3,
            "id": "003",
            "action": "created",
            "status": "Candidate",
            "routed_skill": "pentest",
        },
    ]

    board = tmp_path / "hypotheses.md"
    parsed = {item.id: item for item in hypotheses.parse_hypotheses(board)}
    assert list(parsed) == ["001", "002", "005", "003"]
    assert parsed["001"].confidence == "0.7"
    assert parsed["001"].port == "443"
    assert parsed["001"].vuln_class == "idor"
    assert parsed["002"].status == "Likely"
    assert parsed["005"].title == "Explicitly numbered SSRF"
    assert parsed["003"].title == "Fourth auto-allocated item"


def test_batch_mixed_create_and_update_preserves_omitted_fields(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()

    seed = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "id": "H-001",
                "title": "Existing SQLi hypothesis",
                "status": "Candidate",
                "phase": "VULN_RESEARCH",
                "target": "10.10.10.10",
                "confidence": "0.8",
                "vuln_class": "sqli",
                "cheapest_test": "SLEEP(5) timing probe",
                "kill_criteria": "No timing delta across 3 trials",
                "cve_research": "NVD checked; custom query handler",
                "exploit_research": "ExploitDB checked; manual payload",
            }
        )
    )
    assert seed["status"] == "ok"

    evidence = tmp_path / "evidence" / "executions" / "sqli-proof.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text('{"status":"completed"}', encoding="utf-8")

    batch = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {
                        "id": "001",
                        "status": "Validated",
                        "evidence_paths": ["evidence/executions/sqli-proof.json"],
                    },
                    {
                        "title": "New SSRF candidate",
                        "target": "10.10.10.10",
                        "phase": "RECON",
                        "vuln_class": "ssrf",
                        "research_attempted": True,
                    },
                ],
            }
        )
    )

    assert batch["status"] == "ok"
    assert batch["count"] == 2
    assert batch["results"] == [
        {
            "index": 0,
            "id": "001",
            "action": "updated",
            "status": "Validated",
            "routed_skill": "web-app",
        },
        {
            "index": 1,
            "id": "002",
            "action": "created",
            "status": "Candidate",
            "routed_skill": "web-app",
        },
    ]

    board = tmp_path / "hypotheses.md"
    records = {item.id: item for item in hypotheses.parse_hypotheses(board)}
    h1 = records["001"]
    assert h1.title == "Existing SQLi hypothesis"
    assert h1.status == "Validated"
    assert h1.runtime_evidence == "evidence/executions/sqli-proof.json"
    assert h1.confidence == "0.8"
    assert h1.phase == "VULN_RESEARCH"
    assert h1.target == "10.10.10.10"
    assert h1.vuln_class == "sqli"
    assert h1.cheapest_test == "SLEEP(5) timing probe"
    assert h1.kill_criteria == "No timing delta across 3 trials"
    assert h1.cve_research == "NVD checked; custom query handler"
    assert h1.exploit_research == "ExploitDB checked; manual payload"

    h2 = records["002"]
    assert h2.title == "New SSRF candidate"
    assert h2.status == "Candidate"
    assert h2.vuln_class == "ssrf"

    progress = json.loads((tmp_path / "state" / "semantic-progress.json").read_text("utf-8"))
    assert progress["research_attempts"][-1]["tool"] == "hypothesis_research"


def test_single_record_contract_remains_backward_compatible(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()

    created = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "title": "Single mode record",
                "target": "10.10.10.10",
                "phase": "RECON",
                "confidence": 0.6,
            }
        )
    )
    assert created["status"] == "ok"
    assert created["operation"] == "created"
    assert created["hypothesis"]["id"] == "001"
    assert created["hypothesis"]["confidence"] == "0.6"
    assert "canonical_schema" not in created
    assert "results" not in created

    updated = json.loads(
        record({"eng_dir": str(tmp_path), "id": "H-001", "rationale": "Confirmed endpoint"})
    )
    assert updated["status"] == "ok"
    assert updated["operation"] == "updated"
    assert updated["hypothesis"]["title"] == "Single mode record"
    assert updated["hypothesis"]["confidence"] == "0.6"
    assert updated["hypothesis"]["rationale"] == "Confirmed endpoint"


def test_batch_rejects_empty_oversized_mixed_and_malformed_inputs_without_mutation(
    tmp_path: Path,
) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()
    board = tmp_path / "hypotheses.md"
    semantic_file = tmp_path / "state" / "semantic-progress.json"
    board_before = board.read_bytes()
    semantic_before = semantic_file.read_bytes() if semantic_file.exists() else None

    invalid_payloads = [
        {"eng_dir": str(tmp_path)},
        {"eng_dir": str(tmp_path), "hypotheses": None},
        {"eng_dir": str(tmp_path), "hypotheses": []},
        {"eng_dir": str(tmp_path), "hypotheses": [{"title": f"H{i}"} for i in range(26)]},
        {
            "eng_dir": str(tmp_path),
            "title": "Conflict",
            "hypotheses": [{"title": "Batch item"}],
        },
        {"eng_dir": str(tmp_path), "hypotheses": [{}]},
        {
            "eng_dir": str(tmp_path),
            "hypotheses": [
                {"title": "Valid item", "research_attempted": True},
                {"title": "Malformed item", "unexpected": "nope"},
            ],
        },
    ]

    for payload in invalid_payloads:
        resp = json.loads(record(payload))
        assert resp["status"] == "invalid_arguments", payload
        assert board.read_bytes() == board_before
        if semantic_before is None:
            assert not semantic_file.exists()
        else:
            assert semantic_file.read_bytes() == semantic_before

    # Direct handler calls bypassing _validated_handler must also fail closed.
    direct_empty = json.loads(
        handle_record_hypothesis({"eng_dir": str(tmp_path), "hypotheses": []})
    )
    assert direct_empty["status"] == "refused"
    assert board.read_bytes() == board_before


def test_batch_rejects_duplicate_explicit_ids_without_mutation(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()
    board = tmp_path / "hypotheses.md"
    semantic_file = tmp_path / "state" / "semantic-progress.json"
    board_before = board.read_bytes()

    resp = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {"id": "H-001", "title": "First", "research_attempted": True},
                    {"id": "1", "title": "Duplicate normalized ID"},
                ],
            }
        )
    )

    assert resp["status"] == "refused"
    assert "hypotheses[1]" in resp["error"]
    assert "H-001" in resp["error"]
    assert board.read_bytes() == board_before
    assert not semantic_file.exists()


@pytest.mark.parametrize(
    ("bad_item", "expected_fragment"),
    [
        ({"id": "H-002", "title": "Out of scope", "target": "192.168.99.99"}, "not in scope"),
        ({"id": "H-002", "title": "Bad phase", "phase": "BOGUS_PHASE"}, "unknown phase"),
        (
            {"id": "H-002", "title": "Unbacked validation", "status": "Validated"},
            "runtime_evidence",
        ),
        (
            {"id": "H-002", "title": "Incomplete rejection", "status": "Rejected"},
            "verification_status",
        ),
        ({"id": "H-abc", "title": "Non-numeric ID"}, "hypothesis id must be numeric"),
    ],
)
def test_batch_late_invalid_item_leaves_board_and_research_state_unchanged(
    tmp_path: Path, bad_item: dict[str, str], expected_fragment: str
) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()
    board = tmp_path / "hypotheses.md"
    semantic_file = tmp_path / "state" / "semantic-progress.json"
    board_before = board.read_bytes()

    resp = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {
                        "id": "H-001",
                        "title": "Valid earlier item",
                        "target": "10.10.10.10",
                        "phase": "VULN_RESEARCH",
                        "research_attempted": True,
                    },
                    bad_item,
                ],
            }
        )
    )

    assert resp["status"] == "refused"
    assert "hypotheses[1]" in resp["error"]
    assert expected_fragment in resp["error"]
    assert board.read_bytes() == board_before
    assert not semantic_file.exists()


def test_batch_preserves_sections_unrelated_records_and_extra_table_columns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    board = tmp_path / "hypotheses.md"
    template = (ROOT / "skills" / "pentest" / "templates" / "hypothesis-board.md").read_text(
        encoding="utf-8"
    )
    custom_board = template.replace(
        "## Active Theories",
        "## Active Theories\n\n"
        "### H-001: Unrelated existing hypothesis\n"
        "- **Status:** Candidate\n"
        "- **Target:** 10.10.10.10\n"
        "- **Phase:** RECON\n\n"
        "### H-002: Existing to update\n"
        "- **Status:** Candidate\n"
        "- **Target:** 10.10.10.10\n"
        "- **Phase:** VULN_RESEARCH\n"
        "- **Confidence:** 0.4\n\n"
        "| ID | Status | Owner | Extra Priority | Notes |\n"
        "|---|---|---|---|---|\n"
        "| H-001 | Candidate | alice | P1 | keep-extra-col |\n",
    ) + (
        "\n\n## Custom Coverage Matrix\n\n"
        "| Endpoint | Method | Extra Status | Reviewer |\n"
        "|---|---|---|---|\n"
        "| /api/users | GET | queued | bob |\n"
    )
    board.write_text(custom_board, encoding="utf-8")

    write_calls = 0
    real_atomic_text = hypotheses.atomic_text

    def counting_atomic_text(path: Path, content: str) -> None:
        nonlocal write_calls
        if path == board:
            write_calls += 1
        real_atomic_text(path, content)

    monkeypatch.setattr(hypotheses, "atomic_text", counting_atomic_text)

    record = _record_tool()
    resp = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {"id": "H-002", "status": "Likely"},
                    {"title": "New third hypothesis", "target": "10.10.10.10", "phase": "RECON"},
                    {"title": "New fourth hypothesis", "target": "10.10.10.10", "phase": "RECON"},
                ],
            }
        )
    )

    assert resp["status"] == "ok"
    assert write_calls == 1
    assert resp["results"] == [
        {
            "index": 0,
            "id": "002",
            "action": "updated",
            "status": "Likely",
            "routed_skill": "pentest",
        },
        {
            "index": 1,
            "id": "003",
            "action": "created",
            "status": "Candidate",
            "routed_skill": "pentest",
        },
        {
            "index": 2,
            "id": "004",
            "action": "created",
            "status": "Candidate",
            "routed_skill": "pentest",
        },
    ]

    persisted = board.read_text(encoding="utf-8")
    for expected in (
        "## Observations (ungrouped)",
        "## Investigation Chains",
        "## Decoy Trail (killed approaches — do NOT re-enter)",
        "## Research Log",
        "## Resolved Theories",
        "## Custom Coverage Matrix",
        "| ID | Status | Owner | Extra Priority | Notes |",
        "| H-001 | Candidate | alice | P1 | keep-extra-col |",
        "| /api/users | GET | queued | bob |",
        "### H-001: Unrelated existing hypothesis",
    ):
        assert expected in persisted

    parsed = {item.id: item for item in hypotheses.parse_hypotheses(board)}
    assert set(parsed) == {"001", "002", "003", "004"}
    assert parsed["001"].status == "Candidate"
    assert parsed["002"].status == "Likely"
    assert parsed["002"].confidence == "0.4"


def test_batch_concurrent_writes_are_serialized_under_locks(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()

    def submit_batch(worker_idx: int) -> dict:
        payload = {
            "eng_dir": str(tmp_path),
            "hypotheses": [
                {
                    "title": f"Worker {worker_idx} item {item_idx}",
                    "target": "10.10.10.10",
                    "phase": "RECON",
                }
                for item_idx in range(3)
            ],
        }
        return json.loads(record(payload))

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(submit_batch, range(4)))

    assert all(resp["status"] == "ok" and resp["count"] == 3 for resp in responses)
    all_returned_ids = [entry["id"] for resp in responses for entry in resp["results"]]
    assert len(all_returned_ids) == 12
    assert len(set(all_returned_ids)) == 12

    board_ids = [item.id for item in hypotheses.parse_hypotheses(tmp_path / "hypotheses.md")]
    assert len(board_ids) == 12
    assert set(board_ids) == {str(i).zfill(3) for i in range(1, 13)}


def test_lost_response_retry_with_explicit_id_is_idempotent_and_documented(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    record = _record_tool()

    # Initial batch succeeds on disk, simulating a lost response before the caller receives it.
    first = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {
                        "id": "H-001",
                        "title": "Auth bypass on /admin",
                        "target": "10.10.10.10",
                        "phase": "VULN_RESEARCH",
                        "confidence": "0.7",
                    },
                    {
                        "id": "H-002",
                        "title": "JWT alg=none",
                        "target": "10.10.10.10",
                        "phase": "VULN_RESEARCH",
                    },
                ],
            }
        )
    )
    assert first["status"] == "ok"

    # Safe retry using explicit IDs updates idempotently without creating duplicate records.
    retry = json.loads(
        record(
            {
                "eng_dir": str(tmp_path),
                "hypotheses": [
                    {
                        "id": "H-001",
                        "title": "Auth bypass on /admin",
                        "target": "10.10.10.10",
                        "phase": "VULN_RESEARCH",
                    },
                    {
                        "id": "H-002",
                        "title": "JWT alg=none",
                        "target": "10.10.10.10",
                        "phase": "VULN_RESEARCH",
                    },
                ],
            }
        )
    )
    assert retry["status"] == "ok"
    assert retry["results"] == [
        {
            "index": 0,
            "id": "001",
            "action": "updated",
            "status": "Candidate",
            "routed_skill": "pentest",
        },
        {
            "index": 1,
            "id": "002",
            "action": "updated",
            "status": "Candidate",
            "routed_skill": "pentest",
        },
    ]
    records = hypotheses.parse_hypotheses(tmp_path / "hypotheses.md")
    assert [r.id for r in records] == ["001", "002"]
    assert records[0].confidence == "0.7"

    schema_desc = schemas.RECORD_HYPOTHESIS_SCHEMA["description"].lower()
    assert "retry" in schema_desc and "id" in schema_desc
    handler_doc = (handle_record_hypothesis.__doc__ or "").lower()
    assert "retry" in handler_doc and "id" in handler_doc
