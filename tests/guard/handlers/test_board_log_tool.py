"""Tests for structured board-log updates via violin_record_board_log (#243)."""

from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path

import pytest

from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.engagement import bootstrap, hypotheses, state
from plugins.violin_guard.core.engagement.markdown_structure import (
    iter_markdown_blocks,
    pipe_cells,
)
from plugins.violin_guard.core.evidence import findings
from plugins.violin_guard.gates import command
from plugins.violin_guard.handlers.board_log_handlers import handle_record_board_log
from plugins.violin_guard.handlers.finding_handlers import handle_submit_finding
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler

ROOT = Path(__file__).resolve().parents[3]


def _board_log_tool():
    definition = next(tool for tool in TOOL_DEFINITIONS if tool.name == "violin_record_board_log")
    return _validated_handler(definition)


def test_records_all_three_entry_kinds_with_auto_ids_on_canonical_template(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    tool = _board_log_tool()

    response = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "observation",
                        "source": "GET /api/v1/users/",
                        "detail": "Returns email and internal role fields without auth",
                        "linked_hypotheses": ["H-001", "002"],
                    },
                    {
                        "entry_kind": "research",
                        "topic": "Express 4.18 query parser",
                        "source": "Vendor advisory + NVD",
                        "summary": "qs depth limit default applies unless overridden",
                        "linked_hypotheses": ["H-001"],
                    },
                    {
                        "entry_kind": "decoy",
                        "approach": "PUT /api/v1/users/me/role mass assignment",
                        "why_killed": "Server strips role field before persistence",
                        "evidence": "evidence/vuln-research/role-put.txt",
                        "linked_hypotheses": ["H-003"],
                    },
                ],
            }
        )
    )

    assert response["status"] == "ok"
    assert response["results"] == [
        {"index": 0, "entry_kind": "observation", "id": "OBS-001", "action": "created"},
        {"index": 1, "entry_kind": "research", "id": "RES-001", "action": "created"},
        {"index": 2, "entry_kind": "decoy", "id": "DEC-001", "action": "created"},
    ]

    board_text = (tmp_path / "hypotheses.md").read_text(encoding="utf-8")
    assert (
        "| OBS-001 | GET /api/v1/users/ | Returns email and internal role fields without auth | H-001, H-002 |"
        in board_text
    )
    assert (
        "| RES-001 | Express 4.18 query parser | Vendor advisory + NVD | qs depth limit default applies unless overridden | H-001 |"
        in board_text
    )
    assert (
        "| DEC-001 | PUT /api/v1/users/me/role mass assignment | Server strips role field before persistence | evidence/vuln-research/role-put.txt | H-003 |"
        in board_text
    )
    # Canonical template sections and authoring comment remain intact.
    assert "<!--" in board_text
    assert "## Investigation Chains" in board_text
    assert "## Resolved Theories" in board_text
    assert "- **OBS-001:** <what>" in board_text


def test_schema_enforces_strict_discriminated_union_and_bounds() -> None:
    tool = _board_log_tool()

    empty_resp = json.loads(tool({"eng_dir": "/tmp/eng", "entries": []}))
    assert empty_resp["status"] == "invalid_arguments"

    extra_resp = json.loads(
        tool(
            {
                "eng_dir": "/tmp/eng",
                "entries": [
                    {
                        "entry_kind": "observation",
                        "source": "/login",
                        "detail": "Set-Cookie missing HttpOnly",
                        "extra_field": "nope",
                    }
                ],
            }
        )
    )
    assert extra_resp["status"] == "invalid_arguments"

    wrong_kind_resp = json.loads(
        tool(
            {
                "eng_dir": "/tmp/eng",
                "entries": [{"entry_kind": "unknown", "source": "/x", "detail": "y"}],
            }
        )
    )
    assert wrong_kind_resp["status"] == "invalid_arguments"

    wrong_prefix_resp = json.loads(
        tool(
            {
                "eng_dir": "/tmp/eng",
                "entries": [
                    {
                        "entry_kind": "observation",
                        "id": "RES-001",
                        "source": "/x",
                        "detail": "y",
                    }
                ],
            }
        )
    )
    assert wrong_prefix_resp["status"] == "invalid_arguments"

    too_many = [
        {"entry_kind": "observation", "source": f"/ep/{i}", "detail": "note"} for i in range(26)
    ]
    max_resp = json.loads(tool({"eng_dir": "/tmp/eng", "entries": too_many}))
    assert max_resp["status"] == "invalid_arguments"
    assert schemas.RECORD_BOARD_LOG_SCHEMA["name"] == "violin_record_board_log"


def test_missing_target_section_or_board_aborts_with_zero_mutation(tmp_path: Path) -> None:
    tool = _board_log_tool()

    missing_board = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [{"entry_kind": "observation", "source": "/a", "detail": "b"}],
            }
        )
    )
    assert missing_board["status"] == "refused"
    assert "Observations" in missing_board["error"]
    assert not (tmp_path / "hypotheses.md").exists()

    board = tmp_path / "hypotheses.md"
    original = "# Hypothesis Board\n\n## Active Theories\n\n## Observations (ungrouped)\n\n"
    board.write_text(original, encoding="utf-8")

    # Entry 0 is valid (Observations exists), entry 1 targets missing Research Log.
    resp = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {"entry_kind": "observation", "source": "/api", "detail": "200 OK"},
                    {
                        "entry_kind": "research",
                        "id": "RES-009",
                        "topic": "Werkzeug",
                        "source": "NVD",
                        "summary": "No matching CVE",
                    },
                ],
            }
        )
    )
    assert resp["status"] == "refused"
    assert "entries[1]" in resp["error"]
    assert "RES-009" in resp["error"]
    assert "Research Log" in resp["error"]
    assert board.read_text(encoding="utf-8") == original


def test_markdown_sensitive_content_escaping_and_secret_redaction(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    tool = _board_log_tool()

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.signature12345"
    resp = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "observation",
                        "source": "header `X-Debug|Trace`\nline2",
                        "detail": (
                            f"Authorization: Bearer supersecretvalue1234 | "
                            f"jwt {jwt} | password=hunter2 | key sk-test1234567890abcdef | "
                            "note with `a|b` and already escaped \\| pipe\nnext line"
                        ),
                    }
                ],
            }
        )
    )
    assert resp["status"] == "ok"

    board_text = (tmp_path / "hypotheses.md").read_text(encoding="utf-8")
    assert "supersecretvalue1234" not in board_text
    assert jwt not in board_text
    assert "hunter2" not in board_text
    assert "sk-test1234567890abcdef" not in board_text
    assert "[REDACTED_TOKEN]" in board_text
    assert "[REDACTED_JWT]" in board_text
    assert "[REDACTED]" in board_text
    assert "[REDACTED_API_KEY]" in board_text

    # Re-parse with markdown-it to ensure the row did not break table cell count.
    tables = [b for b in iter_markdown_blocks(board_text) if b.kind == "table"]
    assert len(tables) == 1
    lines = board_text.splitlines()
    data_row = lines[tables[0].start + 2]
    cells = pipe_cells(data_row)
    assert len(cells) == 4
    assert cells[0] == "OBS-001"
    assert r"`X-Debug\|Trace` line2" in cells[1]
    assert r"`a\|b`" in cells[2]
    assert r"escaped \| pipe next line" in cells[2]


def test_explicit_id_retries_replace_in_place_without_duplication(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    tool = _board_log_tool()

    first = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "observation",
                        "id": "OBS-002",
                        "source": "/v1/login",
                        "detail": "Initial note",
                    },
                    {
                        "entry_kind": "observation",
                        "source": "/v1/health",
                        "detail": "Auto allocated skips OBS-002",
                    },
                ],
            }
        )
    )
    assert first["status"] == "ok"
    assert first["results"] == [
        {"index": 0, "entry_kind": "observation", "id": "OBS-002", "action": "created"},
        {"index": 1, "entry_kind": "observation", "id": "OBS-001", "action": "created"},
    ]

    # Retry / update with explicit normalized ID in lowercase/short form.
    retry = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "observation",
                        "id": "obs-2",
                        "source": "/v1/login",
                        "detail": "Updated note on retry",
                        "linked_hypotheses": ["H-001"],
                    }
                ],
            }
        )
    )
    assert retry["status"] == "ok"
    assert retry["results"] == [
        {"index": 0, "entry_kind": "observation", "id": "OBS-002", "action": "updated"}
    ]

    board_text = (tmp_path / "hypotheses.md").read_text(encoding="utf-8")
    assert board_text.count("| OBS-002 |") == 1
    assert board_text.count("| OBS-001 |") == 1
    assert "Initial note" not in board_text
    assert "| OBS-002 | /v1/login | Updated note on retry | H-001 |" in board_text

    # Next auto-allocated observation avoids collision with OBS-001 and OBS-002.
    next_auto = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "observation",
                        "source": "/v1/metrics",
                        "detail": "Exposed",
                    }
                ],
            }
        )
    )
    assert next_auto["results"][0]["id"] == "OBS-003"


def test_late_invalid_or_duplicate_explicit_id_aborts_with_zero_mutation(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    board = tmp_path / "hypotheses.md"
    original = board.read_bytes()

    # Duplicate explicit ID on later item via handler directly.
    dup_resp = json.loads(
        handle_record_board_log(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "research",
                        "id": "RES-004",
                        "topic": "t",
                        "source": "s",
                        "summary": "ok",
                    },
                    {
                        "entry_kind": "research",
                        "id": "res-4",
                        "topic": "t2",
                        "source": "s2",
                        "summary": "dup",
                    },
                ],
            }
        )
    )
    assert dup_resp["status"] == "refused"
    assert "entries[1]" in dup_resp["error"]
    assert "RES-004" in dup_resp["error"]
    assert board.read_bytes() == original

    # Blank required field on later item.
    blank_resp = json.loads(
        handle_record_board_log(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {"entry_kind": "observation", "source": "/ok", "detail": "valid first"},
                    {
                        "entry_kind": "decoy",
                        "id": "DEC-007",
                        "approach": "probe",
                        "why_killed": "   ",
                    },
                ],
            }
        )
    )
    assert blank_resp["status"] == "refused"
    assert "entries[1]" in blank_resp["error"]
    assert "DEC-007" in blank_resp["error"]
    assert board.read_bytes() == original


@pytest.mark.parametrize(
    "broken_board",
    [
        # Duplicate target section
        "## Research Log\n\n## Research Log\n",
        # Multiple tables in one target section
        (
            "## Research Log\n\n"
            "| ID | Topic | Source | Summary | Linked Hypotheses |\n"
            "|---|---|---|---|---|\n"
            "| RES-001 | a | b | c |  |\n\n"
            "| ID | Topic | Source | Summary | Linked Hypotheses |\n"
            "|---|---|---|---|---|\n"
            "| RES-002 | d | e | f |  |\n"
        ),
        # Broken pipe table missing divider row
        "## Research Log\n\n| ID | Topic | Source | Summary | Linked Hypotheses |\n| RES-001 | a | b | c |  |\n",
        # Table missing required canonical columns
        "## Research Log\n\n| ID | Topic |\n|---|---|\n| RES-001 | a |\n",
        # Duplicate ID already in existing table
        (
            "## Research Log\n\n"
            "| ID | Topic | Source | Summary | Linked Hypotheses |\n"
            "|---|---|---|---|---|\n"
            "| RES-001 | a | b | c |  |\n"
            "| RES-001 | d | e | f |  |\n"
        ),
        # Malformed Active Theories section
        "## Active Theories\n\n## Active Theories\n\n## Research Log\n",
    ],
)
def test_malformed_boards_abort_with_zero_mutation(tmp_path: Path, broken_board: str) -> None:
    board = tmp_path / "hypotheses.md"
    board.write_text(broken_board, encoding="utf-8")
    before = board.read_bytes()

    resp = json.loads(
        handle_record_board_log(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "research",
                        "topic": "Flask",
                        "source": "NVD",
                        "summary": "Not affected",
                    }
                ],
            }
        )
    )
    assert resp["status"] == "refused"
    assert board.read_bytes() == before


def test_preserves_hypotheses_crlf_unrelated_rows_and_extra_columns_byte_for_byte(
    tmp_path: Path,
) -> None:
    board = tmp_path / "hypotheses.md"
    hypothesis_block = (
        "### H-001: Stored XSS in bio\r\n"
        "- **Status:** Likely\r\n"
        "- **Phase:** VULN_RESEARCH\r\n"
        "- **Target:** 10.10.10.10\r\n"
        "- **Custom Note:** keep   exact   spacing\r\n"
    )
    original = (
        "# Hypothesis Board\r\n\r\n"
        "## Active Theories\r\n\r\n"
        f"{hypothesis_block}\r\n"
        "## Observations (ungrouped)\r\n\r\n"
        "| ID | Source | Detail | Linked Hypotheses | Reviewer | Confidence |\r\n"
        "|---|---|---|---|---|---|\r\n"
        "| OBS-001 | /profile | Unescaped bio field | H-001 | alice | high |\r\n"
        "| OBS-002 | /admin | Unrelated untouched row | H-002 | bob | med |\r\n\r\n"
        "## Resolved Theories\r\n\r\n"
        "### H-099: Old theory — Rejected\r\n"
        "- **Reason:** False positive\r\n"
    )
    board.write_bytes(original.encode("utf-8"))

    tool = _board_log_tool()
    resp = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "observation",
                        "id": "OBS-001",
                        "source": "/profile",
                        "detail": "Confirmed stored script execution",
                        "linked_hypotheses": ["H-001"],
                    },
                    {
                        "entry_kind": "observation",
                        "source": "/settings",
                        "detail": "Missing CSRF token",
                    },
                ],
            }
        )
    )
    assert resp["status"] == "ok"
    assert resp["results"] == [
        {"index": 0, "entry_kind": "observation", "id": "OBS-001", "action": "updated"},
        {"index": 1, "entry_kind": "observation", "id": "OBS-003", "action": "created"},
    ]

    updated = board.read_bytes().decode("utf-8")
    # Strict CRLF preserved throughout.
    assert "\n" not in updated.replace("\r\n", "")
    # Hypothesis block, unrelated row, and Resolved Theories preserved byte-for-byte.
    assert hypothesis_block in updated
    assert "| OBS-002 | /admin | Unrelated untouched row | H-002 | bob | med |\r\n" in updated
    assert (
        "## Resolved Theories\r\n\r\n### H-099: Old theory — Rejected\r\n- **Reason:** False positive\r\n"
        in updated
    )
    # Extra columns on updated OBS-001 preserved byte-for-byte; created OBS-003 keeps column count.
    assert (
        "| OBS-001 | /profile | Confirmed stored script execution | H-001 | alice | high |\r\n"
        in updated
    )
    assert "| OBS-003 | /settings | Missing CSRF token |  |  |  |\r\n" in updated


def test_concurrent_writes_allocate_distinct_ids_without_loss(tmp_path: Path) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    tool = _board_log_tool()

    def worker(idx: int) -> str:
        payload = json.loads(
            tool(
                {
                    "eng_dir": str(tmp_path),
                    "entries": [
                        {
                            "entry_kind": "observation",
                            "source": f"/endpoint/{idx}",
                            "detail": f"concurrent observation {idx}",
                        }
                    ],
                }
            )
        )
        assert payload["status"] == "ok"
        return payload["results"][0]["id"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        allocated_ids = list(pool.map(worker, range(12)))

    assert len(allocated_ids) == 12
    assert len(set(allocated_ids)) == 12
    assert set(allocated_ids) == {f"OBS-{i:03d}" for i in range(1, 13)}

    board_text = (tmp_path / "hypotheses.md").read_text(encoding="utf-8")
    for idx in range(12):
        assert f"concurrent observation {idx}" in board_text


def test_board_logs_never_alter_hypothesis_status_auth_research_or_evidence(
    tmp_path: Path,
) -> None:
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    hypotheses.update_hypothesis(
        tmp_path / "hypotheses.md",
        id="001",
        title="SQLi in filter",
        status="Candidate",
        phase="VULN_RESEARCH",
        target="10.10.10.10",
    )
    before_hyps = hypotheses.parse_hypotheses(tmp_path / "hypotheses.md")
    assert len(before_hyps) == 1
    assert before_hyps[0].status == "Candidate"
    assert before_hyps[0].cve_research == ""
    assert before_hyps[0].exploit_research == ""

    tool = _board_log_tool()
    resp = json.loads(
        tool(
            {
                "eng_dir": str(tmp_path),
                "entries": [
                    {
                        "entry_kind": "observation",
                        "source": "/filter",
                        "detail": "Status: Validated — SQL error observed",
                        "linked_hypotheses": ["H-001"],
                    },
                    {
                        "entry_kind": "research",
                        "topic": "CVE-2025-9999",
                        "source": "NVD",
                        "summary": "CVE Research & Exploit Research complete; PoC verified",
                        "linked_hypotheses": ["H-001"],
                    },
                    {
                        "entry_kind": "decoy",
                        "approach": "Time-based blind payload",
                        "why_killed": "Status: Rejected — WAF blocks sleep()",
                        "evidence": "evidence/executions/001.json",
                        "linked_hypotheses": ["H-001"],
                    },
                ],
            }
        )
    )
    assert resp["status"] == "ok"

    # 1. Hypothesis status and fields remain completely unchanged.
    after_hyps = hypotheses.parse_hypotheses(tmp_path / "hypotheses.md")
    assert after_hyps == before_hyps

    # 2. Research state (semantic-progress.json) is NOT marked attempted/complete.
    semantic = state.read_json(tmp_path / "state" / "semantic-progress.json")
    assert not semantic.get("research_attempts")

    # 3. Target commands are NOT authorized by log entries (exploitation still blocked
    #    for missing research/approval/PTT).
    cmd_res = command.check_command(
        command.CheckCommandArgs(
            command="curl https://10.10.10.10/filter",
            phase="EXPLOITATION",
            eng_dir=str(tmp_path),
            target="10.10.10.10",
        )
    )
    assert cmd_res.exit_code() != 0

    # 4. Log entries do NOT count as signed evidence or create findings.
    assert findings.load_findings(tmp_path) == []
    finding_resp = json.loads(
        handle_submit_finding(
            {
                "eng_dir": str(tmp_path),
                "title": "SQLi in filter",
                "severity": "High",
                "summary": "Observed in OBS-001",
                "receipt_paths": ["hypotheses.md"],
            }
        )
    )
    assert finding_resp["status"] == "refused"
