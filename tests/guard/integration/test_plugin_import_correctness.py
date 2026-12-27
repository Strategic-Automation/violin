"""Violin Guard — Core correctness and execution boundary tests.

Covers the explicit correctness criteria:
  - hard BLOCK (out-of-scope, destructive pattern) never creates a process;
  - POST_EXPLOITATION shares the same scope/skill-load/sync checks as EXPLOITATION;
  - backward compatibility: existing callers may ignore additive fields.
"""

from __future__ import annotations

import json

from plugins.violin_guard import handlers as TOOLS
from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.gates import command
from tests.guard.integration.guard_fixture import (
    _fake_target_executor as _fake_target_executor,
)
from tests.guard.receipt_fixture import bind_active_task


def test_plugin_root_exposes_only_registration_contract() -> None:
    from plugins import violin_guard as plugin

    assert plugin.__all__ == ["REGISTERED_TOOLS", "TOOL_DEFINITIONS", "ToolDefinition", "register"]
    assert not hasattr(plugin, "bootstrap")
    assert "violin_exec_burst" in plugin.REGISTERED_TOOLS


def _init_e2e(tmp_path, skill_file, allowed=("recon", "vuln-research", "exploitation")):
    """guard-clean engagement with scope + skill-load marker + advanced PTT."""
    scope = (
        "targets:\n"
        "  ip_addresses: [10.10.10.10]\n"
        "  in_scope_urls: []\n"
        "exclusions: {}\n"
        "authorized_parties: [test-owner]\n"
        "authorisation:\n"
        "  confirmed: true\n"
        "rules_of_engagement:\n"
        f"  allowed_actions: [{', '.join(allowed)}]\n"
        "  forbidden_actions: []\n"
        "engagement:\n"
        "  name: e2e-test\n"
        '  date: "2026-07-08"\n'
        "  type: authorised-pentest\n"
        "  client: test\n"
    )
    eng = tmp_path / "10.10.10.10-2026-07-08"
    assert bootstrap.init_engagement(str(eng), host="10.10.10.10") == 0
    (eng / "scope" / "scope.yaml").write_text(scope, encoding="utf-8")
    canonical = eng / "state" / f".skill-loaded-{skill_file.name.removeprefix('.skill-loaded-')}"
    canonical.write_text(
        f"skill-loaded: skills/pentest/SKILL.md\nsession: {skill_file.name}\n",
        encoding="utf-8",
    )
    ptt_doc = eng / "state" / "ptt.md"
    ptt_doc.write_text(
        ptt_doc.read_text(encoding="utf-8").replace("| PT-010 | [ ] |", "| PT-010 | [~] |"),
        encoding="utf-8",
    )
    bind_active_task(eng, "ts")
    return eng


# --------------------------------------------------------------------------- #
# Correctness: hard BLOCK never spawns a process
# --------------------------------------------------------------------------- #
def test_hard_block_out_of_scope_never_executes(monkeypatch, tmp_path):
    """An out-of-scope target is a hard BLOCK -> violin_exec returns 'denied'
    with executed=False and executor.execute is never reached."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")  # yolo can't bypass hard blocks
    skill_file = tmp_path / ".skill-loaded-ts"
    eng = _init_e2e(tmp_path, skill_file)
    d = str(eng)

    base = dict(
        eng_dir=d,
        scope=str(eng / "scope" / "scope.yaml"),
        phase="recon",
        skill_loaded_file=str(skill_file),
        session_id="ts",
    )
    ok = json.loads(TOOLS.handle_exec({**base, "command": "nmap -sV 10.10.10.10"}))
    assert ok["status"] in ("approved", "review", "ok"), ok

    blocked = json.loads(TOOLS.handle_exec({**base, "command": "nmap -sV 10.10.10.99"}))
    assert blocked["status"] == "denied", blocked
    assert blocked["executed"] is False


def test_destructive_pattern_blocked_without_execution(monkeypatch, tmp_path):
    """Dangerous-pattern hard blocks never reach the executor, even in yolo."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    skill_file = tmp_path / ".skill-loaded-ts"
    eng = _init_e2e(tmp_path, skill_file)
    d = str(eng)
    blocked = json.loads(
        TOOLS.handle_exec(
            {
                "eng_dir": d,
                "scope": str(eng / "scope" / "scope.yaml"),
                "phase": "recon",
                "command": "rm -rf /",
                "skill_loaded_file": str(skill_file),
                "session_id": "ts",
            }
        )
    )
    assert blocked["status"] == "denied", blocked
    assert blocked["executed"] is False


def test_post_exploitation_requires_scope_and_skill_load(tmp_path):
    """POST_EXPLOITATION shares the target-touching gate: out-of-scope target
    is rejected and the skill-load gate still applies. It also requires an
    active hypothesis (like exploitation), so one is seeded here."""
    import datetime as _dt
    from datetime import UTC as _UTC

    skill_file = tmp_path / ".skill-loaded-ts"
    eng = _init_e2e(tmp_path, skill_file, allowed=("recon", "testing", "post-exploitation"))

    ts = _dt.datetime.now(_UTC).strftime("%Y-%m-%d %H:%M")
    hypothesis_path = eng / "hypotheses.md"
    hypothesis_board = hypothesis_path.read_text(encoding="utf-8")
    hypothesis_record = (
        f"### H-001: Post-exploit persistence\n- **Status:** Candidate\n"
        f"- **Phase:** POST_EXPLOITATION\n- **Target:** 10.10.10.10\n"
        f"- **CVE Research:** web_search persistence CVE; NVD; not applicable\n"
        f"- **Exploit Research:** web_search persistence technique; vendor docs; no results\n"
        f"- **Updated:** {ts} UTC\n\n"
    )
    hypothesis_path.write_text(
        hypothesis_board.replace("## Observations", hypothesis_record + "## Observations", 1),
        encoding="utf-8",
    )
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace("| PT-010 | [~] |", "| PT-010 | [x] |")
        + "\n## Phase: POST_EXPLOITATION\n\n"
        "| ID | Status | Task | Evidence / Notes |\n"
        "|----|--------|------|------------------|\n"
        "| PT-042 | [~] | Validate post-exploitation scope gate | evidence/post-exploitation/ |\n",
        encoding="utf-8",
    )
    bind_active_task(eng, "ts")

    res = command.check_command(
        command.CheckCommandArgs(
            command="cat /etc/shadow",
            phase="post-exploitation",
            eng_dir=str(eng),
            scope=str(eng / "scope" / "scope.yaml"),
            session_id="ts",
        )
    )
    assert not res.errors, f"in-scope post-exploitation must pass core gate: {res.errors}"

    res_oob = command.check_command(
        command.CheckCommandArgs(
            command="nmap -sV 10.10.10.99",
            phase="post-exploitation",
            eng_dir=str(eng),
            scope=str(eng / "scope" / "scope.yaml"),
            session_id="ts",
        )
    )
    assert res_oob.errors, "post-exploitation out-of-scope must be rejected"


# --------------------------------------------------------------------------- #
# Correctness: migration — existing callers may ignore additive fields
# --------------------------------------------------------------------------- #
def test_exec_response_is_migration_safe(monkeypatch, tmp_path):
    """handle_exec's approved response carries additive fields
    (schema_version, execution_id, evidence_paths). Legacy callers that only
    read status/exit_code/stdout keep working."""
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    skill_file = tmp_path / ".skill-loaded-ts"
    eng = _init_e2e(tmp_path, skill_file)
    d = str(eng)
    out = json.loads(
        TOOLS.handle_exec(
            {
                "eng_dir": d,
                "scope": str(eng / "scope" / "scope.yaml"),
                "phase": "recon",
                "command": "nmap -sV 10.10.10.10",
                "skill_loaded_file": str(skill_file),
                "session_id": "ts",
            }
        )
    )
    assert out["status"] in ("approved", "review", "ok")
    assert out["schema_version"] == 2
    assert "execution_id" in out and isinstance(out["execution_id"], str)
    assert "evidence_paths" in out and isinstance(out["evidence_paths"], dict)
    legacy_ok = out["status"] in ("approved", "review", "ok", "denied", "sync_required")
    assert legacy_ok
