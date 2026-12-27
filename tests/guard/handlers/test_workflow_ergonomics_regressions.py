"""Regression coverage for guard workflow ergonomics and state invariants."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard import handlers as service
from plugins.violin_guard.core.commands.targets import check_scope_targets
from plugins.violin_guard.core.engagement import bootstrap, hypotheses, ptt, state
from plugins.violin_guard.core.engagement.phases import Phase
from plugins.violin_guard.core.evidence.history import append_history, check_history_staleness
from plugins.violin_guard.core.skills.skill_receipts import (
    SkillViewResult,
    get_binding,
    get_delivery,
    skill_content_digest,
)
from plugins.violin_guard.engine import execution
from plugins.violin_guard.gates import command
from plugins.violin_guard.gates.command import (
    CheckCommandArgs,
    CheckResult,
    check_scope_authorization,
)
from plugins.violin_guard.handlers import ptt_handlers


def _engagement(tmp_path: Path) -> Path:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(str(eng), host="10.10.10.10") == 0
    scope = eng / "scope" / "scope.yaml"
    scope.write_text(
        scope.read_text(encoding="utf-8").replace(
            "allowed_actions: []", "allowed_actions: [recon]"
        ),
        encoding="utf-8",
    )
    (eng / "state" / ".skill-loaded-current").write_text("ok\n", encoding="utf-8")
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace("| PT-010 | [ ] |", "| PT-010 | [~] |"),
        encoding="utf-8",
    )
    return eng


def test_command_defaults_scope_and_single_skill_session_from_engagement(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    result = command.check_command(
        CheckCommandArgs(command="echo safe", phase="recon", eng_dir=str(eng), target="10.10.10.10")
    )
    assert not any("session_id is required" in error for error in result.errors)
    assert not any("scope file not found" in error for error in result.errors)
    assert any("sync credit remaining" in info for info in result.infos)


def test_phase_mismatch_never_rewrites_the_ptt(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    ptt_path = eng / "state" / "ptt.md"
    before = ptt_path.read_bytes()

    result = command.check_command(
        CheckCommandArgs(
            command="nmap -sV 10.10.10.10",
            phase="EXPLOITATION",
            eng_dir=str(eng),
            target="10.10.10.10",
        )
    )

    mismatch = next(error for error in result.errors if "use violin_record_ptt" in error)
    assert "start a different task already under that phase" in mismatch
    assert "new id, title, and phase" in mismatch
    assert "transition the active task" not in mismatch
    assert ptt_path.read_bytes() == before


def test_targeted_hypothesis_requires_a_parseable_scope(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    scope_path = eng / "scope" / "scope.yaml"
    board = eng / "hypotheses.md"
    before = board.read_bytes()
    scope_path.write_text("targets: [unterminated", encoding="utf-8")

    result = json.loads(
        service.handle_record_hypothesis(
            {
                "eng_dir": str(eng),
                "id": "001",
                "title": "Out-of-scope host",
                "target": "10.10.10.99",
            }
        )
    )

    assert result["status"] == "refused"
    assert "scope.yaml parse error" in result["error"]
    assert board.read_bytes() == before


def test_missing_scope_blocks_targeted_but_not_untargeted_hypotheses(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    (eng / "scope" / "scope.yaml").unlink()

    blocked = json.loads(
        service.handle_record_hypothesis(
            {"eng_dir": str(eng), "id": "001", "title": "Targeted", "target": "10.10.10.99"}
        )
    )
    allowed = json.loads(
        service.handle_record_hypothesis({"eng_dir": str(eng), "id": "002", "title": "Untargeted"})
    )

    assert blocked["status"] == "refused"
    assert allowed["status"] == "ok"


def test_hypothesis_research_flag_still_records_a_research_attempt(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    result = json.loads(
        service.handle_record_hypothesis(
            {
                "eng_dir": str(eng),
                "id": "002",
                "title": "Review prior work",
                "research_attempted": True,
            }
        )
    )
    assert result["status"] == "ok"
    progress = state.read_json(eng / "state" / "semantic-progress.json")
    assert progress["research_attempts"][-1]["tool"] == "hypothesis_research"


def test_wildcard_scope_allows_subdomains(tmp_path: Path) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text("targets:\n  domains: ['*.example.test']\n", encoding="utf-8")
    assert not check_scope_targets(
        scope, "curl https://api.example.test", "api.example.test"
    ).errors


class _ReadySkillAdapter:
    def view(self, *_args, **_kwargs) -> SkillViewResult:
        return SkillViewResult(True, "skill")


def test_ptt_heading_parenthetical_and_explicit_task_create_close(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(
        ptt_handlers,
        "HermesSkillViewAdapter",
        _ReadySkillAdapter,
    )
    eng = _engagement(tmp_path)
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace(
            "## Phase: RECON", "## Phase: RECON (web enumeration)"
        ),
        encoding="utf-8",
    )
    assert ptt.find_active_task(ptt.parse_ptt(ptt_path)).phase == "RECON"
    created = json.loads(
        service.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-900",
                "status": "[ ]",
                "title": "extra check",
                "phase": "recon",
                "note": "planned",
                "skill": "pentest",
                "technique": "recon",
            }
        )
    )
    assert created["status"] == "ok"
    assert created["skill"]["name"] == "pentest"
    assert created["task_created"] is True
    binding = get_binding(eng, "PT-900")
    assert binding is not None
    digest = skill_content_digest("skill")
    assert binding["content_digest"] == digest
    delivery = get_delivery(eng, binding["delivery_id"])
    assert delivery["content_digest"] == digest
    assert f"[skill:pentest@{digest}]" in ptt_path.read_text(encoding="utf-8")
    # A fresh session must prepare again; do not rely on cross-task reuse here.
    state.record_session_id(eng, "close-session")
    close_args = {
        "eng_dir": str(eng),
        "id": "PT-010",
        "status": "[x]",
        "note": "done",
        "skill": "pentest",
        "technique": "recon",
    }
    closed = json.loads(service.handle_record_ptt(close_args))
    assert closed["status"] == "ok", closed
    assert closed["skill"]["name"] == "pentest"
    assert closed["task_closed"] is True


def test_explicit_ptt_task_creation_requires_phase(tmp_path: Path) -> None:
    eng = _engagement(tmp_path)
    result = json.loads(
        service.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-900",
                "status": "[ ]",
                "title": "extra check",
                "note": "planned",
                "skill": "pentest",
                "technique": "recon",
            }
        )
    )

    assert "phase is required" in result["error"]


def test_hypothesis_free_form_record_gets_an_id_and_parenthetical_target(tmp_path: Path) -> None:
    record = hypotheses.update_hypothesis(
        tmp_path / "hypotheses.md",
        in_scope_hosts={"api.example.test"},
        title="API auth",
        target="api.example.test (login)",
        rationale="free-form operator note",
    )
    assert record.id == "001"
    assert record.target == "api.example.test (login)"


def test_allowed_actions_error_names_the_expected_terms() -> None:
    result = check_scope_authorization(
        {"rules_of_engagement": {"allowed_actions": ["reporting"]}}, Phase.RECON
    )
    assert "recon" in result.errors[0]
    assert "one of:" in result.errors[0]


def test_pending_batch_repeat_is_allowed_for_recovery(tmp_path: Path) -> None:
    append_history(tmp_path, "nmap -sV 10.10.10.10", "RECON", 0)
    errors, _, infos = check_history_staleness(
        tmp_path, "nmap -sV 10.10.10.10", allow_pending_repeat=True
    )
    assert not errors
    assert any("pending batch" in info for info in infos)


@pytest.mark.parametrize("yolo_mode", [None, "0", "1"])
@pytest.mark.parametrize("review_index", [0, 1])
def test_burst_requires_authorization_before_any_execution(
    tmp_path: Path, monkeypatch, yolo_mode, review_index
) -> None:
    if yolo_mode is None:
        monkeypatch.delenv("HERMES_YOLO_MODE", raising=False)
    else:
        monkeypatch.setenv("HERMES_YOLO_MODE", yolo_mode)
    eng = _engagement(tmp_path)
    results = [CheckResult(), CheckResult()]
    results[review_index] = CheckResult(warnings=["review first"])
    checks = iter(results)
    from plugins.violin_guard.handlers import exec_handlers

    monkeypatch.setattr(exec_handlers, "_check_command_internal", lambda _args: next(checks))
    executed: list[str] = []
    reservations: list[int] = []

    def reserve_credit(eng_dir, phase, count, *, lane_id="default"):
        reservations.append(count)
        return None

    monkeypatch.setattr(state, "reserve_sync_credit", reserve_credit)

    def fake_execute(command: str, **_kwargs):
        executed.append(command)
        return {"executed": True, "exit_code": 0, "status": "completed"}

    monkeypatch.setattr(execution, "execute", fake_execute)
    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "target": "10.10.10.10",
                "commands": ["first", "second"],
            }
        )
    )
    if yolo_mode == "1":
        assert data["status"] == "batch_complete"
        assert data["review_required"] is True
        assert executed == ["first", "second"]
        assert reservations == [2]
    else:
        assert data["status"] == "denied"
        assert data["executed"] == 0
        assert data["results"][0]["index"] == review_index + 1
        assert data["results"][0]["warnings"] == ["review first"]
        assert executed == []
        assert reservations == []


def _prepare_reporting_engagement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from plugins.violin_guard.core.evidence import findings, receipt_integrity

    eng = _engagement(tmp_path)
    seed = b"\x31" * 32
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", None)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", seed)

    proof = eng / "evidence" / "recon" / "proof.txt"
    proof.parent.mkdir(parents=True, exist_ok=True)
    proof.write_text("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nproof\n", encoding="utf-8")
    receipt = receipt_integrity.seal_execution_receipt(
        {
            "execution_id": "exec-auto-closeout",
            "status": "completed",
            "exit_code": 0,
            "declared_evidence_outputs": ["evidence/recon/proof.txt"],
        },
        eng,
    )
    receipt_path = eng / "evidence" / "executions" / "auto-closeout.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    findings.submit_finding(
        eng,
        title="Auto closeout sample",
        severity="High",
        summary="Validated sample finding for closeout test.",
        receipt_paths=["evidence/executions/auto-closeout.json"],
        evidence_paths=["evidence/recon/proof.txt"],
    )
    ptt_path = eng / "state" / "ptt.md"
    ptt_text = ptt_path.read_text(encoding="utf-8")
    ptt_text = ptt_text.replace("| PT-010 | [~] |", "| PT-010 | [x] |").replace(
        "| PT-050 | [ ] |", "| PT-050 | [~] |"
    )
    ptt_path.write_text(ptt_text, encoding="utf-8")
    monkeypatch.setattr(ptt_handlers, "_validate_phase_exit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        ptt_handlers,
        "HermesSkillViewAdapter",
        type(
            "FakeAdapter",
            (),
            {"view": lambda self, *_args, **_kwargs: SkillViewResult(True, content="report skill")},
        ),
    )
    state.record_session_id(eng, "report-session")
    return eng


def test_reporting_close_auto_generates_closeout_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _prepare_reporting_engagement(tmp_path, monkeypatch)
    report_path = eng / "reporting" / "report.md"
    findings_yaml = eng / "evidence" / "reporting" / "findings.yaml"
    assert not report_path.exists()
    assert not findings_yaml.exists()

    closed = json.loads(
        service.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-050",
                "status": "[x]",
                "note": "Closing reporting phase",
                "skill": "pentest",
                "technique": "final-report",
            }
        )
    )
    assert closed["status"] == "ok", closed
    assert closed["task_closed"] is True
    assert report_path.is_file()
    assert findings_yaml.is_file()
    assert "Auto closeout sample" in report_path.read_text(encoding="utf-8")


def test_reporting_close_preserves_existing_report_md(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _prepare_reporting_engagement(tmp_path, monkeypatch)
    report_path = eng / "reporting" / "report.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    sentinel = "# Custom Human-Edited Report\nDO NOT OVERWRITE\n"
    report_path.write_text(sentinel, encoding="utf-8")

    closed = json.loads(
        service.handle_record_ptt(
            {
                "eng_dir": str(eng),
                "id": "PT-050",
                "status": "[x]",
                "note": "Closing reporting phase with existing report",
                "skill": "pentest",
                "technique": "final-report",
            }
        )
    )
    assert closed["status"] == "ok", closed
    assert closed["task_closed"] is True
    assert report_path.read_text(encoding="utf-8") == sentinel
