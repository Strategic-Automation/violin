"""Tests for first-class deferred testing, reactivation conditions, and coverage linkage."""

from __future__ import annotations

import ast
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from plugins.violin_guard import handlers, registry
from plugins.violin_guard.core import schema_deferred, schemas
from plugins.violin_guard.core.engagement import bootstrap, continuity, deferred, ptt, state
from plugins.violin_guard.core.engagement.disposition_policy import disposition_entry_errors
from plugins.violin_guard.core.evidence import history
from plugins.violin_guard.core.skills.skill_receipts import SkillViewResult
from plugins.violin_guard.engine import execution
from plugins.violin_guard.handlers import ptt_handlers
from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit
from tests.guard.receipt_fixture import bind_active_task, record_started_command


class _ReadySkillAdapter:
    def view(self, skill: str, *_args, **_kwargs) -> SkillViewResult:
        return SkillViewResult(True, f"# {skill}\nLoaded {skill} instructions.")


def _manage_deferred_tool():
    definition = next(d for d in registry.TOOL_DEFINITIONS if d.name == "violin_manage_deferred")
    return registry._validated_handler(definition)


def _record_dispositions_tool():
    definition = next(
        d for d in registry.TOOL_DEFINITIONS if d.name == "violin_record_dispositions"
    )
    return registry._validated_handler(definition)


def _init_engagement(
    tmp_path: Path,
    *,
    allowed_actions: tuple[str, ...] = ("recon", "vuln-research", "exploitation"),
    forbidden_actions: tuple[str, ...] = (),
    obligations: list[str] | None = None,
    exclusions: dict[str, object] | None = None,
    session_id: str = "s-deferred",
) -> Path:
    eng = tmp_path / "10.10.10.10-eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id=session_id) == 0
    scope_path = eng / "scope" / "scope.yaml"
    scope_data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    scope_data["authorisation"] = {"confirmed": True, "confirmed_by": "test-owner"}
    scope_data["rules_of_engagement"] = {
        "allowed_actions": list(allowed_actions),
        "forbidden_actions": list(forbidden_actions),
    }
    if exclusions is not None:
        scope_data["exclusions"] = exclusions
    engagement_cfg: dict[str, object] = {
        "name": "deferred-test",
        "date": "2026-12-08",
        "audit_mode": True,
        "require_methodology_gates": False,
    }
    if obligations is not None:
        engagement_cfg["coverage_obligations"] = obligations
    scope_data["engagement"] = engagement_cfg
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    if obligations:
        bootstrap._seed_coverage_matrix(eng, scope_data)

    ptt_path = eng / "state" / "ptt.md"
    ptt_text = ptt_path.read_text(encoding="utf-8")
    ptt_text = ptt_text.replace("| PT-030 | [ ] |", "| PT-030 | [~] |")
    ptt_path.write_text(ptt_text, encoding="utf-8")
    bind_active_task(eng, session_id)

    ev_dir = eng / "evidence" / "vuln-research"
    ev_dir.mkdir(parents=True, exist_ok=True)
    (ev_dir / "unauth-check.txt").write_text("HTTP/1.1 401 Unauthorized\n", encoding="utf-8")
    (eng / "evidence" / "exploitation").mkdir(parents=True, exist_ok=True)
    return eng


def test_schema_contract_and_all_seven_capabilities() -> None:
    assert schemas.ManageDeferredArgsModel is schema_deferred.ManageDeferredArgsModel
    assert schemas.MANAGE_DEFERRED_SCHEMA["name"] == "violin_manage_deferred"
    assert len(deferred.ACTIVATION_CAPABILITIES) == 7
    assert set(deferred.ACTIVATION_CAPABILITIES) == {
        "initial_access",
        "privilege_level",
        "credentials_available",
        "authenticated_session_available",
        "network_position_available",
        "required_artifact_available",
        "scope_approved",
    }

    tool = _manage_deferred_tool()
    extra_err = json.loads(tool({"eng_dir": "x", "action": "LIST", "unexpected": True}))
    assert extra_err["status"] == "invalid_arguments"

    blank_err = json.loads(tool({"eng_dir": "   ", "action": "LIST"}))
    assert blank_err["status"] == "invalid_arguments"

    bad_cap = json.loads(
        tool(
            {
                "eng_dir": "x",
                "action": "RECORD",
                "coverage_key": "get /admin",
                "reason": "need access",
                "activate_when": {"capability": "arbitrary_eval", "target": "1+1"},
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )
    assert bad_cap["status"] == "invalid_arguments"

    missing_ev = json.loads(
        tool(
            {
                "eng_dir": "x",
                "action": "RECORD",
                "coverage_key": "get /admin",
                "reason": "need access",
                "activate_when": {"capability": "initial_access", "target": "10.10.10.10"},
                "evidence": [],
            }
        )
    )
    assert missing_ev["status"] == "invalid_arguments"


def test_initial_access_reactivation_queues_ptt_task_without_auto_exec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _init_engagement(tmp_path)
    exec_calls: list[str] = []

    def fail_if_executed(*args, **kwargs):
        exec_calls.append("called")
        raise AssertionError(
            "deferred reactivation must never execute target commands automatically"
        )

    monkeypatch.setattr(execution, "execute", fail_if_executed)
    tool = _manage_deferred_tool()

    rec_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "task_id": "PT-030",
                "hypothesis_id": "H-001",
                "coverage_key": "POST /api/v1/internal/job",
                "reason": "Requires foothold on 10.10.10.10 before probing internal job handler",
                "activate_when": {
                    "capability": "initial_access",
                    "target": "10.10.10.10",
                    "detail": "user shell on target host",
                },
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
                "required_authorization": "exploitation",
            }
        )
    )
    assert rec_resp["status"] == "ok"
    record = rec_resp["record"]
    assert record["id"] == "DEF-001"
    assert record["status"] == "waiting"
    assert record["origin_phase"] == "VULN_RESEARCH"
    assert record["origin_task_id"] == "PT-030"
    assert record["queued_task_id"] is None

    # Unrelated capability / missing evidence leaves DEF-001 waiting.
    not_met = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "capability": "privilege_level",
                "target": "root",
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )
    assert not_met["status"] == "ok"
    assert not_met["reactivated"] == []
    assert deferred.get_deferred(eng, "DEF-001")["status"] == "waiting"

    # Explicit initial_access transition reactivates DEF-001 and queues [ ] PTT task.
    (eng / "evidence" / "exploitation" / "shell.txt").write_text(
        "uid=1000(app)\n", encoding="utf-8"
    )
    react_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "capability": "initial_access",
                "target": "10.10.10.10",
                "evidence": ["evidence/exploitation/shell.txt"],
            }
        )
    )
    assert react_resp["status"] == "ok"
    assert len(react_resp["reactivated"]) == 1
    reactivated = react_resp["reactivated"][0]
    assert reactivated["id"] == "DEF-001"
    assert reactivated["status"] == "reactivated"
    assert reactivated["queued_task_id"] == "PT-DEF-001"
    assert reactivated["reactivation_evidence"] == ["evidence/exploitation/shell.txt"]
    assert exec_calls == []

    tasks = ptt.parse_ptt(eng / "state" / "ptt.md")
    queued = next((t for t in tasks if t.id == "PT-DEF-001"), None)
    assert queued is not None
    assert queued.status == "[ ]"
    assert queued.phase == "EXPLOITATION"
    assert ptt.find_active_task(tasks).id == "PT-030"


def test_credentials_and_session_deferrals_never_persist_raw_secrets(tmp_path: Path) -> None:
    eng = _init_engagement(tmp_path)
    tool = _manage_deferred_tool()

    # Reject raw secret syntax in evidence field fail-closed.
    secret_ev = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "get /api/v1/admin/audit",
                "reason": "Need admin session",
                "activate_when": {
                    "capability": "authenticated_session_available",
                    "target": "admin",
                },
                "evidence": ["Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdef.123456"],
            }
        )
    )
    assert secret_ev["status"] == "refused"
    assert not (eng / deferred.DEFERRED_REL).exists()

    # Redacts accidental secrets in prose/detail fields and never stores raw tokens/passwords.
    rec_cred = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "get /api/v1/admin/audit",
                "reason": "Need credentials; avoid storing password=Hunter2SecretValue in state",
                "activate_when": {
                    "capability": "credentials_available",
                    "target": "admin-account",
                    "detail": "cookie=session_secret_cookie_val",
                },
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )
    assert rec_cred["status"] == "ok"
    assert rec_cred["record"]["id"] == "DEF-001"

    rec_sess = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "post /api/v1/admin/rotate",
                "reason": "Requires authenticated admin session",
                "activate_when": {
                    "capability": "authenticated_session_available",
                    "target": "role:admin",
                },
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )
    assert rec_sess["status"] == "ok"
    assert rec_sess["record"]["id"] == "DEF-002"

    (eng / "evidence" / "exploitation" / "creds-ref.txt").write_text(
        "Found admin account ref in config dump\n", encoding="utf-8"
    )
    react_cred = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "capability": "credentials_available",
                "target": "admin-account",
                "detail": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdef.123456",
                "evidence": ["evidence/exploitation/creds-ref.txt"],
            }
        )
    )
    assert react_cred["status"] == "ok"
    assert len(react_cred["reactivated"]) == 1

    persisted_state = (eng / deferred.DEFERRED_REL).read_text(encoding="utf-8")
    persisted_ptt = (eng / "state" / "ptt.md").read_text(encoding="utf-8")
    assert "Hunter2SecretValue" not in persisted_state
    assert "session_secret_cookie_val" not in persisted_state
    assert "eyJhbGci" not in persisted_state
    assert "Hunter2SecretValue" not in persisted_ptt
    assert "eyJhbGci" not in persisted_ptt


def test_scope_approved_requires_canonical_scope_yaml_update(tmp_path: Path) -> None:
    eng = _init_engagement(tmp_path)
    tool = _manage_deferred_tool()

    rec = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "get https://10.10.10.99/admin",
                "reason": "Secondary host 10.10.10.99 not yet approved in scope.yaml",
                "activate_when": {
                    "capability": "scope_approved",
                    "target": "10.10.10.99",
                },
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
                "required_authorization": "exploitation",
            }
        )
    )
    assert rec["status"] == "ok"
    assert rec["record"]["status"] == "waiting"

    # Without updating canonical scope.yaml, explicit REACTIVATE stays waiting.
    not_approved = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "id": "DEF-001",
                "capability": "scope_approved",
            }
        )
    )
    assert not_approved["status"] == "ok"
    assert not_approved["reactivated"] == []
    assert not_approved["waiting"][0]["id"] == "DEF-001"
    assert deferred.get_deferred(eng, "DEF-001")["status"] == "waiting"

    # Updating canonical scope.yaml to authorize 10.10.10.99 allows reactivation.
    scope_path = eng / "scope" / "scope.yaml"
    scope_data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    scope_data["targets"]["ip_addresses"].append("10.10.10.99")
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")

    approved = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "id": "DEF-001",
                "capability": "scope_approved",
            }
        )
    )
    assert approved["status"] == "ok"
    assert len(approved["reactivated"]) == 1
    assert approved["reactivated"][0]["queued_task_id"] == "PT-DEF-001"


def test_condition_met_but_roe_or_scope_blocked_stays_non_bypassed(tmp_path: Path) -> None:
    eng = _init_engagement(
        tmp_path,
        allowed_actions=("recon", "vuln-research"),
        forbidden_actions=("exploitation",),
    )
    tool = _manage_deferred_tool()

    rec = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "post /api/v1/admin/export",
                "reason": "Deferred pending initial access and exploitation approval",
                "activate_when": {"capability": "initial_access", "target": "10.10.10.10"},
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
                "required_authorization": "exploitation",
            }
        )
    )
    assert rec["status"] == "ok"

    (eng / "evidence" / "exploitation" / "foothold.txt").write_text("shell ok\n", encoding="utf-8")
    blocked_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "capability": "initial_access",
                "target": "10.10.10.10",
                "evidence": ["evidence/exploitation/foothold.txt"],
            }
        )
    )
    assert blocked_resp["status"] == "ok"
    assert blocked_resp["reactivated"] == []
    assert len(blocked_resp["blocked"]) == 1
    blocked_rec = blocked_resp["blocked"][0]
    assert blocked_rec["status"] == "blocked"
    assert blocked_rec["queued_task_id"] is None
    assert "forbidden_actions" in blocked_rec["blocked_reason"]
    assert not any(t.id == "PT-DEF-001" for t in ptt.parse_ptt(eng / "state" / "ptt.md"))


def test_status_checkpoint_survival_and_resolved_audit_trail(tmp_path: Path) -> None:
    eng = _init_engagement(tmp_path)
    scope_path = eng / "scope" / "scope.yaml"
    scope_data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    scope_data["targets"]["cidrs"] = ["172.16.0.0/24"]
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    tool = _manage_deferred_tool()

    json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "get /api/v1/internal/metrics",
                "hypothesis_id": "H-002",
                "reason": "Need internal network pivot",
                "activate_when": {
                    "capability": "network_position_available",
                    "target": "172.16.0.0/24",
                },
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )

    # Surfaces in violin_status
    status_payload = json.loads(handlers.handle_status({"eng_dir": str(eng)}))
    assert status_payload["deferred"]["waiting_count"] == 1
    assert status_payload["deferred"]["items"][0]["id"] == "DEF-001"
    assert status_payload["deferred"]["items"][0]["capability"] == "network_position_available"

    # Survives checkpoint + restart + summary repair
    ckpt_resp = json.loads(
        handlers.handle_record_checkpoint(
            {
                "eng_dir": str(eng),
                "summary": "Captured initial recon; internal metrics deferred.",
                "next_action": "Establish pivot or verify remaining routes.",
            }
        )
    )
    assert ckpt_resp["status"] == "ok"
    ckpt_data = json.loads((eng / "state" / "checkpoint.json").read_text(encoding="utf-8"))
    assert ckpt_data["deferred"]["waiting_count"] == 1
    assert ckpt_data["deferred"]["items"][0]["id"] == "DEF-001"
    summary_md = (eng / "state" / "phase-summary.md").read_text(encoding="utf-8")
    assert "## Deferred Testing" in summary_md
    assert "DEF-001 [waiting]" in summary_md
    assert continuity.verify_phase_summary(eng)["consistent"] is True

    # Reactivate then resolve, verifying full audit trail retention
    (eng / "evidence" / "exploitation" / "pivot.txt").write_text("tun0 up\n", encoding="utf-8")
    json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "capability": "network_position_available",
                "target": "172.16.0.0/24",
                "evidence": ["evidence/exploitation/pivot.txt"],
            }
        )
    )

    (eng / "evidence" / "exploitation" / "metrics-tested.txt").write_text(
        "HTTP/1.1 200 OK\n", encoding="utf-8"
    )
    resolved_resp = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RESOLVE",
                "id": "DEF-001",
                "resolution_outcome": "tested after pivot; metrics endpoint unauthenticated",
                "resolution_evidence": ["evidence/exploitation/metrics-tested.txt"],
            }
        )
    )
    assert resolved_resp["status"] == "ok"
    resolved = resolved_resp["record"]
    assert resolved["status"] == "resolved"
    assert resolved["evidence"] == ["evidence/vuln-research/unauth-check.txt"]
    assert resolved["reactivation_evidence"] == ["evidence/exploitation/pivot.txt"]
    assert resolved["queued_task_id"] == "PT-DEF-001"
    assert resolved["resolution_outcome"] == "tested after pivot; metrics endpoint unauthenticated"
    assert resolved["resolution_evidence"] == ["evidence/exploitation/metrics-tested.txt"]
    assert resolved["created_at"]
    assert resolved["reactivated_at"]
    assert resolved["resolved_at"]


def test_coverage_matrix_deferred_status_and_close_gate(tmp_path: Path) -> None:
    obligations = ["GET /api/v1/health", "POST /api/v1/internal/job"]
    eng = _init_engagement(tmp_path, obligations=obligations)
    def_tool = _manage_deferred_tool()
    disp_tool = _record_dispositions_tool()

    # Deferred without DEF-NNN fails.
    bad_disp = json.loads(
        disp_tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "post /api/v1/internal/job",
                        "status": "deferred",
                        "evidence_or_reason": "waiting on initial access",
                    }
                ],
            }
        )
    )
    assert bad_disp["status"] == "refused"
    assert "DEF-NNN" in bad_disp["error"]

    # Pure policy check also enforces DEF-NNN when eng_dir is None.
    assert disposition_entry_errors(
        "post /api/v1/internal/job",
        {"status": "deferred", "evidence_or_reason": "no id"},
    ) == ("post /api/v1/internal/job (deferred without DEF-NNN reference)",)

    # Record DEF-001 and mark coverage cell deferred -> VULN_RESEARCH close passes.
    json.loads(
        def_tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "post /api/v1/internal/job",
                "reason": "Requires foothold on 10.10.10.10",
                "activate_when": {"capability": "initial_access", "target": "10.10.10.10"},
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )
    ok_disp = json.loads(
        disp_tool(
            {
                "eng_dir": str(eng),
                "document": "coverage",
                "entries": [
                    {
                        "key": "get /api/v1/health",
                        "status": "tested",
                        "evidence_or_reason": "evidence/vuln-research/unauth-check.txt HTTP 200",
                    },
                    {
                        "key": "post /api/v1/internal/job",
                        "status": "deferred",
                        "evidence_or_reason": "DEF-001 waiting on initial_access (evidence/vuln-research/unauth-check.txt)",
                    },
                ],
            }
        )
    )
    assert ok_disp["status"] == "ok"
    _validate_phase_exit(eng, "PT-030", "[x]")

    # Once DEF-001 reactivates, keeping coverage cell as 'deferred' blocks close gate.
    (eng / "evidence" / "exploitation" / "foothold.txt").write_text("shell ok\n", encoding="utf-8")
    json.loads(
        def_tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "capability": "initial_access",
                "target": "10.10.10.10",
                "evidence": ["evidence/exploitation/foothold.txt"],
            }
        )
    )
    with pytest.raises(ValueError, match="was reactivated into PT-DEF-001"):
        _validate_phase_exit(eng, "PT-030", "[x]")


def test_explicit_handoff_transition_surfaces_reactivation_and_zero_polling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _init_engagement(tmp_path)
    monkeypatch.setattr(ptt_handlers, "HermesSkillViewAdapter", _ReadySkillAdapter)
    def_tool = _manage_deferred_tool()

    # Check static AST of deferred.py to guarantee zero background polling/sleep/threads.
    deferred_source = Path(deferred.__file__).read_text(encoding="utf-8")
    tree = ast.parse(deferred_source)
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)
        assert not isinstance(node, ast.While), "deferred.py must never use polling loops"
    assert not (imported_modules & {"threading", "asyncio", "sched", "time"})

    json.loads(
        def_tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "post /api/v1/internal/job",
                "reason": "Waiting on initial access",
                "activate_when": {"capability": "initial_access", "target": "10.10.10.10"},
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
                "required_authorization": "exploitation",
            }
        )
    )
    # Read-only status check must not mutate waiting record.
    handlers.handle_status({"eng_dir": str(eng)})
    assert deferred.get_deferred(eng, "DEF-001")["status"] == "waiting"

    # Explicit initial-access-obtained handoff triggers reactivation and surfaces it.
    hyp_resp = json.loads(
        handlers.handle_record_hypothesis(
            {
                "eng_dir": str(eng),
                "title": "Foothold on 10.10.10.10",
                "status": "Validated",
                "phase": "EXPLOITATION",
                "target": "10.10.10.10",
                "runtime_evidence": "evidence/vuln-research/unauth-check.txt",
            }
        )
    )
    assert hyp_resp["status"] == "ok"
    (eng / "evidence" / "exploitation" / "shell.txt").write_text("uid=1000\n", encoding="utf-8")
    handoff_args = {
        "eng_dir": str(eng),
        "id": "PT-091",
        "title": "Verify post-foothold internal service",
        "status": "[~]",
        "skill": "pentest",
        "technique": "post-foothold-enum",
        "hypothesis_id": "H-001",
        "note": "Initial access obtained on 10.10.10.10",
        "parent_task_id": "PT-030",
        "handoff_trigger": "initial-access-obtained",
        "handoff_evidence": "evidence/exploitation/shell.txt",
    }
    prepared = json.loads(handlers.handle_record_ptt(handoff_args))
    assert prepared["status"] == "skill_prepared", prepared
    bound = json.loads(handlers.handle_record_ptt(handoff_args))
    assert bound["status"] == "ok", bound
    assert "deferred_reactivations" in bound
    assert bound["deferred_reactivations"]["newly_reactivated"][0]["id"] == "DEF-001"
    assert bound["deferred_reactivations"]["newly_reactivated"][0]["queued_task_id"] == "PT-DEF-001"


def test_unconfirmed_scope_blocks_non_scope_reactivation(tmp_path: Path) -> None:
    eng = _init_engagement(tmp_path)
    tool = _manage_deferred_tool()

    json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "coverage_key": "get /api/v1/secret-artifact",
                "reason": "Waiting on artifact under evidence/",
                "activate_when": {
                    "capability": "required_artifact_available",
                    "target": "evidence/exploitation/bundle.json",
                },
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )

    # Without bundle.json on disk and without transition evidence, stays waiting.
    res_wait = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "id": "DEF-001",
            }
        )
    )
    assert res_wait["status"] == "ok"
    assert deferred.get_deferred(eng, "DEF-001")["status"] == "waiting"

    # Revoke confirmation in scope.yaml, then create bundle.json -> condition met, blocked by scope.
    scope_path = eng / "scope" / "scope.yaml"
    scope_data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    scope_data["authorisation"]["confirmed"] = False
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    (eng / "evidence" / "exploitation" / "bundle.json").write_text(
        '{"ok": true}\n', encoding="utf-8"
    )

    res_blocked = json.loads(
        tool(
            {
                "eng_dir": str(eng),
                "action": "REACTIVATE",
                "id": "DEF-001",
            }
        )
    )
    assert res_blocked["status"] == "ok"
    assert len(res_blocked["blocked"]) == 1
    assert res_blocked["blocked"][0]["status"] == "blocked"
    assert "confirmed" in res_blocked["blocked"][0]["blocked_reason"]


def _arm_vuln_research_batch(eng: Path) -> None:
    """Arm a pending VULN_RESEARCH batch for the active PT-030 task."""
    command = "curl -sS https://10.10.10.10/api/v1/internal/job"
    executions = eng / "evidence" / "executions"
    executions.mkdir(parents=True, exist_ok=True)
    manifest = executions / "batch-command.json"
    stdout = executions / "batch-command.stdout.txt"
    stdout.write_text("HTTP/1.1 403 Forbidden\n", encoding="utf-8")
    state.atomic_json(
        manifest,
        {
            "command": command,
            "phase": "VULN_RESEARCH",
            "completed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "exit_code": 0,
            "evidence_paths": {
                "manifest": manifest.relative_to(eng).as_posix(),
                "stdout": stdout.relative_to(eng).as_posix(),
            },
        },
    )
    history.append_history(eng, command, "VULN_RESEARCH", 0, manifest.relative_to(eng).as_posix())
    record_started_command(eng, command, phase="VULN_RESEARCH", task_id="PT-030")


def test_vuln_research_validated_review_reactivates_initial_access(tmp_path: Path) -> None:
    """A VULN_RESEARCH review marked 'validated' fires initial_access reactivation.

    Non-destructive paired-control PoCs may execute under VULN_RESEARCH, so a
    validated VULN_RESEARCH review is an initial-access-obtained signal for
    waiting deferred items — not only an EXPLOITATION review.
    """
    eng = _init_engagement(tmp_path)
    def_tool = _manage_deferred_tool()

    rec = json.loads(
        def_tool(
            {
                "eng_dir": str(eng),
                "action": "RECORD",
                "task_id": "PT-030",
                "coverage_key": "post /api/v1/internal/job",
                "reason": "Requires initial access on 10.10.10.10 before probing internal job handler",
                "activate_when": {"capability": "initial_access", "target": "10.10.10.10"},
                "evidence": ["evidence/vuln-research/unauth-check.txt"],
            }
        )
    )
    assert rec["status"] == "ok"
    assert rec["record"]["status"] == "waiting"

    _arm_vuln_research_batch(eng)
    reviewed = json.loads(
        handlers.handle_review_batch(
            {
                "eng_dir": str(eng),
                "id": "PT-030",
                "status": "[~]",
                "note": "Paired-control validation of unauth access path completed",
                "outcome": "validated",
                "evidence_paths": ["evidence/vuln-research/unauth-check.txt"],
                "next_action": "record the validated finding",
            }
        )
    )
    assert reviewed["status"] == "ok", reviewed
    assert "deferred_reactivations" in reviewed
    reactivated = reviewed["deferred_reactivations"]["newly_reactivated"]
    assert [item["id"] for item in reactivated] == ["DEF-001"]
    assert reactivated[0]["queued_task_id"] == "PT-DEF-001"
    assert deferred.get_deferred(eng, "DEF-001")["status"] == "reactivated"
