"""Tests for unified lane task resolution, child-safe review_batch, multi-lane continuity, and retry readers."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import (
    bootstrap,
    continuity,
    ptt,
    sessions,
    state,
    storage,
)
from plugins.violin_guard.core.evidence import history
from plugins.violin_guard.core.skills import skill_policy, skill_receipt_store, skill_receipts
from plugins.violin_guard.gates import command
from plugins.violin_guard.handlers import ptt_handlers, ptt_review, target_handlers
from plugins.violin_guard.handlers.ptt_review import handle_review_batch


@pytest.fixture
def seeded_child_lane_pending_batch(tmp_path: Path):
    """Seed an engagement with parent + active child lane holding a pending batch and skill binding."""
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id="parent-s1") == 0
    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n## Phase: TESTING\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-1 | [~] | Auth lane | parent |\n"
        "| PT-2 | [~] | Cart lane | child |\n",
        encoding="utf-8",
    )
    parent_sid = "parent-s1"
    child_sid = "child-s1"
    lane_id = "lane-cart"
    task_id = "PT-2"

    sessions.register_child_session(
        eng,
        parent_session_id=parent_sid,
        child_session_id=child_sid,
        lane_id=lane_id,
        role="worker",
    )
    state.register_lane(eng, lane_id=lane_id, session_id=child_sid, task_id=task_id, role="worker")
    state.register_lane(
        eng, lane_id="lane-auth", session_id="other-s1", task_id="PT-1", role="worker"
    )

    skill_name = skill_policy.resolve_skill_route("TESTING").selected or "pentest"
    content = "testing skill content"
    digest = skill_receipts.skill_content_digest(content)
    reservation = skill_receipts.prepare_delivery(
        eng,
        session_id=child_sid,
        skill=skill_name,
        content_digest=digest,
        phase="TESTING",
    )
    skill_receipts.complete_delivery(
        eng,
        reservation,
        skill_receipts.SkillViewResult(ready=True, content=content),
    )
    skill_receipts.bind_task(
        eng,
        task_id=task_id,
        delivery_id=reservation.id,
        hypothesis_id="H-001",
        technique="cart-probe",
    )

    cmd = "curl -isS https://10.10.10.10/cart"
    state.commit_execution_start(eng, cmd, "TESTING", task_id, "exec-child-1", lane_id=lane_id)
    history.append_history(
        eng, cmd, "TESTING", 0, "evidence/executions/exec-child-1.json", execution_id="exec-child-1"
    )
    # Also seed a pending batch on the default lane so we verify child review leaves it intact.
    state.commit_execution_start(
        eng, "curl -isS https://10.10.10.10/auth", "TESTING", "PT-1", "exec-parent-1"
    )
    return eng, child_sid, lane_id, task_id


def test_resolve_lane_task_and_multilane_checkpoint(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-1 | [~] | Auth lane | note |\n| PT-2 | [~] | Cart lane | note |\n",
        encoding="utf-8",
    )
    state.register_lane(eng, lane_id="lane-a", session_id="s-a", task_id="PT-1")
    state.register_lane(eng, lane_id="lane-b", session_id="s-b", task_id="PT-2")
    assert ptt.resolve_lane_task(eng, "lane-a").id == "PT-1"
    assert ptt.resolve_lane_task(eng, "lane-b").id == "PT-2"
    # Default lane has no unowned task when all [~] rows are lane-owned.
    assert ptt.resolve_lane_task(eng, "default") is None
    # Unknown lane fails closed without stealing another lane's task.
    assert ptt.resolve_lane_task(eng, "lane-unknown") is None

    res = continuity.record_checkpoint(eng, summary="Parallel testing", next_action="Review lanes")
    assert res["engagement_state"] == "active" and len(res["active_lanes"]) == 2
    persisted = json.loads((eng / "state" / "checkpoint.json").read_text(encoding="utf-8"))
    assert persisted["version"] == 2
    assert len(persisted["active_lanes"]) == 2
    assert {entry["lane_id"] for entry in persisted["active_lanes"]} == {"lane-a", "lane-b"}


def test_resolve_lane_task_default_picks_unowned_or_sole_active(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-1 | [~] | Sole task | note |\n",
        encoding="utf-8",
    )
    state.register_lane(eng, lane_id="lane-a", session_id="s-a", task_id="PT-1")
    assert ptt.resolve_lane_task(eng, "default").id == "PT-1"

    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-0 | [~] | Orchestrator task | note |\n"
        "| PT-1 | [~] | Lane A task | note |\n",
        encoding="utf-8",
    )
    assert ptt.resolve_lane_task(eng, "default").id == "PT-0"
    assert ptt.resolve_lane_task(eng, "lane-a").id == "PT-1"


@pytest.mark.parametrize("forbidden_status", ["[x]", "[!]", "[-]"])
def test_child_review_batch_clears_lane_sync_without_mutating_parent_ptt(
    seeded_child_lane_pending_batch, forbidden_status: str
) -> None:
    eng, child_sid, lane_id, task_id = seeded_child_lane_pending_batch
    ptt_before = (eng / "state" / "ptt.md").read_bytes()
    # Child cannot close/block the shared parent PTT task
    bad = json.loads(
        handle_review_batch(
            {"eng_dir": str(eng), "id": task_id, "status": forbidden_status, "note": "done"},
            session_id=child_sid,
        )
    )
    assert bad["status"] == "refused"
    assert "delegated child lanes cannot close or block the parent PTT task" in bad["error"]
    assert state.has_pending_sync(eng, lane_id=lane_id)
    assert (eng / "state" / "ptt.md").read_bytes() == ptt_before

    # Child with status='[~]' refreshes its own lane sync credit without modifying ptt.md
    ok = json.loads(
        handle_review_batch(
            {"eng_dir": str(eng), "id": task_id, "status": "[~]", "note": "batch reviewed"},
            session_id=child_sid,
        )
    )
    assert ok["status"] == "ok", ok
    assert not state.has_pending_sync(eng, lane_id=lane_id)
    # Default lane's pending batch remains intact.
    assert state.has_pending_sync(eng)
    assert (eng / "state" / "ptt.md").read_bytes() == ptt_before


def test_skills_store_transient_oserror_fails_closed_without_wiping(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    skills_path = eng / "state" / "skills.json"
    skills_path.parent.mkdir(parents=True)
    original = (
        '{"schema_version": 4, "context": {"session_id": "s1", "generation": 1}, '
        '"contexts": {}, "deliveries": {}, "bindings": {}, "view_reservations": {}}'
    )
    skills_path.write_text(original, encoding="utf-8")
    with (
        patch.object(Path, "read_text", side_effect=PermissionError("locked")),
        patch("plugins.violin_guard.core.engagement.storage.time.sleep"),
        pytest.raises(PermissionError),
    ):
        skill_receipt_store._load(skills_path)
    assert skills_path.read_text(encoding="utf-8") == original

    # Transient single PermissionError retries and succeeds without wiping state.
    real_read_text = Path.read_text
    calls = 0

    def once_locked(self: Path, *args, **kwargs) -> str:
        nonlocal calls
        if self == skills_path and calls == 0:
            calls += 1
            raise PermissionError("transient lock")
        return real_read_text(self, *args, **kwargs)

    with (
        patch.object(Path, "read_text", once_locked),
        patch("plugins.violin_guard.core.engagement.storage.time.sleep"),
    ):
        loaded, recovered = skill_receipt_store._load(skills_path)
    assert recovered is False
    assert loaded["context"]["session_id"] == "s1"


def test_read_text_retry_succeeds_after_transient_permission_errors(tmp_path: Path) -> None:
    target = tmp_path / "doc.txt"
    target.write_text("hello utf-8", encoding="utf-8")
    real_read_text = Path.read_text
    calls = 0

    def flaky_read_text(self: Path, *args, **kwargs) -> str:
        nonlocal calls
        if self == target and calls < 2:
            calls += 1
            raise PermissionError("sharing violation")
        calls += 1
        return real_read_text(self, *args, **kwargs)

    with (
        patch.object(Path, "read_text", flaky_read_text),
        patch("plugins.violin_guard.core.engagement.storage.time.sleep") as sleep_mock,
    ):
        assert storage.read_text_retry(target) == "hello utf-8"
    assert calls == 3
    assert [c.args[0] for c in sleep_mock.call_args_list] == [0.02, 0.04]


def test_sessions_store_retries_transient_permission_error_and_reraises_persistent(
    tmp_path: Path,
) -> None:
    eng = tmp_path / "eng"
    sessions.register_child_session(
        eng, parent_session_id="p1", child_session_id="c1", lane_id="lane-1"
    )
    sessions_path = eng / "state" / "sessions.json"
    real_read_text = Path.read_text
    calls = 0

    def once_locked(self: Path, *args, **kwargs) -> str:
        nonlocal calls
        if self == sessions_path and calls == 0:
            calls += 1
            raise PermissionError("locked")
        return real_read_text(self, *args, **kwargs)

    with (
        patch.object(Path, "read_text", once_locked),
        patch("plugins.violin_guard.core.engagement.storage.time.sleep"),
    ):
        assert sessions.lane_for_session(eng, "c1") == "lane-1"

    with (
        patch.object(Path, "read_text", side_effect=PermissionError("stuck")),
        patch("plugins.violin_guard.core.engagement.storage.time.sleep"),
        pytest.raises(PermissionError),
    ):
        sessions.load_sessions(eng)


def test_continuity_rejects_v1_checkpoint(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    ckpt_path = eng / "state" / "checkpoint.json"
    v1 = json.dumps({"version": 1, "engagement_id": "old-1"})
    ckpt_path.write_text(v1, encoding="utf-8")
    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n## Phase: RECON\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-1 | [~] | Recon | note |\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="expected version 2"):
        continuity.record_checkpoint(eng, summary="update", next_action="continue")
    assert ckpt_path.read_text(encoding="utf-8") == v1


def test_command_gate_allows_lane_owned_parallel_active_tasks(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id="parent-s1") == 0
    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-1 | [~] | Auth lane | a |\n| PT-2 | [~] | Cart lane | b |\n",
        encoding="utf-8",
    )
    sessions.register_child_session(
        eng, parent_session_id="parent-s1", child_session_id="child-a", lane_id="lane-a"
    )
    state.register_lane(eng, lane_id="lane-a", session_id="child-a", task_id="PT-1")
    state.register_lane(eng, lane_id="lane-b", session_id="child-b", task_id="PT-2")
    res = command.check_command(
        command.CheckCommandArgs(
            command="curl -isS https://10.10.10.10/auth",
            phase="TESTING",
            eng_dir=str(eng),
            trusted_session_id="child-a",
            lane_id="lane-a",
        )
    )
    assert not any("multiple active" in err.lower() for err in res.errors)
    assert any("active PTT task: PT-1" in info for info in res.infos)


def test_unowned_default_task_allowed_for_child_and_preferred_in_checkpoint(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id="parent-s1") == 0
    # Place child lane task PT-1 ABOVE unowned default task PT-0 to catch file-order bugs.
    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n"
        "## Phase: TESTING\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-1 | [~] | Child cart lane | lane-a |\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-0 | [~] | Orchestrator recon | default |\n",
        encoding="utf-8",
    )
    sessions.register_child_session(
        eng, parent_session_id="parent-s1", child_session_id="child-a", lane_id="lane-a"
    )
    state.register_lane(eng, lane_id="lane-a", session_id="child-a", task_id="PT-1")

    # 1. check_command for child lane accepts PT-0 (default) alongside PT-1 (lane-a).
    cmd_res = command.check_command(
        command.CheckCommandArgs(
            command="curl -isS https://10.10.10.10/cart",
            phase="TESTING",
            eng_dir=str(eng),
            trusted_session_id="child-a",
            lane_id="lane-a",
        )
    )
    assert not any("not owned" in err.lower() for err in cmd_res.errors)
    assert any("active PTT task: PT-1" in info for info in cmd_res.infos)

    # 2. handle_status for child lane accepts PT-0 and resolves current_task to PT-1.
    child_status = json.loads(
        target_handlers.handle_status({"eng_dir": str(eng)}, session_id="child-a")
    )
    assert child_status["current_task"] == "PT-1"
    assert not any(b.get("code") == "ptt" for b in child_status["blockers"])

    # 3. handle_status for default lane resolves current_task to PT-0.
    parent_status = json.loads(
        target_handlers.handle_status({"eng_dir": str(eng)}, session_id="parent-s1")
    )
    assert parent_status["current_task"] == "PT-0"
    assert not any(b.get("code") == "ptt" for b in parent_status["blockers"])

    # 4. record_checkpoint succeeds and prefers default lane task PT-0 over earlier row PT-1.
    ckpt_res = continuity.record_checkpoint(
        eng, summary="Parallel run with default task", next_action="Continue"
    )
    assert ckpt_res["engagement_state"] == "active"
    assert ckpt_res["active_task_id"] == "PT-0"
    assert ckpt_res["phase_current"] == "RECON"

    # 5. A second unowned [~] task still fails closed in command, status, and checkpoint.
    (eng / "state" / "ptt.md").write_text(
        (eng / "state" / "ptt.md").read_text(encoding="utf-8")
        + "| PT-9 | [~] | Stray unowned | bad |\n",
        encoding="utf-8",
    )
    bad_cmd = command.check_command(
        command.CheckCommandArgs(
            command="curl -isS https://10.10.10.10/cart",
            phase="TESTING",
            eng_dir=str(eng),
            trusted_session_id="child-a",
            lane_id="lane-a",
        )
    )
    assert any("not owned" in err.lower() for err in bad_cmd.errors)
    with pytest.raises(ValueError, match="unowned active PTT task"):
        continuity.record_checkpoint(eng, summary="Should fail", next_action="Fix PTT")


def test_child_review_batch_succeeds_alongside_unowned_default_task(
    seeded_child_lane_pending_batch,
) -> None:
    eng, child_sid, lane_id, task_id = seeded_child_lane_pending_batch
    # Replace lane-auth ownership so PT-1 becomes the sole unowned default [~] task
    # while PT-2 remains owned by lane-cart.
    runtime_path = eng / "state" / "runtime.json"
    runtime_data = json.loads(runtime_path.read_text(encoding="utf-8"))
    runtime_data["lanes"].pop("lane-auth", None)
    runtime_path.write_text(json.dumps(runtime_data), encoding="utf-8")

    ok = json.loads(
        handle_review_batch(
            {"eng_dir": str(eng), "id": task_id, "status": "[~]", "note": "batch reviewed"},
            session_id=child_sid,
        )
    )
    assert ok["status"] == "ok", ok
    assert not state.has_pending_sync(eng, lane_id=lane_id)
    assert state.has_pending_sync(eng)


def test_record_binding_turn_never_clobbers_other_session_binding(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id="parent-s1") == 0
    skill_name = skill_policy.resolve_skill_route("TESTING").selected or "pentest"
    content = "binding skill content"
    digest = skill_receipts.skill_content_digest(content)
    res = skill_receipts.prepare_delivery(
        eng, session_id="parent-s1", skill=skill_name, content_digest=digest, phase="TESTING"
    )
    skill_receipts.complete_delivery(
        eng, res, skill_receipts.SkillViewResult(ready=True, content=content)
    )
    skill_receipts.bind_task(eng, task_id="PT-1", delivery_id=res.id, technique="parent-tech")
    sessions.register_child_session(
        eng, parent_session_id="parent-s1", child_session_id="unpinned-child", lane_id="lane-x"
    )

    for bad_sid in (None, "", "   ", "unpinned-child", "unrelated-session"):
        skill_receipts.record_binding_turn(
            eng,
            task_id="PT-1",
            turn_id="turn-child",
            api_request_id="req-child",
            session_id=bad_sid,
        )
    parent_binding = skill_receipts.get_binding(eng, "PT-1", session_id="parent-s1")
    assert parent_binding is not None
    assert "bound_turn_id" not in parent_binding
    assert "bound_api_request_id" not in parent_binding

    # Owning session DOES update its own binding.
    skill_receipts.record_binding_turn(
        eng,
        task_id="PT-1",
        turn_id="turn-parent",
        api_request_id="req-parent",
        session_id="parent-s1",
    )
    updated = skill_receipts.get_binding(eng, "PT-1", session_id="parent-s1")
    assert updated["bound_turn_id"] == "turn-parent"
    assert updated["bound_api_request_id"] == "req-parent"


def test_child_review_batch_default_lane_and_fp_check_refused_before_mutation(
    seeded_child_lane_pending_batch, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, child_sid, _lane_id, task_id = seeded_child_lane_pending_batch
    skills_path = eng / "state" / "skills.json"
    skills_before = skills_path.read_bytes()

    # 1. Child with status='[x]' and skill='fp-check' is refused BEFORE reserving any skill view.
    reserve_called = False

    def fail_if_called(*_a, **_kw):
        nonlocal reserve_called
        reserve_called = True
        raise AssertionError("skill reservation must not run before child status refusal")

    monkeypatch.setattr(ptt_review, "_handle_review_batch_skill_reservation", fail_if_called)
    refused = json.loads(
        handle_review_batch(
            {
                "eng_dir": str(eng),
                "id": task_id,
                "status": "[x]",
                "skill": "fp-check",
                "note": "attempt close",
            },
            session_id=child_sid,
        )
    )
    assert refused["status"] == "refused"
    assert reserve_called is False
    assert skills_path.read_bytes() == skills_before

    # 2. Child on status='[~]' passes session_id=trusted_session into skill reservation.
    seen_session_ids: list[str | None] = []

    def capture_reservation(
        engagement, pending, args, skill, *, session_id=None, delivered_skill_out=None
    ):
        seen_session_ids.append(session_id)
        return args, None

    monkeypatch.setattr(ptt_review, "_handle_review_batch_skill_reservation", capture_reservation)
    ok = json.loads(
        handle_review_batch(
            {
                "eng_dir": str(eng),
                "id": task_id,
                "status": "[~]",
                "skill": "fp-check",
                "note": "child fp check",
            },
            session_id=child_sid,
        )
    )
    assert ok["status"] == "ok", ok
    assert seen_session_ids == [child_sid]

    # 3. Child with lane_id='default' is refused fail-closed in handle_review_batch.
    sessions.register_child_session(eng, parent_session_id="parent-s1", child_session_id="c-def-rb")
    def_refused = json.loads(
        handle_review_batch(
            {"eng_dir": str(eng), "id": task_id, "status": "[~]", "note": "bad lane"},
            session_id="c-def-rb",
        )
    )
    assert def_refused["status"] == "refused"
    assert "default" in def_refused["error"]


def test_handle_status_scopes_pending_credit_binding_and_missing_lane(
    seeded_child_lane_pending_batch,
) -> None:
    eng, child_sid, lane_id, _task_id = seeded_child_lane_pending_batch
    # Complete one extra execution on parent default lane so credit & pending differ from child.
    state.commit_execution_start(
        eng, "curl -isS https://10.10.10.10/p2", "TESTING", "PT-1", "exec-parent-2"
    )
    child_status = json.loads(
        target_handlers.handle_status({"eng_dir": str(eng)}, session_id=child_sid)
    )
    parent_status = json.loads(
        target_handlers.handle_status({"eng_dir": str(eng)}, session_id="parent-s1")
    )
    # Child sees its own single-command pending batch and TESTING credit (14), not parent's (13).
    assert len(child_status["pending_batch"]["commands"]) == 1
    assert len(parent_status["pending_batch"]["commands"]) == 2
    assert child_status["sync_credit_remaining"] == 14
    assert parent_status["sync_credit_remaining"] == 13
    assert child_status["lane"]["lane_id"] == lane_id
    assert child_status["lane"]["sync_credit_remaining"] == 14
    # Child evaluates binding readiness against its own session, not parent's session.
    assert child_status["skill"]["session_id"] == child_sid
    assert child_status["skill"]["binding_ready"] is True

    # Missing non-default lane in _build_lane_summary never falls back to default parent state.
    summary = target_handlers._build_lane_summary(
        eng,
        {"eng_dir": str(eng)},
        {"lane_id": "lane-missing"},
        active=None,
        pending={"ptt_task_id": "PT-1"},
        credit=13,
        current_phase="TESTING",
    )
    assert summary["lane_id"] == "lane-missing"
    assert summary["status"] == "unknown"
    assert summary["task_id"] is None
    assert summary["pending"] is False
    assert summary["sync_credit_remaining"] == 0


def test_start_ptt_task_payload_refuses_superseding_child_owned_task(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    ptt_path = eng / "state" / "ptt.md"
    ptt_path.write_text(
        "# PTT\n\n## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-1 | [~] | Child task | owned |\n"
        "| PT-2 | [ ] | Next task | queued |\n",
        encoding="utf-8",
    )
    state.register_lane(eng, lane_id="lane-child", session_id="c1", task_id="PT-1")
    tasks = ptt.parse_ptt(ptt_path)
    with pytest.raises(ValueError, match="active child lane"):
        ptt_handlers._start_ptt_task_payload(
            ptt_path,
            tasks,
            "PT-2",
            "[~]",
            "try supersede",
            eng_dir=eng,
            phase_exit_validated=True,
        )


def test_lane_lifecycle_finalize_stop_and_hijack_refusal(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    hooks._record_session_engagement("parent-life", str(eng))
    hooks._subagent_start_hook(
        parent_session_id="parent-life",
        child_session_id="child-life-1",
        lane_id="lane-life-1",
    )
    # Active lane cannot be reassigned to a different session_id.
    with pytest.raises(ValueError, match="already owned by session"):
        state.register_lane(eng, lane_id="lane-life-1", session_id="hijacker-s2")

    # _on_session_finalize_hook marks both session AND runtime.json lane stopped.
    hooks._on_session_finalize_hook(session_id="child-life-1", eng_dir=str(eng))
    assert sessions.get_session(eng, "child-life-1")["status"] == "stopped"
    assert state.get_lane(eng, "lane-life-1")["status"] == "stopped"

    # _subagent_stop_hook also marks both session AND runtime.json lane stopped.
    hooks._subagent_start_hook(
        parent_session_id="parent-life",
        child_session_id="child-life-2",
        lane_id="lane-life-2",
    )
    hooks._subagent_stop_hook(
        parent_session_id="parent-life",
        child_session_id="child-life-2",
        eng_dir=str(eng),
    )
    assert sessions.get_session(eng, "child-life-2")["status"] == "stopped"
    assert state.get_lane(eng, "lane-life-2")["status"] == "stopped"


def test_command_gate_errors_when_lane_has_no_resolvable_active_task(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id="parent-s1") == 0
    (eng / "state" / "ptt.md").write_text(
        "# PTT\n\n## Phase: TESTING\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-1 | [~] | Child lane task | lane-a |\n",
        encoding="utf-8",
    )
    sessions.register_child_session(
        eng, parent_session_id="parent-s1", child_session_id="child-unowned", lane_id="lane-b"
    )
    state.register_lane(eng, lane_id="lane-a", session_id="child-a", task_id="PT-1")
    res = command.check_command(
        command.CheckCommandArgs(
            command="curl -isS https://10.10.10.10/x",
            phase="TESTING",
            eng_dir=str(eng),
            trusted_session_id="child-unowned",
            lane_id="lane-b",
            account_sync=True,
        )
    )
    assert any("no active ptt task could be resolved for lane" in e.lower() for e in res.errors)
