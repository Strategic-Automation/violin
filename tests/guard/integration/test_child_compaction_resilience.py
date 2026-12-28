"""Integration tests for compaction-proof child bindings and immutable lane lineage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import bootstrap, runtime, sessions, state
from plugins.violin_guard.core.engagement.phases import Phase
from plugins.violin_guard.core.skills import skill_receipts
from plugins.violin_guard.gates.hypothesis_gate import check_skill_binding


def _seed_ptt(eng: Path, *, phase: str = "TESTING", task_id: str = "PT-102") -> None:
    (eng / "state" / "ptt.md").write_text(
        f"## Phase: {phase}\n\n"
        "| ID | Status | Task | Skill | Notes |\n"
        "|---|---|---|---|---|\n"
        f"| {task_id} | [~] | Test endpoint | pentest | active |\n",
        encoding="utf-8",
    )


def _deliver_and_bind(
    eng: Path,
    *,
    session_id: str,
    task_id: str,
    skill: str = "pentest",
    phase: str = "TESTING",
    vulnerability_class: str | None = None,
    candidate_source: str | None = None,
    hypothesis_id: str | None = None,
    content: str = "# skill content",
) -> str:
    reservation = skill_receipts.prepare_delivery(
        eng,
        session_id=session_id,
        skill=skill,
        content_digest=skill_receipts.skill_content_digest(content),
        phase=phase,
        vulnerability_class=vulnerability_class,
        candidate_source=candidate_source,
    )
    assert reservation.owner
    done = skill_receipts.complete_delivery(
        eng,
        reservation,
        skill_receipts.SkillViewResult(True, content=content),
        delivered_turn_id="turn-1",
    )
    assert done.status == "delivered"
    skill_receipts.bind_task(
        eng,
        task_id=task_id,
        delivery_id=done.id,
        hypothesis_id=hypothesis_id,
        technique="testing",
    )
    return done.id


@pytest.fixture
def seeded_eng_with_delivered_skill(tmp_path: Path) -> tuple[Path, str, str]:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    parent_sid = "parent-1"
    task_id = "PT-102"
    state.record_session_id(eng, parent_sid)
    _seed_ptt(eng, phase="TESTING", task_id=task_id)
    _deliver_and_bind(eng, session_id=parent_sid, task_id=task_id, skill="pentest", phase="TESTING")
    return eng, parent_sid, task_id


def test_sessions_lane_fields_immutable_once_set(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    sessions.register_child_session(
        eng, parent_session_id="p1", child_session_id="c1", lane_id="lane-1", lane_phase="TESTING"
    )
    assert sessions.lane_phase_for_session(eng, "c1") == "TESTING"
    with pytest.raises(ValueError, match="immutable"):
        sessions.register_child_session(
            eng, parent_session_id="p1", child_session_id="c1", lane_id="lane-2", lane_phase="RECON"
        )


def test_sessions_reject_mutating_each_immutable_field_and_allow_idempotent_update(
    tmp_path: Path,
) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    assert sessions.lane_phase_for_session(eng, "missing") == ""

    sessions.register_child_session(
        eng,
        parent_session_id="p1",
        child_session_id="c1",
        role="worker",
    )
    assert sessions.lane_phase_for_session(eng, "c1") == ""

    # Setting previously unset lane_id and lane_phase is allowed once.
    updated = sessions.register_child_session(
        eng,
        parent_session_id="p1",
        child_session_id="c1",
        lane_id="lane-1",
        lane_phase="TESTING",
        role="specialist",
    )
    assert updated["lane_id"] == "lane-1"
    assert updated["lane_phase"] == "TESTING"
    assert updated["role"] == "specialist"

    # Idempotent re-register with identical immutable values succeeds.
    same = sessions.register_child_session(
        eng,
        parent_session_id="p1",
        child_session_id="c1",
        lane_id="lane-1",
        lane_phase="TESTING",
        role="leaf",
    )
    assert same["role"] == "leaf"

    with pytest.raises(ValueError, match=r"parent_session_id.*immutable"):
        sessions.register_child_session(
            eng,
            parent_session_id="p2",
            child_session_id="c1",
            lane_id="lane-1",
            lane_phase="TESTING",
        )
    with pytest.raises(ValueError, match=r"lane_id.*immutable"):
        sessions.register_child_session(
            eng,
            parent_session_id="p1",
            child_session_id="c1",
            lane_id="lane-other",
        )
    with pytest.raises(ValueError, match=r"lane_phase.*immutable"):
        sessions.register_child_session(
            eng,
            parent_session_id="p1",
            child_session_id="c1",
            lane_phase="RECON",
        )


def test_parent_compaction_does_not_invalidate_pinned_child_snapshot(
    seeded_eng_with_delivered_skill: tuple[Path, str, str],
) -> None:
    eng, parent_sid, task_id = seeded_eng_with_delivered_skill
    hooks._record_session_engagement(parent_sid, str(eng))
    hooks._subagent_start_hook(
        parent_session_id=parent_sid, child_session_id="child-1", lane_id="lane-1", eng_dir=str(eng)
    )
    assert sessions.lane_phase_for_session(eng, "child-1") == "TESTING"
    assert state.resolve_session_id(eng) == parent_sid

    skill_receipts.advance_context_generation(eng, parent_sid)
    parent_binding, parent_err = skill_receipts.binding_readiness(
        eng, task_id=task_id, session_id=parent_sid
    )
    assert parent_binding is None and "stale" in (parent_err or "")

    child_binding, child_err = skill_receipts.binding_readiness(
        eng, task_id=task_id, session_id="child-1"
    )
    assert child_err is None and child_binding is not None
    assert child_binding["session_id"] == "child-1"
    assert not check_skill_binding(eng, task_id, "child-1", Phase.TESTING).errors

    # Child's own compaction invalidates the child's pinned snapshot.
    skill_receipts.advance_context_generation(eng, "child-1")
    after_child_compact, after_err = skill_receipts.binding_readiness(
        eng, task_id=task_id, session_id="child-1"
    )
    assert after_child_compact is None and "stale" in (after_err or "")


def test_pin_child_binding_snapshot_guards_missing_stale_and_existing(
    seeded_eng_with_delivered_skill: tuple[Path, str, str],
) -> None:
    eng, parent_sid, task_id = seeded_eng_with_delivered_skill
    assert (
        skill_receipts.pin_child_binding_snapshot(
            eng, parent_session_id=parent_sid, child_session_id="child-x", task_id="PT-MISSING"
        )
        is None
    )

    pinned = skill_receipts.pin_child_binding_snapshot(
        eng, parent_session_id=parent_sid, child_session_id="child-x", task_id=task_id
    )
    assert pinned is not None
    assert pinned["session_id"] == "child-x"
    assert pinned["context_generation"] == 0

    raw = json.loads((eng / "state" / "skills.json").read_text(encoding="utf-8"))
    assert raw["contexts"]["child-x"]["generation"] == 0
    assert raw["contexts"]["child-x"]["parent_session_id"] == parent_sid
    assert raw["bindings"][f"{task_id}::child-x"]["session_id"] == "child-x"
    assert raw["context"]["session_id"] == parent_sid

    # Stale parent binding cannot be pinned for a new child.
    skill_receipts.advance_context_generation(eng, parent_sid)
    assert (
        skill_receipts.pin_child_binding_snapshot(
            eng, parent_session_id=parent_sid, child_session_id="child-late", task_id=task_id
        )
        is None
    )


def test_check_skill_binding_validates_policy_fail_closed(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    _deliver_and_bind(
        eng,
        session_id="s1",
        task_id="PT-10",
        skill="fp-check",
        phase="REPORTING",
    )
    # fp-check is only valid in REPORTING, not TESTING.
    mismatch = check_skill_binding(eng, "PT-10", "s1", Phase.TESTING)
    assert mismatch.errors and any("policy mismatch" in err for err in mismatch.errors)
    assert not check_skill_binding(eng, "PT-10", "s1", Phase.REPORTING).errors

    # Specialist binding with recorded vulnerability_class remains valid.
    _deliver_and_bind(
        eng,
        session_id="s1",
        task_id="PT-11",
        skill="web-app",
        phase="TESTING",
        vulnerability_class="sqli",
        content="# web-app",
    )
    assert not check_skill_binding(eng, "PT-11", "s1", Phase.TESTING).errors

    # Tampering binding skill to an unpermitted skill fails closed.
    skills_path = eng / "state" / "skills.json"
    data = json.loads(skills_path.read_text(encoding="utf-8"))
    data["bindings"]["PT-10"]["skill"] = "not-a-real-skill"
    skills_path.write_text(json.dumps(data), encoding="utf-8")
    unknown = check_skill_binding(eng, "PT-10", "s1", Phase.REPORTING)
    assert unknown.errors and any("unknown or unapproved skill" in err for err in unknown.errors)


def test_check_skill_binding_rejects_binding_mismatch_with_hypothesis_vuln_class(
    tmp_path: Path,
) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    (eng / "hypotheses.md").write_text(
        "# Hypotheses\n\n## Active Theories\n\n"
        "### H-001: SQL injection in search\n"
        "- Status: Candidate\n"
        "- Target: example.test\n"
        "- Phase: TESTING\n"
        "- Vuln Class: sqli\n"
        "- Candidate Source: input\n"
        "- Updated: 2026-12-27T00:00:00+00:00\n",
        encoding="utf-8",
    )
    _deliver_and_bind(
        eng,
        session_id="s1",
        task_id="PT-20",
        skill="pentest",
        phase="TESTING",
        hypothesis_id="H-001",
    )
    res = check_skill_binding(eng, "PT-20", "s1", Phase.TESTING)
    assert res.errors and any("web-app" in err for err in res.errors)


def test_subagent_start_resolves_default_unowned_task_not_first_active(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="example.test") == 0
    state.record_session_id(eng, "parent-1")
    (eng / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Skill | Notes |\n"
        "|---|---|---|---|---|\n"
        "| PT-101 | [~] | Owned recon lane | pentest | active |\n\n"
        "## Phase: TESTING\n\n"
        "| ID | Status | Task | Skill | Notes |\n"
        "|---|---|---|---|---|\n"
        "| PT-102 | [~] | Default testing task | pentest | active |\n",
        encoding="utf-8",
    )
    runtime.register_lane(eng, lane_id="lane-a", session_id="child-a", task_id="PT-101")
    _deliver_and_bind(
        eng, session_id="parent-1", task_id="PT-102", skill="pentest", phase="TESTING"
    )
    hooks._record_session_engagement("parent-1", str(eng))
    hooks._subagent_start_hook(
        parent_session_id="parent-1",
        child_session_id="child-b",
        lane_id="lane-b",
        eng_dir=str(eng),
    )
    assert sessions.lane_phase_for_session(eng, "child-b") == "TESTING"
    lane_b = runtime.get_lane(eng, "lane-b")
    assert lane_b is not None and lane_b["task_id"] == "PT-102"
    assert state.resolve_session_id(eng) == "parent-1"
    child_binding, child_err = skill_receipts.binding_readiness(
        eng, task_id="PT-102", session_id="child-b"
    )
    assert child_err is None and child_binding is not None
    assert child_binding["session_id"] == "child-b"


def test_child_write_remains_pinned_to_immutable_lane_phase_after_ptt_move(
    seeded_eng_with_delivered_skill: tuple[Path, str, str],
) -> None:
    eng, parent_sid, task_id = seeded_eng_with_delivered_skill
    hooks._record_session_engagement(parent_sid, str(eng))
    hooks._subagent_start_hook(
        parent_session_id=parent_sid,
        child_session_id="child-pin",
        lane_id="lane-a",
        eng_dir=str(eng),
    )
    assert sessions.lane_phase_for_session(eng, "child-pin") == "TESTING"

    # Move the parent PTT task to POST_EXPLOITATION after child spawn.
    _seed_ptt(eng, phase="POST_EXPLOITATION", task_id=task_id)

    # Child write under original pinned TESTING lane dir remains allowed.
    allowed = hooks._pre_tool_call_hook(
        "write_file",
        {
            "path": str(eng / "evidence" / "testing" / "lane-a" / "note.txt"),
            "content": "ok",
        },
        session_id="child-pin",
    )
    assert allowed is None

    # Child write under the moved POST_EXPLOITATION lane dir is blocked.
    blocked = hooks._pre_tool_call_hook(
        "write_file",
        {
            "path": str(eng / "evidence" / "post-exploitation" / "lane-a" / "note.txt"),
            "content": "nope",
        },
        session_id="child-pin",
    )
    assert blocked is not None and blocked["action"] == "block"
    assert "evidence/testing/lane-a/" in blocked["message"]
