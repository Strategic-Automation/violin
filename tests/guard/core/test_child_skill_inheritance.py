"""Regression tests: verified delegated children inherit parent skill bindings safely."""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard.core.engagement import sessions
from plugins.violin_guard.core.engagement.ptt import Phase
from plugins.violin_guard.core.skills import skill_receipts
from plugins.violin_guard.core.skills.skill_receipts import (
    SkillViewResult,
    skill_content_digest,
)
from plugins.violin_guard.gates.hypothesis_gate import check_skill_binding


def _deliver_and_bind(
    eng: Path,
    *,
    session_id: str,
    skill: str,
    content: str,
    task_id: str,
    phase: str = "recon",
    vulnerability_class: str | None = None,
) -> str:
    res = skill_receipts.prepare_delivery(
        eng,
        session_id=session_id,
        skill=skill,
        content_digest=skill_content_digest(content),
        phase=phase,
        vulnerability_class=vulnerability_class,
    )
    assert res.owner
    done = skill_receipts.complete_delivery(
        eng,
        res,
        SkillViewResult(True, content=content),
        delivered_turn_id="turn-1",
    )
    assert done is not None
    skill_receipts.bind_task(
        eng,
        task_id=task_id,
        delivery_id=done.id,
        technique="recon",
    )
    return done.id


def test_child_inherits_parent_binding_and_unrelated_session_rejected(tmp_path: Path) -> None:
    parent = "parent-sess"
    child = "child-sess"
    stranger = "stranger-sess"
    sessions.register_child_session(tmp_path, parent_session_id=parent, child_session_id=child)

    _deliver_and_bind(tmp_path, session_id=parent, skill="pentest", content="# p", task_id="PT-101")

    child_binding, child_err = skill_receipts.binding_readiness(
        tmp_path, task_id="PT-101", session_id=child
    )
    assert child_err is None and child_binding is not None
    assert not check_skill_binding(tmp_path, "PT-101", child, Phase.RECON).errors

    stranger_binding, stranger_err = skill_receipts.binding_readiness(
        tmp_path, task_id="PT-101", session_id=stranger
    )
    assert stranger_binding is None and stranger_err is not None
    assert check_skill_binding(tmp_path, "PT-101", stranger, Phase.RECON).errors

    _deliver_and_bind(
        tmp_path,
        session_id=child,
        skill="web-app",
        content="# w",
        task_id="PT-101",
        phase="vuln_research",
        vulnerability_class="sqli",
    )
    parent_bound = skill_receipts.get_binding(tmp_path, "PT-101", parent)
    child_bound = skill_receipts.get_binding(tmp_path, "PT-101", child)
    assert parent_bound is not None and parent_bound["skill"] == "pentest"
    assert child_bound is not None and child_bound["skill"] == "web-app"
