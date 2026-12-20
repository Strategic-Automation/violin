"""Tests for subagent_start / subagent_stop hooks and child isolation."""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import sessions, state


def test_subagent_hooks_isolate_child_reset_and_finalize(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    parent = "parent-session"
    child = "child-session"

    hooks._record_session_engagement(parent, eng)
    hooks._subagent_start_hook(
        parent_session_id=parent,
        child_session_id=child,
        child_role="leaf",
        child_subagent_id="sub-1",
    )
    assert sessions.is_child_session(eng, child)
    assert hooks._get_session_engagement(child) == str(eng)

    hooks._on_session_reset_hook(session_id=child)
    hooks._on_session_finalize_hook(session_id=child)
    assert not state.has_heartbeat_pending(eng)
    child_record = sessions.get_session(eng, child)
    assert child_record is not None and child_record["status"] == "stopped"

    hooks._subagent_stop_hook(parent_session_id="missing-p", child_session_id="missing-c")
