"""Regression tests for native Hermes v1.0.7 alignment (H-01, H-02, H-04, H-11)."""

from __future__ import annotations

import json
from pathlib import Path

from benchmark import run as benchmark_run
from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import bootstrap, state


def _gen(eng: Path, sid: str) -> int:
    path = eng / "state" / "skills.json"
    if not path.is_file():
        return 0
    data = json.loads(path.read_text(encoding="utf-8"))
    return int(((data.get("contexts") or {}).get(sid) or {}).get("generation") or 0)


def test_pre_llm_call_resolves_eng_dir_and_surfaces_post_compaction_once(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    sid = "hermes-live-session-1"
    hooks._record_session_engagement(sid, str(eng))
    before_gen = _gen(eng, sid)

    assert hooks._pre_llm_call_hook(session_id=sid) is None
    assert state.read_counts(eng)["messages"] == 1

    hooks._post_compaction_hook(session_id=sid, old_session_id=sid)
    assert _gen(eng, sid) == before_gen + 1

    ctx = hooks._pre_llm_call_hook(session_id=sid)
    assert ctx is not None and "compaction" in ctx["context"].lower()
    assert hooks._pre_llm_call_hook(session_id=sid) is None


def test_benchmark_allowlist_preserves_hermes_home_and_timeout() -> None:
    assert "HERMES_HOME" in benchmark_run._HERMES_ENV_ALLOWLIST
    assert "HERMES_CONCURRENT_TOOL_TIMEOUT_S" in benchmark_run._HERMES_ENV_ALLOWLIST


def test_skill_view_dispatcher_and_plugin_state_store(monkeypatch) -> None:
    from plugins.violin_guard.core.skills import skill_view as sv

    seen = []
    monkeypatch.setattr(sv, "_SKILL_VIEW_DISPATCHER", None)
    sv.set_skill_view_dispatcher(
        lambda skill, task_id=None: (
            seen.append((skill, task_id))
            or json.dumps({"success": True, "content": "# ok", "path": "SKILL.md"})
        )
    )
    res = sv.HermesSkillViewAdapter().view("pentest", task_id="PT-1")
    assert res.ready and res.content == "# ok" and seen == [("pentest", "PT-1")]

    backing: dict[str, object] = {}

    class _FakeState:
        def get(self, key, default=None):
            return backing.get(key, default)

        def set(self, key, value):
            backing[key] = value

    monkeypatch.setattr(hooks, "_PLUGIN_STATE_STORE", _FakeState())
    hooks._record_session_engagement("persisted-sid", "/tmp/eng-a")
    hooks._SESSION_ENGAGEMENTS.pop("persisted-sid", None)
    assert hooks._get_session_engagement("persisted-sid") == "/tmp/eng-a"


def test_worker_spawn_prefers_live_session_id_over_stale_session_file(
    tmp_path: Path, monkeypatch
) -> None:
    from plugins.violin_guard.handlers import worker_handlers

    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    state.record_session_id(eng, "stale-disk-session")
    (eng / "scope" / "scope.yaml").write_text(
        (eng / "scope" / "scope.yaml")
        .read_text(encoding="utf-8")
        .replace("confirmed: false", "confirmed: true"),
        encoding="utf-8",
    )
    (eng / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n| ID | Status | Task | Skill | Notes |\n|---|---|---|---|---|\n"
        "| PT-101 | [~] | Recon | pentest | x |\n",
        encoding="utf-8",
    )
    captured: dict[str, object] = {}

    class _FakeHandle:
        subagent_id = "sub-1"

        def to_dict(self):
            return {"subagent_id": "sub-1", "child_session_id": "child-1", "status": "running"}

    class _FakeService:
        def launch(self, req):
            captured.update(req)
            return _FakeHandle()

    worker_handlers.set_subagent_lifecycle_resolver(lambda: _FakeService())
    try:
        resp = json.loads(
            worker_handlers.handle_worker_spawn(
                {
                    "eng_dir": str(eng),
                    "role": "researcher",
                    "task_id": "PT-101",
                    "phase": "RECON",
                    "goal": "Analyze OpenAPI schema",
                },
                session_id="live-session-123",
            )
        )
    finally:
        worker_handlers.set_subagent_lifecycle_resolver(None)
    assert resp["status"] == "spawned", resp
    assert captured["parent_session_id"] == "live-session-123"


def test_skill_view_adapter_recovers_from_hermes_dedup_stub(monkeypatch) -> None:
    from plugins.violin_guard.core.skills import skill_view as sv

    monkeypatch.setattr(
        sv,
        "_SKILL_VIEW_DISPATCHER",
        lambda skill, task_id=None: json.dumps(
            {"success": True, "status": "unchanged", "dedup": True, "content_returned": False}
        ),
    )
    seen_task_ids = []
    monkeypatch.setattr(
        sv,
        "_hermes_skill_view",
        lambda skill, task_id=None: (
            seen_task_ids.append(task_id)
            or json.dumps({"success": True, "content": "# full skill", "path": "SKILL.md"})
        ),
    )
    res = sv.HermesSkillViewAdapter().view("pentest", task_id="PT-101")
    assert res.ready and res.content == "# full skill" and seen_task_ids == [None]


def test_register_bypasses_skill_view_dedup_with_task_id_none(monkeypatch) -> None:
    from plugins.violin_guard import registry
    from plugins.violin_guard.core.skills import skill_view as sv

    calls: list[tuple[str, dict, dict]] = []

    class _FakeCtx:
        def register_tool(self, **_kwargs):
            pass

        def register_hook(self, *_args, **_kwargs):
            pass

        def dispatch_tool(self, name, args, **kwargs):
            calls.append((name, args, kwargs))
            return json.dumps({"success": True, "content": "# skill", "path": "SKILL.md"})

    monkeypatch.setattr(sv, "_SKILL_VIEW_DISPATCHER", None)
    monkeypatch.setattr(hooks, "_PLUGIN_STATE_STORE", hooks._PLUGIN_STATE_STORE)
    monkeypatch.setattr(hooks, "_IN_DELEGATED_CHILD_RESOLVER", hooks._IN_DELEGATED_CHILD_RESOLVER)
    registry.register(_FakeCtx())
    res = sv.HermesSkillViewAdapter().view("pentest", task_id="PT-007")
    assert res.ready
    assert calls == [("skill_view", {"name": "pentest"}, {"task_id": None})]


def test_on_session_reset_uses_old_session_id_on_gateway_rotation(
    tmp_path: Path, monkeypatch
) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    old_sid = "gateway-old-session"
    new_sid = "gateway-new-session"
    hooks._record_session_engagement(old_sid, str(eng))
    before_gen = _gen(eng, new_sid)

    abandoned: list[tuple[str, str]] = []
    monkeypatch.setattr(
        hooks.code_execution_audit,
        "abandon_execution",
        lambda receipt, reason: abandoned.append((receipt, reason)),
    )
    with hooks._EXECUTE_CODE_RECEIPTS_LOCK:
        hooks._EXECUTE_CODE_RECEIPTS["tc-old"] = (old_sid, str(eng / "r.json"))

    try:
        hooks._on_session_reset_hook(session_id=new_sid, old_session_id=old_sid)
        assert abandoned == [(str(eng / "r.json"), "session reset before tool completion")]
        assert _gen(eng, new_sid) == before_gen + 1
        assert hooks._get_session_engagement(new_sid) == str(eng)
    finally:
        with hooks._EXECUTE_CODE_RECEIPTS_LOCK:
            hooks._EXECUTE_CODE_RECEIPTS.pop("tc-old", None)


def test_pre_llm_call_skips_parent_reminders_and_tick_for_delegated_child(
    tmp_path: Path, monkeypatch
) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    parent_sid = "parent-session-1"
    child_sid = "child-session-1"
    hooks._record_session_engagement(parent_sid, str(eng))
    state.set_heartbeat_pending(eng, "parent heartbeat")
    monkeypatch.setattr(hooks, "_IN_DELEGATED_CHILD_RESOLVER", lambda: True)

    result = hooks._pre_llm_call_hook(session_id=child_sid, parent_session_id=parent_sid)
    assert result is None
    assert state.read_counts(eng)["messages"] == 0
    assert state.resolve_session_id(eng) != child_sid


def test_record_session_engagement_skips_redundant_plugin_state_writes(monkeypatch) -> None:
    writes = 0
    backing: dict[str, object] = {}

    class _CountingState:
        def get(self, key, default=None):
            return backing.get(key, default)

        def set(self, key, value):
            nonlocal writes
            writes += 1
            backing[key] = value

    monkeypatch.setattr(hooks, "_PLUGIN_STATE_STORE", _CountingState())
    sid = "dedupe-write-sid"
    hooks._SESSION_ENGAGEMENTS.pop(sid, None)
    hooks._record_session_engagement(sid, "/tmp/eng-dedupe")
    hooks._record_session_engagement(sid, "/tmp/eng-dedupe")
    assert writes == 1
    hooks._record_session_engagement(sid, "/tmp/eng-other")
    assert writes == 2
