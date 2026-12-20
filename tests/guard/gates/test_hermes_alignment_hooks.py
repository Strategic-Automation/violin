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
