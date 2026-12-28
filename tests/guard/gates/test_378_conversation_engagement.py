"""Regression coverage for #378: engagement association keyed on the conversation id.

An engagement association recorded against one ``session_id`` must survive a session
rotation when the runtime supplies a stable ``conversation_id``, without weakening the
existing rule that only runtime-supplied identity is trusted.
"""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import bootstrap


def _engagement(tmp_path: Path, name: str = "eng") -> Path:
    eng = tmp_path / name
    bootstrap.init_engagement(eng, host="example.test")
    return eng


def test_conversation_id_survives_session_rotation(tmp_path: Path) -> None:
    """A rotated session id still resolves the engagement via the conversation id."""
    eng = _engagement(tmp_path)
    hooks._pre_tool_call_hook(
        "violin_status",
        {"eng_dir": str(eng)},
        session_id="sess-old",
        conversation_id="conv-1",
    )
    # the new session id alone knows nothing …
    assert hooks._get_session_engagement("sess-new") == ""
    # … but the conversation id carries the association across the rotation
    assert hooks._get_session_engagement("sess-new", "conv-1") == str(eng)


def test_record_registers_both_keys(tmp_path: Path) -> None:
    """Both the conversation id and the session id resolve to the same engagement."""
    eng = _engagement(tmp_path)
    hooks._record_session_engagement("sess-old", str(eng), "conv-2")
    assert hooks._get_session_engagement("sess-old") == str(eng)
    assert hooks._get_session_engagement("sess-old", "conv-2") == str(eng)
    assert hooks._get_session_engagement("sess-new", "conv-2") == str(eng)


def test_absent_conversation_id_falls_back_to_session_id(tmp_path: Path) -> None:
    """Without a conversation id the behaviour is unchanged from before the change."""
    eng = _engagement(tmp_path)
    hooks._pre_tool_call_hook("violin_status", {"eng_dir": str(eng)}, session_id="sess-solo")
    assert hooks._get_session_engagement("sess-solo") == str(eng)
    assert hooks._get_session_engagement("sess-solo", None) == str(eng)
    assert hooks._get_session_engagement("sess-solo", "") == str(eng)
    assert hooks._get_session_engagement("sess-absent") == ""


def test_conversation_id_from_tool_arguments_is_ignored(tmp_path: Path) -> None:
    """Only the runtime-supplied identity is trusted; an echoed args value never keys."""
    eng = _engagement(tmp_path)
    hooks._pre_tool_call_hook(
        "violin_status",
        {"eng_dir": str(eng), "conversation_id": "conv-echoed"},
        session_id="sess-real",
    )
    assert hooks._get_session_engagement("sess-real") == str(eng)
    # the echoed value must not have become a lookup key for any session
    assert hooks._get_session_engagement("sess-other", "conv-echoed") == ""


def test_pre_llm_call_hook_records_conversation_key(tmp_path: Path) -> None:
    """The heartbeat hook registers the conversation association."""
    eng = _engagement(tmp_path)
    hooks._pre_llm_call_hook(session_id="sess-old", eng_dir=str(eng), conversation_id="conv-3")
    assert hooks._get_session_engagement("sess-new", "conv-3") == str(eng)


def test_lifecycle_hooks_resolve_via_conversation(tmp_path: Path) -> None:
    """Reset and finalize hooks find the engagement across a rotation."""
    eng = _engagement(tmp_path)
    hooks._record_session_engagement("sess-old", str(eng), "conv-4")
    # neither hook is given eng_dir, so both must resolve it from the conversation key
    hooks._on_session_reset_hook(session_id="sess-new", conversation_id="conv-4")
    hooks._on_session_finalize_hook(session_id="sess-new", conversation_id="conv-4")
    assert hooks._get_session_engagement("sess-new", "conv-4") == str(eng)


def test_post_tool_hook_resolves_via_conversation(tmp_path: Path, monkeypatch) -> None:
    """The post-tool hook attributes research to the conversation's engagement."""
    eng = _engagement(tmp_path)
    hooks._record_session_engagement("sess-old", str(eng), "conv-5")
    seen: list[tuple] = []
    monkeypatch.setattr(hooks.state, "record_research_attempt", lambda *a, **k: seen.append(a))
    hooks._post_tool_call_hook(
        "web_search", {}, "result", 0, session_id="sess-new", conversation_id="conv-5"
    )
    assert seen, "research attempt was not recorded"
    assert seen[0][0] == str(eng)


def test_engagement_map_stays_bounded(tmp_path: Path) -> None:
    """Recording many conversations cannot grow the map past its bound."""
    eng = _engagement(tmp_path)
    for index in range(hooks._MAX_SESSION_ENGAGEMENTS + 25):
        hooks._record_session_engagement(f"sess-{index}", str(eng), f"conv-{index}")
    assert len(hooks._SESSION_ENGAGEMENTS) <= hooks._MAX_SESSION_ENGAGEMENTS
