"""Integration tests for v4.1.0 pre/post tool hooks (browser scope + state-write guard)."""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import bootstrap, hypotheses, ptt
from tests.guard.receipt_fixture import bind_active_task


def _confirm_scope(eng: Path) -> None:
    scope_path = eng / "scope" / "scope.yaml"
    text = scope_path.read_text(encoding="utf-8").replace("confirmed: false", "confirmed: true")
    scope_path.write_text(text, encoding="utf-8")


def test_pre_tool_hook_blocks_destructive_write_file_to_hypotheses(tmp_path: Path):
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="example.test")
    hyp_path = eng / "hypotheses.md"
    hypotheses.update_hypothesis(
        hyp_path,
        id="H-001",
        title="SQLi on search",
        service="http",
        target="example.test",
        phase="VULN_RESEARCH",
        status="Candidate",
        rationale="error leaked",
        evidence="500 trace",
        next_step="pair controls",
    )
    res = hooks._pre_tool_call_hook(
        "write_file",
        {"path": str(hyp_path), "content": "# empty overwrite\n"},
        session_id="sess-hook-1",
    )
    assert res is not None
    assert res["action"] == "block"
    assert "H-001" in res["message"]


def test_pre_and_post_tool_hooks_enforce_browser_scope(tmp_path: Path):
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="app.example.test")
    _confirm_scope(eng)
    hooks._record_session_engagement("sess-browser-1", str(eng))
    ptt.update_task(eng / "state" / "ptt.md", "PT-010", "[~]", "active browser check")
    bind_active_task(eng, "sess-browser-1")

    pre_blocked = hooks._pre_tool_call_hook(
        "browser_exec",
        {"code": 'goto_url("https://evil.outside.test/leak")', "eng_dir": str(eng)},
        session_id="sess-browser-1",
    )
    assert pre_blocked is not None
    assert pre_blocked["action"] == "block"

    pre_allowed = hooks._pre_tool_call_hook(
        "browser_exec",
        {"code": 'goto_url("https://app.example.test/home")', "eng_dir": str(eng)},
        session_id="sess-browser-1",
    )
    assert pre_allowed is None

    with pytest.raises(ValueError, match="quarantined"):
        hooks._post_tool_call_hook(
            "browser_exec",
            {"eng_dir": str(eng)},
            result={"final_url": "https://evil.outside.test/redirected"},
            session_id="sess-browser-1",
        )


def test_browser_exec_and_cdp_require_turn_binding(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    bootstrap.init_engagement(eng, host="app.example.test")
    _confirm_scope(eng)
    for tool_name, tool_args in (
        ("browser_exec", {"code": 'goto_url("https://app.example.test/")', "eng_dir": str(eng)}),
        (
            "browser_cdp",
            {
                "method": "Page.navigate",
                "params": {"url": "https://app.example.test/"},
                "eng_dir": str(eng),
            },
        ),
    ):
        blocked = hooks._pre_tool_call_hook(
            tool_name,
            tool_args,
            session_id="sess-unbound-1",
        )
        assert blocked is not None
        assert blocked["action"] == "block"
        assert "PTT" in blocked["message"] or "skill" in blocked["message"].lower()
