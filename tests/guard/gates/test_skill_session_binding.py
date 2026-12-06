"""#284: the hook layer owns the authoritative skill-binding session identity.

The two skill-binding layers must agree on ownership. ``binding_readiness`` and
``check_skill_binding`` both compare the binding's own ``session_id``; at the
runtime boundary the hook must not let a caller-supplied ``args.session_id`` — a
transport echo the model can read from ``violin_status.skill.session_id`` — stand
in for the session identity only the Hermes lifecycle can vouch for.
"""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.hooks import _pre_tool_call_hook
from tests.guard.receipt_fixture import bind_active_task

_SCOPE = """targets:
  ip_addresses: ["10.10.10.10"]
  in_scope_urls: []
exclusions: {}
authorized_parties: ["test owner"]
authorisation:
  confirmed: true
rules_of_engagement:
  allowed_actions: [recon]
  forbidden_actions: []
engagement:
  name: session-binding-test
  date: "2026-07-16"
  type: authorised-pentest
  client: test
"""


def _bound_engagement(tmp_path: Path, session_id: str) -> Path:
    """An engagement with one active [~] task and a skill binding for ``session_id``."""
    eng = tmp_path / "engagement"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    (eng / "scope" / "scope.yaml").write_text(_SCOPE, encoding="utf-8")
    ptt = eng / "state" / "ptt.md"
    ptt.write_text(
        ptt.read_text(encoding="utf-8").replace("| PT-010 | [ ] |", "| PT-010 | [~] |"),
        encoding="utf-8",
    )
    bind_active_task(eng, session_id)
    return eng


def test_cross_session_echo_without_hook_identity_is_rejected(tmp_path: Path) -> None:
    """An echoed caller session_id cannot vouch for the binding without the hook.

    Session A holds the binding; the id is readable from
    ``violin_status.skill.session_id``. A call that only echoes it in ``args``
    (no hook-supplied identity) must be blocked instead of consuming the binding.
    """
    eng = _bound_engagement(tmp_path, "session-a")

    blocked = _pre_tool_call_hook(
        tool_name="violin_exec",
        args={"eng_dir": str(eng), "command": "nmap -sV 10.10.10.10", "session_id": "session-a"},
    )

    assert blocked is not None and blocked["action"] == "block"
    assert "runtime session identity is unavailable" in blocked["message"]


def test_hook_supplied_session_identity_binds_normally(tmp_path: Path) -> None:
    """When the runtime supplies the binding's session id, target work is allowed."""
    eng = _bound_engagement(tmp_path, "session-a")

    assert (
        _pre_tool_call_hook(
            tool_name="violin_exec",
            args={"eng_dir": str(eng), "command": "nmap -sV 10.10.10.10"},
            session_id="session-a",
        )
        is None
    )


def test_hook_identity_from_a_different_session_is_rejected(tmp_path: Path) -> None:
    """The hook identity is authoritative: a foreign session cannot reuse the binding."""
    eng = _bound_engagement(tmp_path, "session-a")

    blocked = _pre_tool_call_hook(
        tool_name="violin_exec",
        args={"eng_dir": str(eng), "command": "nmap -sV 10.10.10.10"},
        session_id="session-b",
    )

    assert blocked is not None and blocked["action"] == "block"
    assert "different session" in blocked["message"]
