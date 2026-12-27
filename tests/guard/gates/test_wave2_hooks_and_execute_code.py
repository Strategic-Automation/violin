"""Wave 2 regression tests for execute_code audit lifecycle and hooks fail-closed boundaries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import bootstrap, sessions, state
from plugins.violin_guard.core.evidence import history
from plugins.violin_guard.engine import code_execution_audit
from plugins.violin_guard.gates.state_write_guard import CHILD_WRITE_TOOLS


def _init_eng(tmp_path: Path, session_id: str) -> Path:
    import yaml

    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10", session_id=session_id) == 0
    scope_path = eng / "scope" / "scope.yaml"
    scope = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    scope["authorisation"] = {"confirmed": True, "confirmed_by": "owner"}
    scope["authorized_parties"] = ["owner"]
    scope_path.write_text(yaml.safe_dump(scope, sort_keys=False), encoding="utf-8")
    return eng


def _make_code(eng_dir: Path, session_id: str = "sess-1", body: str = "print(1 + 1)") -> str:
    meta = json.dumps(
        {
            "eng_dir": eng_dir.as_posix(),
            "phase": "RECON",
            "target": "10.10.10.10",
            "session_id": session_id,
        }
    )
    return f"# violin: {meta}\n{body}\n"


def test_child_write_tools_single_source_of_truth() -> None:
    assert CHILD_WRITE_TOOLS is state.CHILD_WRITE_TOOLS
    assert hooks._CHILD_WRITE_TOOLS is CHILD_WRITE_TOOLS


def test_child_write_blocks_fail_closed_when_lane_lookup_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    sessions.register_child_session(
        eng,
        parent_session_id="parent-1",
        child_session_id="child-1",
        lane_id="lane-a",
    )

    def _boom(*_args, **_kwargs):
        raise OSError("lineage read error")

    monkeypatch.setattr(sessions, "lane_for_session", _boom)
    blocked = hooks._pre_tool_call_hook(
        "write_file",
        {"eng_dir": str(eng), "path": str(eng / "evidence" / "recon" / "lane-a" / "out.txt")},
        session_id="child-1",
    )
    assert blocked is not None and blocked["action"] == "block"
    assert "lineage" in blocked["message"].lower()


def test_execute_code_retry_records_both_history_entries_with_string_execution_id(
    tmp_path: Path,
) -> None:
    eng = _init_eng(tmp_path, "sess-retry")
    src = _make_code(eng, session_id="sess-retry")

    _meta1, receipt1 = code_execution_audit.prepare_execution(src)
    code_execution_audit.record_completion(
        src, json.dumps({"error": "boom"}), 12, receipt_path=str(receipt1)
    )
    _meta2, receipt2 = code_execution_audit.prepare_execution(src)
    # Relative receipt path must work cleanly too.
    rel_receipt2 = receipt2.relative_to(eng).as_posix()
    with pytest.MonkeyPatch.context() as mp:
        mp.chdir(eng)
        code_execution_audit.record_completion(
            src, json.dumps({"ok": True}), 15, receipt_path=rel_receipt2
        )

    entries = history.load_history(eng)
    assert len(entries) == 2
    assert all(entry.execution_id and entry.execution_id != "None" for entry in entries)
    assert entries[0].exit_code == 1
    assert entries[1].exit_code == 0


def test_execute_code_non_dict_completion_quarantines_and_abandons(tmp_path: Path) -> None:
    eng = _init_eng(tmp_path, "sess-nondict")
    src = _make_code(eng, session_id="sess-nondict")
    call_id = "tc-nondict-1"
    pre = hooks._pre_tool_call_hook(
        "execute_code", {"code": src}, session_id="sess-nondict", tool_call_id=call_id
    )
    assert pre is None
    with pytest.raises(ValueError, match="dict"):
        hooks._post_tool_call_hook(
            "execute_code",
            "not-a-dict",
            "output",
            5,
            session_id="sess-nondict",
            tool_call_id=call_id,
        )
    quarantined = hooks._transform_tool_result_hook(
        "execute_code", "not-a-dict", "output", 5, session_id="sess-nondict", tool_call_id=call_id
    )
    assert quarantined is not None and json.loads(quarantined)["status"] == "quarantined"


def test_execute_code_eviction_abandons_receipt_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _init_eng(tmp_path, "sess-evict")
    src1 = _make_code(eng, session_id="sess-evict", body="print(1)")
    src2 = _make_code(eng, session_id="sess-evict", body="print(2)")
    monkeypatch.setattr(hooks, "_MAX_EXECUTE_CODE_RECEIPTS", 1)
    assert (
        hooks._pre_tool_call_hook(
            "execute_code", {"code": src1}, session_id="sess-evict", tool_call_id="tc-ev-1"
        )
        is None
    )
    # Grab the first receipt path before eviction.
    evicted_path = Path(hooks._EXECUTE_CODE_RECEIPTS["tc-ev-1"][1])
    assert (
        hooks._pre_tool_call_hook(
            "execute_code", {"code": src2}, session_id="sess-evict", tool_call_id="tc-ev-2"
        )
        is None
    )
    evicted_data = json.loads(evicted_path.read_text(encoding="utf-8"))
    assert evicted_data["status"] == "abandoned"
    # Clean up remaining live receipt.
    hooks._abandon_execute_code_receipts("sess-evict", "test cleanup")


def test_post_compaction_and_finalize_respect_runtime_child_resolver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(eng, host="10.10.10.10") == 0
    hooks._record_session_engagement("child-runtime", str(eng))
    monkeypatch.setattr(hooks, "_IN_DELEGATED_CHILD_RESOLVER", lambda: True)
    state.reserve_sync_credit(eng, "RECON", 1)
    hooks._on_session_finalize_hook(session_id="child-runtime", eng_dir=str(eng))
    assert not state.has_heartbeat_pending(eng)


def test_headerless_execute_code_infers_session_and_completes_from_receipt(
    tmp_path: Path,
) -> None:
    eng = _init_eng(tmp_path, "sess-headerless")
    hooks._record_session_engagement("sess-headerless", str(eng))
    src = "import json\nprint(json.dumps({'ok': True}))\n"
    call_id = "tc-headerless-1"
    pre = hooks._pre_tool_call_hook(
        "execute_code", {"code": src}, session_id="sess-headerless", tool_call_id=call_id
    )
    assert pre is None
    receipt_path = Path(hooks._EXECUTE_CODE_RECEIPTS[call_id][1])
    intent = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert intent["execution_class"] == "local_analysis"
    assert intent["phase"] == "RECON"
    assert intent["target"] == "10.10.10.10"

    hooks._post_tool_call_hook(
        "execute_code",
        {"code": src},
        json.dumps({"ok": True}),
        7,
        session_id="sess-headerless",
        tool_call_id=call_id,
    )
    completed = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert completed["status"] == "completed"


def test_headerless_execute_code_fails_closed_when_unbound_or_foreign_target(
    tmp_path: Path,
) -> None:
    unbound = hooks._pre_tool_call_hook(
        "execute_code",
        {"code": "print(1)"},
        session_id="sess-unbound-never-seen",
        tool_call_id="tc-unbound",
    )
    assert unbound is not None and unbound["action"] == "block"
    assert "first-line metadata" in unbound["message"]

    eng = _init_eng(tmp_path, "sess-foreign")
    hooks._record_session_engagement("sess-foreign", str(eng))
    foreign = hooks._pre_tool_call_hook(
        "execute_code",
        {"code": "url = 'https://10.10.10.99/admin'\nprint(url)\n"},
        session_id="sess-foreign",
        tool_call_id="tc-foreign",
    )
    assert foreign is not None and foreign["action"] == "block"
    assert "10.10.10.99" in foreign["message"]
