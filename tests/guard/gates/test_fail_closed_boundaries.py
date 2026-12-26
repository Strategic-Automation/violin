"""Regression tests for fail-closed hook, storage, component inventory, and policy boundaries."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from plugins.violin_guard import hooks
from plugins.violin_guard.core.engagement import component_inventory, storage
from plugins.violin_guard.gates import browser_scope, terminal_policy


def _write_scope(eng: Path) -> None:
    scope_dir = eng / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    (scope_dir / "scope.yaml").write_text(
        "engagement:\n"
        "  name: fail-closed-test\n"
        "authorized_parties:\n"
        "  - op\n"
        "authorisation:\n"
        "  confirmed: true\n"
        "  operator: op\n"
        "  ticket: T-1\n"
        "rules_of_engagement:\n"
        "  allowed_actions:\n"
        "    - active_recon\n"
        "targets:\n"
        "  domains:\n"
        "    - target.example\n"
        "  urls:\n"
        "    - https://target.example\n",
        encoding="utf-8",
    )


def test_corrupt_sessions_json_fails_closed_for_write_tools_and_survives_lifecycle(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "sessions.json").write_text("{not-json", encoding="utf-8")

    block = hooks._pre_tool_call_hook(
        "write_file",
        {"eng_dir": str(tmp_path), "path": str(tmp_path / "notes.md"), "content": "hi"},
        session_id="sess-1",
    )
    assert block is not None and block["action"] == "block"
    assert "lineage" in block["message"].lower() or "sessions" in block["message"].lower()

    # Non-write lifecycle hooks log and skip parent-only mutations without crashing.
    assert hooks._pre_llm_call_hook(session_id="sess-1", eng_dir=str(tmp_path)) is None
    hooks._on_session_reset_hook(session_id="sess-1", eng_dir=str(tmp_path))


def test_execute_code_finalize_quarantines_even_when_abandon_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tc_id = "tc-abandon-fail"
    receipt = str(tmp_path / "receipt.json")
    with hooks._EXECUTE_CODE_RECEIPTS_LOCK:
        hooks._EXECUTE_CODE_RECEIPTS[tc_id] = ("sess-abandon", receipt)

    def boom_completion(*_args, **_kwargs):
        raise ValueError("tampered code receipt")

    def boom_abandon(*_args, **_kwargs):
        raise OSError("disk read-only")

    monkeypatch.setattr(hooks.code_execution_audit, "record_completion", boom_completion)
    monkeypatch.setattr(hooks.code_execution_audit, "abandon_execution", boom_abandon)

    with pytest.raises(ValueError, match="tampered code receipt"):
        hooks._post_tool_call_hook(
            "execute_code",
            {"code": "print(1)"},
            "stdout",
            10,
            tool_call_id=tc_id,
            session_id="sess-abandon",
        )

    quarantined = hooks._transform_tool_result_hook(
        "execute_code",
        {"code": "print(1)"},
        "sensitive unaudited output",
        10,
        tool_call_id=tc_id,
        session_id="sess-abandon",
    )
    assert quarantined is not None
    payload = json.loads(quarantined)
    assert payload["status"] == "quarantined"
    assert "tampered code receipt" in payload["error"]


def test_execute_code_abandon_mid_prepare_never_registers_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tc_id = "tc-mid-prepare"
    entered = threading.Event()
    release = threading.Event()
    abandoned_reasons: list[tuple[str, str]] = []
    receipt_path = str(tmp_path / "mid-prepare-receipt.json")

    def slow_prepare(_code, **_kwargs):
        assert not hooks._EXECUTE_CODE_RECEIPTS_LOCK.locked(), (
            "_EXECUTE_CODE_RECEIPTS_LOCK must not be held during prepare_execution"
        )
        entered.set()
        release.wait(timeout=5)
        return {"session_id": "sess-mid"}, Path(receipt_path)

    def record_abandon(path, reason):
        abandoned_reasons.append((str(path), reason))

    monkeypatch.setattr(hooks.code_execution_audit, "prepare_execution", slow_prepare)
    monkeypatch.setattr(hooks.code_execution_audit, "abandon_execution", record_abandon)

    outcome: list[dict[str, str] | None] = []
    worker = threading.Thread(
        target=lambda: outcome.append(
            hooks._pre_tool_call_hook(
                "execute_code",
                {"code": "# violin:\nprint(1)"},
                tool_call_id=tc_id,
                session_id="sess-mid",
            )
        )
    )
    worker.start()
    assert entered.wait(timeout=5)
    hooks._abandon_execute_code_receipts("sess-mid", "session reset mid-prepare")
    release.set()
    worker.join(timeout=5)

    with hooks._EXECUTE_CODE_RECEIPTS_LOCK:
        assert tc_id not in hooks._EXECUTE_CODE_RECEIPTS
    assert outcome and outcome[0] is not None and outcome[0]["action"] == "block"
    assert abandoned_reasons == [(receipt_path, "session reset mid-prepare")]


def test_browser_scope_blocks_nested_blocked_schemes_without_blocking_prose(
    tmp_path: Path,
) -> None:
    _write_scope(tmp_path)
    js_block = browser_scope.check_browser_pre_call(
        "browser_click",
        {"meta": {"note": "javascript:alert(1)"}},
        tmp_path,
    )
    assert js_block is not None and "javascript" in js_block
    file_block = browser_scope.check_browser_pre_call(
        "browser_click",
        {"meta": {"note": "file:///etc/passwd"}},
        tmp_path,
    )
    assert file_block is not None and "file" in file_block
    assert (
        browser_scope.check_browser_pre_call(
            "browser_type",
            {"text": "about: summary of findings"},
            tmp_path,
        )
        is None
    )


def test_browser_scope_post_result_loads_scope_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_scope(tmp_path)
    calls = 0
    real_load = browser_scope._load_scope_data

    def counted_load(eng_dir):
        nonlocal calls
        calls += 1
        return real_load(eng_dir)

    monkeypatch.setattr(browser_scope, "_load_scope_data", counted_load)
    result = {
        "final_url": "https://target.example/",
        "requests": [
            {"url": "https://target.example/a"},
            {"url": "https://target.example/b"},
            {"url": "https://target.example/c"},
        ],
    }
    assert browser_scope.check_browser_post_result("browser_navigate", result, tmp_path) is None
    assert calls == 1


def test_terminal_policy_blocks_unparseable_python_c_with_subprocess() -> None:
    blocked = terminal_policy.block_terminal_command(
        'python3 -c \'import subprocess; subprocess.run(["curl", "x"\''
    )
    assert blocked is not None


def test_read_json_rejects_non_dict_root(tmp_path: Path) -> None:
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="expected JSON object"):
        storage.read_json(path)


def test_component_inventory_corrupt_file_fails_closed(tmp_path: Path) -> None:
    assert component_inventory.discover_component_obligations(tmp_path) == ()
    assert component_inventory.discover_component_lanes(tmp_path) == []

    path = tmp_path / component_inventory.COMPONENT_INVENTORY_RELATIVE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{corrupt jsonl\n", encoding="utf-8")
    with pytest.raises(ValueError):
        component_inventory.discover_component_obligations(tmp_path)
    with pytest.raises(ValueError):
        component_inventory.discover_component_lanes(tmp_path)
