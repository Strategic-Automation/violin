"""Locked session-lineage registry for parent/child subagent sessions."""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import sessions


def _register(eng: Path, **overrides):
    values = {
        "parent_session_id": "parent-1",
        "child_session_id": "child-1",
        "lane_id": "lane-a",
        "role": "recon",
    }
    values.update(overrides)
    return sessions.register_child_session(eng, **values)


def test_register_and_lookup_child_session(tmp_path: Path) -> None:
    entry = _register(tmp_path, child_subagent_id="sub-9")

    assert entry["session_id"] == "child-1"
    assert entry["parent_session_id"] == "parent-1"
    assert entry["role"] == "recon"
    assert entry["lane_id"] == "lane-a"
    assert entry["status"] == "active"
    assert entry["stopped_at"] is None
    assert entry["child_subagent_id"] == "sub-9"
    assert entry["started_at"]

    reloaded = sessions.get_session(tmp_path, "child-1")
    assert reloaded == entry
    assert sessions.parent_of(tmp_path, "child-1") == "parent-1"
    assert sessions.is_child_session(tmp_path, "child-1") is True
    assert sessions.lane_for_session(tmp_path, "child-1") == "lane-a"


def test_unknown_session_lookups_are_safe(tmp_path: Path) -> None:
    assert sessions.get_session(tmp_path, "nope") is None
    assert sessions.parent_of(tmp_path, "nope") is None
    assert sessions.is_child_session(tmp_path, "nope") is False
    assert sessions.lane_for_session(tmp_path, "nope") == "default"


def test_lane_defaults_when_unset_or_not_child(tmp_path: Path) -> None:
    _register(tmp_path, child_session_id="c-no-lane", lane_id=None)
    _register(tmp_path, child_session_id="c-blank-lane", lane_id="   ")

    assert sessions.lane_for_session(tmp_path, "c-no-lane") == "default"
    assert sessions.lane_for_session(tmp_path, "c-blank-lane") == "default"


def test_self_parenting_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="own parent"):
        _register(tmp_path, parent_session_id="same", child_session_id="same")
    assert not (tmp_path / "state" / "sessions.json").exists()


def test_circular_lineage_is_rejected(tmp_path: Path) -> None:
    _register(tmp_path, parent_session_id="root", child_session_id="mid")
    _register(tmp_path, parent_session_id="mid", child_session_id="leaf")

    # Making root a child of its own descendant would create a cycle.
    with pytest.raises(ValueError, match="circular"):
        _register(tmp_path, parent_session_id="leaf", child_session_id="root")


def test_blank_ids_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="parent_session_id is required"):
        _register(tmp_path, parent_session_id="   ", child_session_id="child")
    with pytest.raises(ValueError, match="child_session_id is required"):
        _register(tmp_path, parent_session_id="parent", child_session_id="")


def test_reregister_is_idempotent_and_preserves_terminal_status(tmp_path: Path) -> None:
    _register(tmp_path, child_session_id="child-1", lane_id="lane-a")
    second = _register(tmp_path, child_session_id="child-1", lane_id="lane-a", role="exploit")

    assert second["lane_id"] == "lane-a"
    assert second["role"] == "exploit"
    assert second["status"] == "active"

    with pytest.raises(ValueError, match=r"lane_id.*immutable"):
        _register(tmp_path, child_session_id="child-1", lane_id="lane-b")

    sessions.mark_session_stopped(tmp_path, "child-1", reason="done")
    third = _register(tmp_path, child_session_id="child-1", lane_id="lane-a")

    assert third["status"] == "stopped"
    assert third["lane_id"] == "lane-a"


def test_mark_session_stopped_returns_none_for_unknown(tmp_path: Path) -> None:
    assert sessions.mark_session_stopped(tmp_path, "ghost") is None
    assert sessions.mark_session_stopped(tmp_path, "") is None


def test_mark_session_stopped_records_reason(tmp_path: Path) -> None:
    _register(tmp_path, child_session_id="child-1")
    stopped = sessions.mark_session_stopped(tmp_path, "child-1", reason="lane complete")

    assert stopped is not None
    assert stopped["status"] == "stopped"
    assert stopped["stopped_at"]
    assert stopped["stop_reason"] == "lane complete"


def test_list_active_children_filters_status_and_parent(tmp_path: Path) -> None:
    _register(tmp_path, parent_session_id="p-1", child_session_id="c-1")
    _register(tmp_path, parent_session_id="p-1", child_session_id="c-2")
    _register(tmp_path, parent_session_id="p-2", child_session_id="c-3")
    sessions.mark_session_stopped(tmp_path, "c-2")

    all_active = {item["session_id"] for item in sessions.list_active_children(tmp_path)}
    assert all_active == {"c-1", "c-3"}

    under_p1 = {item["session_id"] for item in sessions.list_active_children(tmp_path, "p-1")}
    assert under_p1 == {"c-1"}


def test_malformed_document_fails_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "sessions.json").write_text("{broken", encoding="utf-8")

    with pytest.raises(ValueError, match="unreadable or corrupt"):
        sessions.load_sessions(tmp_path)
    with pytest.raises(ValueError, match="unreadable or corrupt"):
        sessions.get_session(tmp_path, "child-1")
    with pytest.raises(ValueError, match="unreadable or corrupt"):
        _register(tmp_path, child_session_id="child-1")


def test_incompatible_schema_fails_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "sessions.json").write_text(
        json.dumps({"schema_version": 99, "sessions": {"child-1": {"session_id": "child-1"}}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="invalid schema_version"):
        sessions.load_sessions(tmp_path)


def test_corrupt_entry_fails_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "sessions.json").write_text(
        json.dumps({"schema_version": 1, "sessions": {"child-1": "not-a-dict"}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="malformed session entries"):
        sessions.load_sessions(tmp_path)


def test_concurrent_registrations_are_all_recorded(tmp_path: Path) -> None:
    total = 24
    barrier = threading.Barrier(total)
    errors: list[Exception] = []

    def worker(index: int) -> None:
        try:
            barrier.wait(timeout=30)
            sessions.register_child_session(
                tmp_path,
                parent_session_id="parent-1",
                child_session_id=f"child-{index}",
                lane_id=f"lane-{index}",
            )
        except Exception as exc:  # pragma: no cover - captured for assertion
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=total) as pool:
        list(pool.map(worker, range(total)))

    assert errors == []
    recorded = sessions.load_sessions(tmp_path)
    assert {f"child-{index}" for index in range(total)} <= set(recorded)
    assert len(sessions.list_active_children(tmp_path, "parent-1")) == total


def test_concurrent_stop_and_register_do_not_lose_state(tmp_path: Path) -> None:
    for index in range(12):
        _register(tmp_path, child_session_id=f"child-{index}")

    def stopper(index: int) -> None:
        sessions.mark_session_stopped(tmp_path, f"child-{index}")

    with ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(stopper, range(12)))

    assert sessions.list_active_children(tmp_path) == []
