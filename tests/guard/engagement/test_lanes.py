"""Tests for lane-partitioned runtime state, PTT ownership, and cross-lane isolation (#348)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import ptt, runtime, state
from plugins.violin_guard.core.runtime_state import RuntimeStateError
from plugins.violin_guard.handlers import target_handlers


def _init_ptt(eng: Path) -> Path:
    state_dir = eng / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    ptt_path = state_dir / "ptt.md"
    ptt_path.write_text(
        "# Pentesting Task Tree\n\n"
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Default recon | |\n"
        "| PT-002 | [~] | Lane A recon | |\n"
        "| PT-003 | [~] | Lane B recon | |\n"
        "| PT-004 | [ ] | Unassigned | |\n",
        encoding="utf-8",
        newline="\n",
    )
    return ptt_path


def test_v1_runtime_state_loads_cleanly(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    state_dir = eng / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "runtime.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "sync": {
                    "credit": 4,
                    "reservations": {},
                    "pending": None,
                    "rebind_audit": [],
                    "execution_accounts": {},
                },
                "counts": {"commands": 3, "messages": 2, "last_check": None, "execution_ids": []},
                "heartbeat": {"pending": False, "reason": None, "created_at": None},
            }
        ),
        encoding="utf-8",
    )
    loaded = state._read_runtime(eng)
    assert loaded.sync.credit == 4
    assert loaded.counts.commands == 3
    assert loaded.lanes == {}


def test_two_lanes_isolate_sync_and_aggregate_global_counts(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    state.register_lane(eng, lane_id="lane-a", session_id="s-a", task_id="PT-002", role="prober")
    state.register_lane(eng, lane_id="lane-b", session_id="s-b", task_id="PT-003", role="prober")

    res_a = state.reserve_sync_credit(eng, "RECON", 2, lane_id="lane-a")
    res_b = state.reserve_sync_credit(eng, "RECON", 3, lane_id="lane-b")
    assert res_a != res_b

    state.commit_execution_start(
        eng, "cmd-a", "RECON", "PT-002", "exec-a1", sync_reservation=res_a, lane_id="lane-a"
    )
    state.commit_execution_start(
        eng, "cmd-b", "RECON", "PT-003", "exec-b1", sync_reservation=res_b, lane_id="lane-b"
    )

    pending_a = state.get_pending_sync(eng, lane_id="lane-a")
    pending_b = state.get_pending_sync(eng, lane_id="lane-b")
    assert pending_a is not None and pending_a["ptt_task_id"] == "PT-002"
    assert pending_b is not None and pending_b["ptt_task_id"] == "PT-003"
    assert state.get_pending_sync(eng) is None
    assert state.read_counts(eng)["commands"] == 2

    # Unregistered/wrong lane cannot clear another lane's pending batch.
    with pytest.raises(ValueError):
        state.clear_pending_sync(eng, lane_id="lane-unknown")
    assert state.has_pending_sync(eng, lane_id="lane-a")

    state.release_reserved_sync_credit(eng, res_a, unstarted_count=1, lane_id="lane-a")
    state.clear_pending_sync(eng, lane_id="lane-a")
    assert not state.has_pending_sync(eng, lane_id="lane-a")
    assert state.has_pending_sync(eng, lane_id="lane-b")


def test_global_heartbeat_trips_across_lanes(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    state.register_lane(eng, lane_id="lane-a", session_id="s-a", task_id="PT-002", role="prober")
    for idx in range(runtime.COMMAND_INTERVAL):
        lane = "lane-a" if idx % 2 else state.DEFAULT_LANE
        task = "PT-002" if lane == "lane-a" else "PT-001"
        state.commit_execution_start(eng, f"cmd-{idx}", "RECON", task, f"exec-{idx}", lane_id=lane)
    assert state.read_counts(eng)["commands"] == runtime.COMMAND_INTERVAL
    assert state.has_heartbeat_pending(eng)


def test_validate_ptt_multi_lane_rejects_unowned_active_task(tmp_path: Path) -> None:
    ptt_path = _init_ptt(tmp_path / "eng")
    tasks = ptt.parse_ptt(ptt_path)
    assert ptt.validate_ptt(tasks).errors  # single-lane rejects 3 active rows
    assert not ptt.validate_ptt(tasks, owned_active_tasks={"PT-001", "PT-002", "PT-003"}).errors
    res = ptt.validate_ptt(tasks, owned_active_tasks={"PT-001", "PT-002"})
    assert any("PT-003" in err for err in res.errors)


def test_status_reports_active_lanes(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    _init_ptt(eng)
    state.register_lane(eng, lane_id="lane-a", session_id="s-a", task_id="PT-002", role="prober")
    payload = json.loads(target_handlers.handle_status({"eng_dir": str(eng)}))
    assert any(lane["lane_id"] == "lane-a" for lane in payload["active_lanes"])
    assert payload["lane"]["lane_id"] == "default"


def test_corrupt_runtime_state_still_fails_closed(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    (eng / "state" / "runtime.json").write_text('{"schema_version": 99}', encoding="utf-8")
    with pytest.raises(RuntimeStateError):
        state.read_counts(eng)
