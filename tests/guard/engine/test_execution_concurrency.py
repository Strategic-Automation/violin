"""#351: engagement-wide target execution concurrency limiter."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil
import pytest

from plugins.violin_guard.engine import execution_concurrency


def _write_scope(eng: Path, body: str) -> None:
    scope_dir = eng / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    (scope_dir / "scope.yaml").write_text(body, encoding="utf-8")


def _dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    pid = proc.pid
    proc.wait(timeout=30)
    return pid


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


def test_default_when_scope_missing(tmp_path: Path) -> None:
    assert (
        execution_concurrency.read_max_concurrent_target_execs(tmp_path)
        == execution_concurrency.DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    )


@pytest.mark.parametrize(
    "body",
    [
        "engagement:\n  name: x\n",
        "execution: {}\n",
        "execution:\n  other: 1\n",
        "execution:\n  max_concurrent_target_execs: null\n",
    ],
)
def test_default_when_key_or_section_absent(tmp_path: Path, body: str) -> None:
    _write_scope(tmp_path, body)
    assert (
        execution_concurrency.read_max_concurrent_target_execs(tmp_path)
        == execution_concurrency.DEFAULT_MAX_CONCURRENT_TARGET_EXECS
    )


def test_reads_configured_value(tmp_path: Path) -> None:
    _write_scope(tmp_path, "execution:\n  max_concurrent_target_execs: 5\n")
    assert execution_concurrency.read_max_concurrent_target_execs(tmp_path) == 5


def test_boundary_values_are_accepted(tmp_path: Path) -> None:
    _write_scope(tmp_path, "execution:\n  max_concurrent_target_execs: 1\n")
    assert execution_concurrency.read_max_concurrent_target_execs(tmp_path) == 1
    _write_scope(tmp_path, "execution:\n  max_concurrent_target_execs: 32\n")
    assert execution_concurrency.read_max_concurrent_target_execs(tmp_path) == 32


@pytest.mark.parametrize("value", ["0", "-1", '"3"', "true", "3.0", "100", "false"])
def test_invalid_values_fail_closed(tmp_path: Path, value: str) -> None:
    _write_scope(tmp_path, f"execution:\n  max_concurrent_target_execs: {value}\n")
    with pytest.raises(ValueError):
        execution_concurrency.read_max_concurrent_target_execs(tmp_path)


def test_non_mapping_root_fails_closed(tmp_path: Path) -> None:
    _write_scope(tmp_path, "- not\n- a\n- mapping\n")
    with pytest.raises(ValueError):
        execution_concurrency.read_max_concurrent_target_execs(tmp_path)


# --------------------------------------------------------------------------- #
# Slot lifecycle
# --------------------------------------------------------------------------- #


def test_acquire_and_release(tmp_path: Path) -> None:
    slot = execution_concurrency.acquire_slot(
        tmp_path, execution_id="exec-1", target="10.0.0.1", lane_id="lane-a"
    )
    assert slot["execution_id"] == "exec-1"
    assert slot["target"] == "10.0.0.1"
    assert slot["lane_id"] == "lane-a"
    assert slot["pid"] is None

    assert [item["execution_id"] for item in execution_concurrency.active_slots(tmp_path)] == [
        "exec-1"
    ]
    assert execution_concurrency.release_slot(tmp_path, "exec-1") is True
    assert execution_concurrency.release_slot(tmp_path, "exec-1") is False
    assert execution_concurrency.active_slots(tmp_path) == []


def test_saturation_raises_and_does_not_mutate(tmp_path: Path) -> None:
    for index in range(3):
        execution_concurrency.acquire_slot(
            tmp_path,
            execution_id=f"exec-{index}",
            target="10.0.0.1",
            pid=os.getpid(),
            pid_create_time=psutil.Process().create_time(),
        )

    with pytest.raises(execution_concurrency.SlotLimitError) as excinfo:
        execution_concurrency.acquire_slot(tmp_path, execution_id="exec-4", target="10.0.0.2")

    error = excinfo.value
    assert error.code == "concurrency_limit_reached"
    assert error.active_count == 3
    assert error.limit == 3
    assert error.target == "10.0.0.2"
    assert len(execution_concurrency.active_slots(tmp_path)) == 3


def test_limit_override(tmp_path: Path) -> None:
    execution_concurrency.acquire_slot(tmp_path, execution_id="exec-1", target="t")
    with pytest.raises(execution_concurrency.SlotLimitError):
        execution_concurrency.acquire_slot(tmp_path, execution_id="exec-2", target="t", limit=1)


def test_duplicate_execution_id_is_rejected(tmp_path: Path) -> None:
    execution_concurrency.acquire_slot(tmp_path, execution_id="exec-1", target="t")
    with pytest.raises(ValueError, match="already holds a slot"):
        execution_concurrency.acquire_slot(tmp_path, execution_id="exec-1", target="t")


def test_blank_arguments_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="execution_id is required"):
        execution_concurrency.acquire_slot(tmp_path, execution_id="  ", target="t")
    with pytest.raises(ValueError, match="target is required"):
        execution_concurrency.acquire_slot(tmp_path, execution_id="exec-1", target="")


# --------------------------------------------------------------------------- #
# Reaping
# --------------------------------------------------------------------------- #


def test_stale_dead_pid_is_reaped(tmp_path: Path) -> None:
    execution_concurrency.acquire_slot(
        tmp_path, execution_id="exec-dead", target="t", pid=_dead_pid()
    )
    assert execution_concurrency.active_slots(tmp_path) == []


def test_live_pid_is_kept(tmp_path: Path) -> None:
    create_time = psutil.Process(os.getpid()).create_time()
    execution_concurrency.acquire_slot(
        tmp_path,
        execution_id="exec-live",
        target="t",
        pid=os.getpid(),
        pid_create_time=create_time,
    )
    assert [item["execution_id"] for item in execution_concurrency.active_slots(tmp_path)] == [
        "exec-live"
    ]


def test_pid_reuse_protection_via_create_time(tmp_path: Path) -> None:
    # pid is live but its create time does not match → the slot is a different
    # process reusing the pid and must be reaped.
    execution_concurrency.acquire_slot(
        tmp_path,
        execution_id="exec-reuse",
        target="t",
        pid=os.getpid(),
        pid_create_time=1.0,
    )
    assert execution_concurrency.active_slots(tmp_path) == []


def test_pre_spawn_reservation_survives_within_ttl(tmp_path: Path) -> None:
    execution_concurrency.acquire_slot(tmp_path, execution_id="exec-pending", target="t")
    assert len(execution_concurrency.active_slots(tmp_path)) == 1


def test_pre_spawn_reservation_reaped_after_ttl(tmp_path: Path) -> None:
    execution_concurrency.acquire_slot(tmp_path, execution_id="exec-pending", target="t")
    path = tmp_path / "state" / "target-slots.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["slots"]["exec-pending"]["acquired_at"] = "2000-01-01T00:00:00Z"
    path.write_text(json.dumps(data), encoding="utf-8")

    assert execution_concurrency.active_slots(tmp_path) == []


def test_active_slots_without_reap_returns_raw(tmp_path: Path) -> None:
    execution_concurrency.acquire_slot(
        tmp_path, execution_id="exec-dead", target="t", pid=_dead_pid()
    )
    assert len(execution_concurrency.active_slots(tmp_path, reap=False)) == 1


# --------------------------------------------------------------------------- #
# attach_slot_process
# --------------------------------------------------------------------------- #


def test_attach_slot_process_derives_create_time(tmp_path: Path) -> None:
    execution_concurrency.acquire_slot(tmp_path, execution_id="exec-1", target="t")
    attached = execution_concurrency.attach_slot_process(
        tmp_path, execution_id="exec-1", pid=os.getpid()
    )

    assert attached is not None
    assert attached["pid"] == os.getpid()
    assert attached["pid_create_time"] == pytest.approx(psutil.Process().create_time(), abs=1.0)


def test_attach_missing_slot_returns_none(tmp_path: Path) -> None:
    assert (
        execution_concurrency.attach_slot_process(tmp_path, execution_id="ghost", pid=os.getpid())
        is None
    )


# --------------------------------------------------------------------------- #
# slot_guard
# --------------------------------------------------------------------------- #


def test_slot_guard_releases_on_normal_exit(tmp_path: Path) -> None:
    with execution_concurrency.slot_guard(tmp_path, execution_id="exec-1", target="t") as lease:
        assert lease.execution_id == "exec-1"
        assert lease.detached is False
        assert len(execution_concurrency.active_slots(tmp_path)) == 1

    assert execution_concurrency.active_slots(tmp_path) == []


def test_slot_guard_releases_on_exception(tmp_path: Path) -> None:
    with (
        pytest.raises(RuntimeError, match="boom"),
        execution_concurrency.slot_guard(tmp_path, execution_id="exec-1", target="t"),
    ):
        raise RuntimeError("boom")

    assert execution_concurrency.active_slots(tmp_path) == []


def test_slot_guard_detach_keeps_slot(tmp_path: Path) -> None:
    with execution_concurrency.slot_guard(tmp_path, execution_id="exec-1", target="t") as lease:
        lease.detach()

    slots = execution_concurrency.active_slots(tmp_path)
    assert [item["execution_id"] for item in slots] == ["exec-1"]
    # The detached owner releases it later.
    assert execution_concurrency.release_slot(tmp_path, "exec-1") is True
    assert execution_concurrency.active_slots(tmp_path) == []


# --------------------------------------------------------------------------- #
# Concurrency safety
# --------------------------------------------------------------------------- #


def test_concurrent_acquire_respects_limit_without_leaks(tmp_path: Path) -> None:
    total = 20
    limit = 3
    barrier = threading.Barrier(total)
    acquired: list[str] = []
    rejected: list[str] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        try:
            barrier.wait(timeout=30)
            execution_concurrency.acquire_slot(
                tmp_path, execution_id=f"exec-{index}", target="t", limit=limit
            )
            with lock:
                acquired.append(f"exec-{index}")
        except execution_concurrency.SlotLimitError:
            with lock:
                rejected.append(f"exec-{index}")
        except Exception as exc:  # pragma: no cover - captured for assertion
            with lock:
                errors.append(exc)

    with ThreadPoolExecutor(max_workers=total) as pool:
        list(pool.map(worker, range(total)))

    assert errors == []
    assert len(acquired) == limit
    assert len(rejected) == total - limit
    remaining = execution_concurrency.active_slots(tmp_path)
    assert {item["execution_id"] for item in remaining} == set(acquired)

    for execution_id in acquired:
        execution_concurrency.release_slot(tmp_path, execution_id)
    assert execution_concurrency.active_slots(tmp_path) == []


def test_concurrent_acquire_duplicate_id_single_owner(tmp_path: Path) -> None:
    total = 8
    barrier = threading.Barrier(total)
    winners: list[str] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            barrier.wait(timeout=30)
            execution_concurrency.acquire_slot(tmp_path, execution_id="shared", target="t")
            with lock:
                winners.append("shared")
        except ValueError:
            pass
        except Exception as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    with ThreadPoolExecutor(max_workers=total) as pool:
        list(pool.map(lambda _: worker(), range(total)))

    assert errors == []
    assert winners == ["shared"]
