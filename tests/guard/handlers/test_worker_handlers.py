"""Tests for the guarded async worker tools.

Covers schema strictness, the fail-closed role allowlists, every spawn gate
(scope/phase/task/hypothesis/cap) rejecting before a lane file exists, the
non-blocking happy seed path, status/steer/cancel/collect, forged/unknown/
traversal lane ids, and the unavailable-service contract.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from plugins.violin_guard.core.engagement import bootstrap, state
from plugins.violin_guard.core.schema_workers import (
    FORBIDDEN_TOOLSETS,
    ROLE_TOOLSETS,
    WORKER_CANCEL_SCHEMA,
    WORKER_COLLECT_SCHEMA,
    WORKER_SPAWN_SCHEMA,
    WORKER_STATUS_SCHEMA,
    WORKER_STEER_SCHEMA,
    WorkerCancelArgsModel,
    WorkerCollectArgsModel,
    WorkerSpawnArgsModel,
    WorkerStatusArgsModel,
    WorkerSteerArgsModel,
)
from plugins.violin_guard.handlers import worker_handlers

# ---------------------------------------------------------------------------
# Test doubles
# ---------------------------------------------------------------------------

_FORBIDDEN = ("terminal", "browser", "clarify", "delegation")


class _Handle:
    def __init__(self, subagent_id: str = "sa-1", child_session_id: str = "child-1") -> None:
        self.contract_version = 1
        self.subagent_id = subagent_id
        self.parent_session_id = "parent-session"
        self.correlation_id = None
        self.created_at = 0.0
        self.provider = None
        self.model = None
        self.role = "researcher"
        self.depth = 1
        self.capability = "root"
        self.child_session_id = child_session_id

    def to_dict(self) -> dict:
        return {
            "contract_version": self.contract_version,
            "subagent_id": self.subagent_id,
            "parent_session_id": self.parent_session_id,
            "correlation_id": self.correlation_id,
            "created_at": self.created_at,
            "provider": self.provider,
            "model": self.model,
            "role": self.role,
            "depth": self.depth,
            "capability": self.capability,
        }


class FakeService:
    """Minimal SubagentLifecycleService test double."""

    def __init__(self, *, ready: bool = True, steer_ok: bool = True) -> None:
        self.launched: list[dict] = []
        self.steered: list[str] = []
        self.cancelled: list[str] = []
        self.waited: list[float | None] = []
        self.ready = ready
        self.steer_ok = steer_ok

    def launch(self, request):
        self.launched.append(dict(request))
        return _Handle()

    def status(self, handle):
        return SimpleNamespace(state="RUNNING", updated_at=1.0, diagnostic=None)

    def steer(self, handle, text: str) -> bool:
        self.steered.append(text)
        return self.steer_ok

    def cancel(self, handle, *, reason: str):
        self.cancelled.append(reason)
        return SimpleNamespace(
            accepted=True,
            already_terminal=False,
            unknown_handle=False,
            unsupported=False,
            state="CANCELLED",
        )

    def result(self, handle):
        return SimpleNamespace(
            ready=self.ready,
            terminal_state="SUCCEEDED",
            state="SUCCEEDED",
            success=True,
            summary="done",
            error_classification=None,
        )

    def wait(self, handle, *, timeout_seconds=None):
        self.waited.append(timeout_seconds)
        return SimpleNamespace(state="SUCCEEDED", completed=True, timed_out=False, diagnostic=None)


@pytest.fixture(autouse=True)
def _reset_resolver():
    worker_handlers.set_subagent_lifecycle_resolver(None)
    yield
    worker_handlers.set_subagent_lifecycle_resolver(None)


@pytest.fixture
def eng(tmp_path: Path) -> Path:
    d = tmp_path / "10.10.10.10-2026-07-08"
    assert bootstrap.init_engagement(str(d), host="10.10.10.10") == 0
    scope = d / "scope" / "scope.yaml"
    scope.write_text(
        scope.read_text(encoding="utf-8").replace("confirmed: false", "confirmed: true"),
        encoding="utf-8",
        newline="\n",
    )
    (d / "state" / "ptt.md").write_text(
        "## Phase: RECON\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Recon the target | |\n",
        encoding="utf-8",
        newline="\n",
    )
    (d / "hypotheses.md").write_text(
        "# Hypothesis Board\n\n## Active Theories\n\n### H-001: webserver\n\n- **Status:** Candidate\n",
        encoding="utf-8",
        newline="\n",
    )
    state.record_session_id(d, "parent-session")
    return d


def _invoke(handler, args: dict, **kwargs) -> dict:
    return json.loads(handler(args, **kwargs))


def _spawn_args(eng: Path, **overrides) -> dict:
    args = {
        "eng_dir": str(eng),
        "role": "researcher",
        "task_id": "PT-001",
        "phase": "recon",
        "goal": "Enumerate the web surface",
        "lane_id": "lane-recon",
    }
    args.update(overrides)
    return args


def _lane_files(eng: Path) -> list[Path]:
    lanes = eng / "state" / "lanes"
    return list(lanes.glob("*.json")) if lanes.exists() else []


# ---------------------------------------------------------------------------
# Schema strictness and role policy
# ---------------------------------------------------------------------------


def test_spawn_schema_forbids_extra_and_requires_role_literal():
    WorkerSpawnArgsModel.model_validate(_spawn_args(Path("/tmp/x")))
    with pytest.raises(ValidationError):
        WorkerSpawnArgsModel.model_validate({**_spawn_args(Path("/tmp/x")), "sneaky": 1})
    with pytest.raises(ValidationError):
        WorkerSpawnArgsModel.model_validate({**_spawn_args(Path("/tmp/x")), "role": "hacker"})
    with pytest.raises(ValidationError):
        WorkerSpawnArgsModel.model_validate({**_spawn_args(Path("/tmp/x")), "task_id": "nope"})


def test_all_schemas_forbid_extra_fields():
    cases = [
        (WorkerStatusArgsModel, {"eng_dir": ".", "lane_id": "lane-1"}),
        (WorkerSteerArgsModel, {"eng_dir": ".", "lane_id": "lane-1", "message": "go"}),
        (WorkerCancelArgsModel, {"eng_dir": ".", "lane_id": "lane-1", "reason": "stop"}),
        (WorkerCollectArgsModel, {"eng_dir": ".", "lane_id": "lane-1"}),
    ]
    for model, base in cases:
        model.model_validate(base)
        with pytest.raises(ValidationError):
            model.model_validate({**base, "extra": True})


def test_collect_timeout_bounds():
    WorkerCollectArgsModel.model_validate(
        {"eng_dir": ".", "lane_id": "lane-1", "timeout_seconds": 300.0}
    )
    for bad in (-1.0, 300.1, float("inf")):
        with pytest.raises(ValidationError):
            WorkerCollectArgsModel.model_validate(
                {"eng_dir": ".", "lane_id": "lane-1", "timeout_seconds": bad}
            )


def test_schemas_export_with_names():
    assert WORKER_SPAWN_SCHEMA["name"] == "violin_worker_spawn"
    assert WORKER_STATUS_SCHEMA["name"] == "violin_worker_status"
    assert WORKER_STEER_SCHEMA["name"] == "violin_worker_steer"
    assert WORKER_CANCEL_SCHEMA["name"] == "violin_worker_cancel"
    assert WORKER_COLLECT_SCHEMA["name"] == "violin_worker_collect"
    for schema in (
        WORKER_SPAWN_SCHEMA,
        WORKER_STATUS_SCHEMA,
        WORKER_STEER_SCHEMA,
        WORKER_CANCEL_SCHEMA,
        WORKER_COLLECT_SCHEMA,
    ):
        # Unknown keys are refused by our validator (invalid_arguments, extra_forbidden)
        # rather than by the host aborting the call, so the schema stays permissive.
        assert schema["parameters"].get("additionalProperties") is True
        assert WorkerSpawnArgsModel.model_config.get("extra") == "forbid"


def test_role_allowlists_exclude_forbidden_toolsets():
    for role, toolsets in ROLE_TOOLSETS.items():
        assert not (set(toolsets) & set(_FORBIDDEN)), role
        assert "file" in toolsets
    assert "violin_guard" in ROLE_TOOLSETS["prober"]
    assert "violin_guard" not in ROLE_TOOLSETS["researcher"]


# ---------------------------------------------------------------------------
# Spawn gates reject before any lane file exists
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"phase": "NOT_A_PHASE"},
        {"task_id": "PT-999"},
        {"hypothesis_id": "H-999"},
        {"role": "hacker"},
    ],
)
def test_spawn_rejects_bad_inputs_before_lane_file(eng, overrides):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)

    result = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng, **overrides))

    assert result["status"] == "denied"
    assert service.launched == []
    assert _lane_files(eng) == []


def test_spawn_rejects_mismatched_phase_for_bound_task(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    # Overwrite the PTT so the task lives under a different phase.
    (eng / "state" / "ptt.md").write_text(
        "## Phase: EXPLOITATION\n\n"
        "| ID | Status | Task | Notes |\n"
        "|---|---|---|---|\n"
        "| PT-001 | [~] | Exploit | |\n",
        encoding="utf-8",
        newline="\n",
    )
    result = _invoke(
        worker_handlers.handle_worker_spawn, _spawn_args(eng, phase="recon", task_id="PT-001")
    )
    assert result["status"] == "denied"
    assert service.launched == []
    assert _lane_files(eng) == []


def test_spawn_rejects_invalid_scope(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    scope = eng / "scope" / "scope.yaml"
    scope.write_text(
        scope.read_text(encoding="utf-8").replace("confirmed: true", "confirmed: false"),
        encoding="utf-8",
        newline="\n",
    )
    result = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng))
    assert result["status"] == "denied"
    assert service.launched == []
    assert _lane_files(eng) == []


def test_spawn_rejects_when_cap_reached(eng):
    scope = eng / "scope" / "scope.yaml"
    scope.write_text(
        scope.read_text(encoding="utf-8") + "execution:\n  max_concurrent_workers: 1\n",
        encoding="utf-8",
        newline="\n",
    )
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)

    first = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng, lane_id="lane-1"))
    assert first["status"] == "spawned"

    second = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng, lane_id="lane-2"))
    assert second["status"] == "denied"
    assert len(service.launched) == 1
    assert {p.name for p in _lane_files(eng)} == {"lane-1.json"}


# ---------------------------------------------------------------------------
# Happy path: non-blocking spawn persists the handle
# ---------------------------------------------------------------------------


def test_spawn_is_nonblocking_and_persists_handle(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)

    result = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng))

    assert result["status"] == "spawned"
    assert result["lane_id"] == "lane-recon"
    assert result["subagent_id"] == "sa-1"
    assert result["allowed_toolsets"] == ["file", "web"]
    # Non-blocking: launch happened, no wait/result call was made.
    assert len(service.launched) == 1
    assert service.waited == []
    request = service.launched[0]
    assert request["correlation_id"] == "lane-recon"
    assert request["role"] == "leaf"
    assert request["metadata"]["violin_role"] == "researcher"
    assert set(request["allowed_toolsets"]) == {"file", "web"}
    for toolsets in worker_handlers.ROLE_TOOLSETS.values():
        assert set(toolsets).isdisjoint(FORBIDDEN_TOOLSETS)
    assert request["allowed_toolsets"] == ("file", "web")

    record = json.loads((eng / "state" / "lanes" / "lane-recon.json").read_text(encoding="utf-8"))
    assert record["schema_version"] == 1
    assert record["lane_id"] == "lane-recon"
    assert record["status"] == "active"
    assert record["subagent_id"] == "sa-1"
    assert record["handle"]["subagent_id"] == "sa-1"


def test_spawn_generates_lane_id_when_omitted(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    result = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng, lane_id=""))
    assert result["status"] == "spawned"
    assert result["lane_id"].startswith("lane-")
    assert (eng / "state" / "lanes" / f"{result['lane_id']}.json").exists()


def test_prober_role_gets_violin_guard(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    result = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng, role="prober"))
    assert result["status"] == "spawned"
    assert result["allowed_toolsets"] == ["violin_guard", "file", "web"]


# ---------------------------------------------------------------------------
# status / steer / cancel / collect
# ---------------------------------------------------------------------------


def _spawned(eng) -> tuple[FakeService, str]:
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    result = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng))
    assert result["status"] == "spawned"
    return service, result["lane_id"]


def test_status_happy_path(eng):
    _service, lane_id = _spawned(eng)
    result = _invoke(
        worker_handlers.handle_worker_status, {"eng_dir": str(eng), "lane_id": lane_id}
    )
    assert result["status"] == "ok"
    assert result["state"] == "RUNNING"
    assert result["subagent_id"] == "sa-1"


def test_steer_happy_path(eng):
    service, lane_id = _spawned(eng)
    result = _invoke(
        worker_handlers.handle_worker_steer,
        {"eng_dir": str(eng), "lane_id": lane_id, "message": "focus on /admin"},
    )
    assert result["status"] == "ok"
    assert result["steered"] is True
    assert service.steered == ["focus on /admin"]


def test_cancel_marks_lane_stopped(eng):
    service, lane_id = _spawned(eng)
    result = _invoke(
        worker_handlers.handle_worker_cancel,
        {"eng_dir": str(eng), "lane_id": lane_id, "reason": "done"},
    )
    assert result["status"] == "cancelled"
    assert result["accepted"] is True
    assert result["state"] == "CANCELLED"
    assert service.cancelled == ["done"]
    record = json.loads((eng / "state" / "lanes" / f"{lane_id}.json").read_text(encoding="utf-8"))
    assert record["status"] == "stopped"
    assert record["stop_reason"] == "done"


def test_collect_ready_returns_result_and_stops_lane(eng):
    _service, lane_id = _spawned(eng)
    result = _invoke(
        worker_handlers.handle_worker_collect,
        {"eng_dir": str(eng), "lane_id": lane_id, "timeout_seconds": 5.0},
    )
    assert result["status"] == "ok"
    assert result["ready"] is True
    assert result["summary"] == "done"
    record = json.loads((eng / "state" / "lanes" / f"{lane_id}.json").read_text(encoding="utf-8"))
    assert record["status"] == "stopped"


def test_collect_not_ready_is_clean(eng):
    service = FakeService(ready=False)
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    spawn = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng))
    lane_id = spawn["lane_id"]
    result = _invoke(
        worker_handlers.handle_worker_collect,
        {"eng_dir": str(eng), "lane_id": lane_id, "timeout_seconds": 0.0},
    )
    assert result["status"] == "pending"
    assert result["ready"] is False
    assert service.waited == []  # timeout 0 -> no wait
    record = json.loads((eng / "state" / "lanes" / f"{lane_id}.json").read_text(encoding="utf-8"))
    assert record["status"] == "active"


def test_collect_waits_when_timeout_positive(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    spawn = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng))
    _invoke(
        worker_handlers.handle_worker_collect,
        {"eng_dir": str(eng), "lane_id": spawn["lane_id"], "timeout_seconds": 12.5},
    )
    assert service.waited == [12.5]


# ---------------------------------------------------------------------------
# Fail-closed lane verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_lane", ["../../etc/passwd", "..", "lane-1/../x", ".hidden", "-bad"])
def test_traversal_and_forged_lane_ids_rejected(eng, bad_lane):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    result = _invoke(
        worker_handlers.handle_worker_status, {"eng_dir": str(eng), "lane_id": bad_lane}
    )
    assert result["status"] == "denied"


def test_unknown_lane_rejected(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    result = _invoke(
        worker_handlers.handle_worker_status, {"eng_dir": str(eng), "lane_id": "lane-missing"}
    )
    assert result["status"] == "denied"


def test_corrupt_lane_record_rejected(eng):
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    spawn = _invoke(worker_handlers.handle_worker_spawn, _spawn_args(eng))
    lane_path = eng / "state" / "lanes" / f"{spawn['lane_id']}.json"
    lane_path.write_text("{not json", encoding="utf-8", newline="\n")
    result = _invoke(
        worker_handlers.handle_worker_status,
        {"eng_dir": str(eng), "lane_id": spawn["lane_id"]},
    )
    assert result["status"] == "denied"


def test_lane_handle_never_trusted_from_args(eng):
    """A forged handle supplied in args is ignored; only the lane record is used."""
    service = FakeService()
    worker_handlers.set_subagent_lifecycle_resolver(lambda: service)
    result = _invoke(
        worker_handlers.handle_worker_steer,
        {
            "eng_dir": str(eng),
            "lane_id": "lane-missing",
            "message": "hi",
            "handle": {"subagent_id": "forged"},
        },
    )
    assert result["status"] == "denied"
    assert service.steered == []


# ---------------------------------------------------------------------------
# Service availability
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "handler,args",
    [
        (
            worker_handlers.handle_worker_spawn,
            {
                "eng_dir": ".",
                "role": "researcher",
                "task_id": "PT-001",
                "phase": "recon",
                "goal": "x",
            },
        ),
        (worker_handlers.handle_worker_status, {"eng_dir": ".", "lane_id": "lane-1"}),
        (
            worker_handlers.handle_worker_steer,
            {"eng_dir": ".", "lane_id": "lane-1", "message": "x"},
        ),
        (
            worker_handlers.handle_worker_cancel,
            {"eng_dir": ".", "lane_id": "lane-1", "reason": "x"},
        ),
        (worker_handlers.handle_worker_collect, {"eng_dir": ".", "lane_id": "lane-1"}),
    ],
)
def test_missing_lifecycle_service_returns_unavailable(handler, args):
    result = _invoke(handler, args)
    assert result["status"] == "unavailable"
    assert "lifecycle" in result["error"]


def test_explicit_kwarg_service_is_used(eng):
    service = FakeService()
    result = _invoke(
        worker_handlers.handle_worker_status,
        {"eng_dir": str(eng), "lane_id": "lane-missing"},
        subagent_lifecycle=service,
    )
    # Service present (so not "unavailable"); unknown lane still denied.
    assert result["status"] == "denied"


def test_worker_tool_specs_surface():
    from plugins.violin_guard.registry import TOOL_DEFINITIONS

    names = [tool.name for tool in TOOL_DEFINITIONS if tool.name.startswith("violin_worker_")]
    assert names == [
        "violin_worker_spawn",
        "violin_worker_status",
        "violin_worker_steer",
        "violin_worker_cancel",
        "violin_worker_collect",
    ]
