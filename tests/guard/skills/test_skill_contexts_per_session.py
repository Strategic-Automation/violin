"""#347: skill receipt schema v4 keeps one context generation per session."""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from plugins.violin_guard.core.skills import skill_receipt_store, skill_receipts
from plugins.violin_guard.core.skills.skill_receipts import (
    SkillViewResult,
    bind_task,
    binding_readiness,
    prepare_delivery,
)

_SKILL_CONTENT = "# Skill"


def _digest(content: str = _SKILL_CONTENT) -> str:
    return skill_receipts.skill_content_digest(content)


def _deliver(eng: Path, *, session_id: str, content: str = _SKILL_CONTENT):
    reservation = prepare_delivery(
        eng,
        session_id=session_id,
        skill="pentest",
        content_digest=_digest(content),
        phase="recon",
    )
    assert reservation.owner
    return skill_receipts.complete_delivery(
        eng, reservation, SkillViewResult(True, content=content)
    )


def _store(eng: Path) -> dict:
    return json.loads((eng / "state" / "skills.json").read_text(encoding="utf-8"))


def test_schema_version_is_four() -> None:
    assert skill_receipt_store._SCHEMA_VERSION == 4


def test_empty_document_seeds_one_context_for_the_session() -> None:
    empty = skill_receipt_store._empty("session-a", 0)
    assert empty["schema_version"] == 4
    assert empty["context"] == {"session_id": "session-a", "generation": 0}
    assert empty["contexts"]["session-a"]["generation"] == 0
    assert empty["contexts"]["session-a"]["parent_session_id"] is None

    assert skill_receipt_store._empty()["contexts"] == {}


def test_two_sessions_keep_independent_contexts(tmp_path: Path) -> None:
    first = _deliver(tmp_path, session_id="session-a")
    second = _deliver(tmp_path, session_id="session-b")

    data = _store(tmp_path)
    assert set(data["contexts"]) == {"session-a", "session-b"}
    assert data["contexts"]["session-a"]["generation"] == 0
    assert data["contexts"]["session-b"]["generation"] == 0
    assert first.context_generation == 0
    assert second.context_generation == 0
    assert first.id != second.id


def test_advancing_one_session_does_not_bump_another(tmp_path: Path) -> None:
    _deliver(tmp_path, session_id="session-a")
    _deliver(tmp_path, session_id="session-b")

    skill_receipt_store._mutate(
        tmp_path,
        lambda data: skill_receipt_store._advance_session_generation(data, "session-a"),
    )

    data = _store(tmp_path)
    assert data["contexts"]["session-a"]["generation"] == 1
    assert data["contexts"]["session-b"]["generation"] == 0

    # A fresh session-b delivery still lands at generation 0; session-a's new
    # delivery lands at its own advanced generation.
    fresh_b = _deliver(tmp_path, session_id="session-b", content="# Skill b2")
    fresh_a = _deliver(tmp_path, session_id="session-a", content="# Skill a2")
    assert fresh_b.context_generation == 0
    assert fresh_a.context_generation == 1
    assert fresh_a.id != fresh_b.id


def test_helpers_read_and_advance_only_the_named_session() -> None:
    data = skill_receipt_store._empty()
    skill_receipt_store._context(data, "session-a")
    skill_receipt_store._context(data, "session-b")

    assert skill_receipt_store._get_session_generation(data, "session-a") == 0
    assert skill_receipt_store._get_session_generation(data, "missing") is None

    assert skill_receipt_store._advance_session_generation(data, "session-a") == 1
    assert skill_receipt_store._get_session_generation(data, "session-a") == 1
    assert skill_receipt_store._get_session_generation(data, "session-b") == 0


def test_context_creates_missing_entry_with_parent(tmp_path: Path) -> None:
    data = skill_receipt_store._empty()
    session_id, generation = skill_receipt_store._context(data, "child", parent_session_id="parent")

    assert session_id == "child"
    assert generation == 0
    assert data["contexts"]["child"]["parent_session_id"] == "parent"


def test_store_keeps_files_independent_across_sessions(tmp_path: Path) -> None:
    delivered = _deliver(tmp_path, session_id="session-a")
    _deliver(tmp_path, session_id="session-b")

    # Advancing session-b at the store level leaves session-a's context intact.
    skill_receipt_store._mutate(
        tmp_path,
        lambda data: skill_receipt_store._advance_session_generation(data, "session-b"),
    )
    data = _store(tmp_path)
    assert data["contexts"]["session-a"]["generation"] == 0
    assert data["contexts"]["session-b"]["generation"] == 1
    assert data["deliveries"][delivered.id]["context_generation"] == 0


def test_public_binding_readiness_isolates_generations_per_session(tmp_path: Path) -> None:
    delivered = _deliver(tmp_path, session_id="session-a")
    skill_receipts.advance_context_generation(tmp_path, "session-b")
    bind_task(tmp_path, task_id="PT-001", delivery_id=delivered.id)

    binding, reason = binding_readiness(tmp_path, task_id="PT-001", session_id="session-a")
    assert reason is None
    assert binding is not None and binding["skill"] == "pentest"


def test_public_binding_readiness_fails_closed_without_session_context(tmp_path: Path) -> None:
    delivered = _deliver(tmp_path, session_id="session-a")
    bind_task(tmp_path, task_id="PT-001", delivery_id=delivered.id)

    data = _store(tmp_path)
    del data["contexts"]["session-a"]
    (tmp_path / "state" / "skills.json").write_text(json.dumps(data), encoding="utf-8")

    binding, reason = binding_readiness(tmp_path, task_id="PT-001", session_id="session-a")
    assert binding is None
    assert reason is not None and "context is missing" in reason


def test_hypothesis_gate_check_skill_binding_isolates_generations_per_session(
    tmp_path: Path,
) -> None:
    from plugins.violin_guard.core.engagement.phases import Phase
    from plugins.violin_guard.gates.hypothesis_gate import check_skill_binding

    delivered = _deliver(tmp_path, session_id="session-a")
    bind_task(tmp_path, task_id="PT-001", delivery_id=delivered.id)

    # Advancing a DIFFERENT session must not stale session-a's binding.
    skill_receipts.advance_context_generation(tmp_path, "session-b")
    assert not check_skill_binding(tmp_path, "PT-001", "session-a", Phase.RECON).errors

    # Advancing session-a's OWN context stales its binding.
    skill_receipts.advance_context_generation(tmp_path, "session-a")
    stale = check_skill_binding(tmp_path, "PT-001", "session-a", Phase.RECON)
    assert any("stale after context reset" in error for error in stale.errors)

    # A different session's id is rejected as cross-session ownership.
    cross = check_skill_binding(tmp_path, "PT-001", "session-b", Phase.RECON)
    assert any("different session" in error for error in cross.errors)


def test_hypothesis_gate_check_skill_binding_fails_closed_without_session_context(
    tmp_path: Path,
) -> None:
    from plugins.violin_guard.core.engagement.phases import Phase
    from plugins.violin_guard.gates.hypothesis_gate import check_skill_binding

    delivered = _deliver(tmp_path, session_id="session-a")
    bind_task(tmp_path, task_id="PT-001", delivery_id=delivered.id)

    data = _store(tmp_path)
    del data["contexts"]["session-a"]
    (tmp_path / "state" / "skills.json").write_text(json.dumps(data), encoding="utf-8")

    result = check_skill_binding(tmp_path, "PT-001", "session-a", Phase.RECON)
    assert any("context is missing" in error for error in result.errors)


def test_corrupt_contexts_recover_to_empty_v4(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "skills.json").write_text(
        json.dumps(
            {
                "schema_version": 4,
                "context": {"session_id": "session-a", "generation": 0},
                "contexts": {"session-a": {"generation": "bad"}},
                "deliveries": {},
            }
        ),
        encoding="utf-8",
    )

    reservation = skill_receipts.prepare_delivery(
        tmp_path,
        session_id="session-a",
        skill="pentest",
        content_digest=_digest(),
        phase="recon",
    )
    assert reservation.owner
    data = _store(tmp_path)
    assert data["schema_version"] == 4
    assert data["recovered_at"]


def test_v3_documents_are_recovered_not_reused(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "skills.json").write_text(
        json.dumps(
            {
                "schema_version": 3,
                "context": {"session_id": "session-a", "generation": 2},
                "deliveries": {"old": {"id": "old", "status": "delivered"}},
                "bindings": {"PT-001": {"delivery_id": "old"}},
            }
        ),
        encoding="utf-8",
    )

    binding, reason = binding_readiness(tmp_path, task_id="PT-001", session_id="session-a")
    assert binding is None
    assert reason is not None and "unavailable" in reason

    _deliver(tmp_path, session_id="session-a")
    assert _store(tmp_path)["schema_version"] == 4


def test_prune_bounds_contexts_keeping_newest() -> None:
    contexts = {
        f"session-{index:04d}": {
            "generation": 0,
            "parent_session_id": None,
            "updated_at": f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z",
        }
        for index in range(skill_receipt_store._MAX_CONTEXTS + 25)
    }
    data = {
        "deliveries": {},
        "bindings": {},
        "view_reservations": {},
        "contexts": contexts,
    }

    skill_receipt_store._prune(data)

    assert len(data["contexts"]) == skill_receipt_store._MAX_CONTEXTS
    # Oldest keys are dropped first.
    assert "session-0000" not in data["contexts"]
    assert f"session-{skill_receipt_store._MAX_CONTEXTS + 24:04d}" in data["contexts"]


def test_concurrent_deliveries_across_distinct_sessions(tmp_path: Path) -> None:
    total = 16
    barrier = threading.Barrier(total)
    errors: list[Exception] = []

    def worker(index: int) -> None:
        try:
            barrier.wait(timeout=30)
            _deliver(tmp_path, session_id=f"session-{index}", content=f"# Skill {index}")
        except Exception as exc:  # pragma: no cover - captured for assertion
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=total) as pool:
        list(pool.map(worker, range(total)))

    assert errors == []
    data = _store(tmp_path)
    assert {f"session-{index}" for index in range(total)} <= set(data["contexts"])
    assert all(data["contexts"][f"session-{index}"]["generation"] == 0 for index in range(total))
    delivered_sessions = {entry["session_id"] for entry in data["deliveries"].values()}
    assert delivered_sessions == {f"session-{index}" for index in range(total)}


def test_concurrent_deliveries_in_one_session_have_a_single_owner(tmp_path: Path) -> None:
    total = 12
    barrier = threading.Barrier(total)
    results: list = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait(timeout=30)
        reservation = prepare_delivery(
            tmp_path,
            session_id="shared-session",
            skill="pentest",
            content_digest=_digest(),
            phase="recon",
        )
        with lock:
            results.append(reservation)

    with ThreadPoolExecutor(max_workers=total) as pool:
        list(pool.map(lambda _: worker(), range(total)))

    assert sum(1 for item in results if item.owner) == 1
    assert len({item.id for item in results}) == 1
