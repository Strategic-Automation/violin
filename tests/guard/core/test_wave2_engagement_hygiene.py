"""Wave 2 regression tests for inventory cycle breaking, continuity, and board logs."""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import (
    board_logs,
    business_logic_surfaces,
    continuity,
    credential_obligations,
    inventory_common,
    service_inventory,
)


def test_inventory_modules_import_without_circular_dependency() -> None:
    assert service_inventory.INVENTORY_RELATIVE_PATH is inventory_common.INVENTORY_RELATIVE_PATH
    assert service_inventory.canonical_host is inventory_common.canonical_host
    assert business_logic_surfaces.canonical_host is inventory_common.canonical_host
    assert callable(credential_obligations.credential_obligations)


def test_continuity_normalizes_url_target_and_skips_lock_when_missing(tmp_path: Path) -> None:
    (tmp_path / "scope").mkdir()
    (tmp_path / "scope" / "scope.yaml").write_text(
        "engagement:\n"
        "  date: '2026-08-01'\n"
        "targets:\n"
        "  in_scope_urls: ['https://Target.Example:8443/app']\n",
        encoding="utf-8",
    )
    assert continuity._derive_engagement_id(tmp_path, None) == "target.example-2026-08-01"

    result = continuity.verify_phase_summary(tmp_path)
    assert result["consistent"] is False
    assert not (tmp_path / "state" / "checkpoint.json.lock").exists()


def test_board_logs_strict_validation_preserves_entry_id_label(tmp_path: Path) -> None:
    board = tmp_path / "hypotheses.md"
    board.write_text(
        "# Hypotheses\n\n## Observations\n\n## Research Log\n\n## Decoy Trail\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"entries\[0\] \(OBS-009\).*"):
        board_logs.record_board_logs(
            board,
            [{"entry_kind": "observation", "id": "OBS-009", "source": 123, "detail": "non-str"}],
        )
