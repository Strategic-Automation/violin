"""Regression test: disposition batch validation reports all entry errors at once."""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement.dispositions import _validate_batch


def test_validate_batch_collects_all_entry_errors(tmp_path: Path) -> None:
    with pytest.raises(ValueError) as exc_info:
        _validate_batch(
            tmp_path,
            "coverage",
            [
                {"key": "unknown-a", "status": "tested", "evidence_or_reason": "x"},
                {"key": "unknown-b", "status": "tested", "evidence_or_reason": "y"},
            ],
            {"get /ok"},
        )
    message = str(exc_info.value)
    assert "entries[0]" in message and "entries[1]" in message
