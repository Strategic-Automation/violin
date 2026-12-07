"""Remote URL path segments are not local engagement directories (#278).

The cross-engagement check must keep rejecting local paths that name a foreign
engagement directory while ignoring an HTTP(S) URL whose path happens to contain
an ``engagements/<name>`` segment. Single and burst execution share the check.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard import handlers as service
from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.gates.command import (
    CheckCommandArgs,
    check_command,
    check_cross_engagement_paths,
)
from tests.guard.handlers._burst_helpers import _patch_burst
from tests.guard.handlers._burst_helpers import (
    eng as eng,  # noqa: F401  (pytest fixture)
)
from tests.guard.receipt_fixture import bind_active_task


def _active_engagement(tmp_path: Path) -> Path:
    engagement = tmp_path / "engagements" / "active"
    assert bootstrap.init_engagement(engagement, host="10.10.10.10") == 0
    scope = engagement / "scope" / "scope.yaml"
    scope.write_text(
        scope.read_text(encoding="utf-8").replace("confirmed: false", "confirmed: true"),
        encoding="utf-8",
    )
    ptt_path = engagement / "state" / "ptt.md"
    ptt_path.write_text(
        ptt_path.read_text(encoding="utf-8").replace("| PT-010 | [ ] |", "| PT-010 | [~] |"),
        encoding="utf-8",
    )
    bind_active_task(engagement, "isolation-test")
    return engagement


def test_url_path_segment_is_not_treated_as_a_foreign_engagement(tmp_path: Path) -> None:
    active = _active_engagement(tmp_path)

    result = check_cross_engagement_paths("curl https://target.example/engagements/admin", active)

    assert result.errors == []


def test_control_url_without_engagement_segment_still_passes(tmp_path: Path) -> None:
    active = _active_engagement(tmp_path)

    assert check_cross_engagement_paths("curl https://target.example/x/y", active).errors == []


@pytest.mark.parametrize("path_style", ["posix", "windows"])
def test_local_path_to_foreign_engagement_is_still_blocked(tmp_path: Path, path_style: str) -> None:
    active = _active_engagement(tmp_path)
    foreign = (
        "/violin/engagements/foreign-eng/evidence/recon/output.txt"
        if path_style == "posix"
        else r"C:\violin\engagements\foreign-eng\evidence\recon\output.txt"
    )

    result = check_cross_engagement_paths(f"cat {foreign}", active)

    assert len(result.errors) == 1
    assert "cross-engagement path access blocked" in result.errors[0]
    assert "foreign-eng" in result.errors[0]


def test_command_gate_allows_url_path_segment(tmp_path: Path) -> None:
    active = _active_engagement(tmp_path)

    result = check_command(
        CheckCommandArgs(
            command="curl https://10.10.10.10/engagements/admin",
            phase="RECON",
            eng_dir=str(active),
            session_id="isolation-test",
        )
    )

    assert not any("cross-engagement path access blocked" in error for error in result.errors)


def test_command_gate_still_blocks_local_foreign_path(tmp_path: Path) -> None:
    active = _active_engagement(tmp_path)

    result = check_command(
        CheckCommandArgs(
            command="cat /violin/engagements/foreign-eng/evidence/recon/output.txt",
            phase="RECON",
            eng_dir=str(active),
            session_id="isolation-test",
        )
    )

    assert any("cross-engagement path access blocked" in error for error in result.errors)


def test_burst_allows_url_path_segment(eng, monkeypatch) -> None:
    _patch_burst(monkeypatch, str(eng))

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "commands": ["curl https://10.10.10.10/engagements/admin"],
                "session_id": "ts",
                "target": "10.10.10.10",
            }
        )
    )

    assert "cross-engagement" not in data.get("reason", "")
    assert data["status"] in {"batch_complete", "batch_stopped"}, data


def test_burst_still_blocks_local_foreign_path(eng, monkeypatch) -> None:
    _patch_burst(monkeypatch, str(eng))

    data = json.loads(
        service.handle_exec_burst(
            {
                "eng_dir": str(eng),
                "phase": "recon",
                "commands": ["cat /violin/engagements/foreign-eng/evidence/recon/output.txt"],
                "session_id": "ts",
                "target": "10.10.10.10",
            }
        )
    )

    assert data["status"] == "denied"
    assert "cross-engagement path access blocked" in data["reason"]
