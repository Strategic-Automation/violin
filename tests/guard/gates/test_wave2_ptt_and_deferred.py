"""Wave 2 regression tests for scope_policy leaf helpers, ptt_gates, and deferred locks."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import deferred, ptt, state
from plugins.violin_guard.core.engagement.scope_policy import extract_scope_target_lists
from plugins.violin_guard.handlers import ptt_gates


def test_extract_scope_target_lists_covers_canonical_and_legacy_keys() -> None:
    scope = {
        "targets": {
            "include": ["https://inc.example"],
            "hosts": ["legacy.example"],
            "hostnames": ["app.example"],
            "ips": ["10.0.0.1"],
            "ranges": ["10.1.0.0/24"],
            "roles": {
                "web": ["https://role-web.example"],
                "api": "api.example",
                "db": "10.2.0.5",
            },
        }
    }
    urls, domains, ips = extract_scope_target_lists(scope)
    assert "https://inc.example" in urls
    assert "https://role-web.example" in urls
    assert {"legacy.example", "app.example", "api.example"} <= set(domains)
    assert {"10.0.0.1", "10.1.0.0/24", "10.2.0.5"} <= set(ips)

    _, v6_domains, v6_ips = extract_scope_target_lists(
        {"targets": {"roles": {"v6host": "2001:db8::1", "v6net": "[2001:db8::]/32"}}}
    )
    assert v6_domains == []
    assert {"2001:db8::1", "[2001:db8::]/32"} <= set(v6_ips)


def test_ptt_gates_handles_corrupt_yaml_coverage_and_methodology_gates(tmp_path: Path) -> None:
    (tmp_path / "scope").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "scope" / "scope.yaml").write_text(
        "engagement:\n"
        "  audit_mode: true\n"
        "  require_methodology_gates: true\n"
        "authorized_parties: [owner]\n"
        "authorisation: {confirmed: true}\n"
        "rules_of_engagement: {allowed_actions: [vulnerability research]}\n"
        "targets: {domains: [target.example]}\n",
        encoding="utf-8",
    )
    (tmp_path / "state" / "coverage-matrix.yaml").write_text(":\n  - [unclosed\n", encoding="utf-8")
    (tmp_path / "state" / "methodology-gates.yaml").write_text(":\n  - [bad\n", encoding="utf-8")
    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-200 | [~] | Research | active |\n",
        encoding="utf-8",
    )
    (tmp_path / "hypotheses.md").write_text("# Hypotheses\n", encoding="utf-8")

    with pytest.raises(ValueError, match="invalid state/coverage-matrix.yaml"):
        ptt_gates._validate_phase_exit(tmp_path, "PT-200", "[x]")


def test_deferred_evaluate_reactivations_never_nests_ptt_and_deferred_locks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "scope").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "evidence" / "recon").mkdir(parents=True)
    (tmp_path / "evidence" / "recon" / "note.txt").write_text("evidence", encoding="utf-8")
    (tmp_path / "scope" / "scope.yaml").write_text(
        "engagement: {date: '2026-01-01'}\n"
        "authorized_parties: [owner]\n"
        "authorisation: {confirmed: true}\n"
        "rules_of_engagement: {allowed_actions: [vulnerability research]}\n"
        "targets: {domains: [target.example]}\n",
        encoding="utf-8",
    )
    (tmp_path / "state" / "ptt.md").write_text(
        "## Phase: VULN_RESEARCH\n\n| ID | Status | Task | Notes |\n|---|---|---|---|\n"
        "| PT-100 | [~] | Active | ok |\n",
        encoding="utf-8",
    )

    rec = deferred.record_deferred(
        tmp_path,
        task_id="PT-100",
        reason="awaiting artifact",
        activate_when={
            "capability": "required_artifact_available",
            "target": "evidence/recon/note.txt",
        },
        evidence=["evidence/recon/note.txt"],
    )

    held: list[str] = []
    nested_detected = False
    real_lock = state.lock_file

    @contextmanager
    def _track_lock(path: Path):
        nonlocal nested_detected
        name = Path(path).name
        if {"deferred.json", "ptt.md"}.issubset({*held, name}):
            nested_detected = True
        held.append(name)
        try:
            with real_lock(path):
                yield
        finally:
            held.pop()

    monkeypatch.setattr(state, "lock_file", _track_lock)
    monkeypatch.setattr(ptt, "lock_file", _track_lock)

    result = deferred.evaluate_reactivations(
        tmp_path,
        deferred_id=rec["id"],
        capability="required_artifact_available",
        evidence=["evidence/recon/note.txt"],
    )
    assert nested_detected is False
    assert len(result["reactivated"]) == 1
    assert result["reactivated"][0]["queued_task_id"] == f"PT-{rec['id']}"
