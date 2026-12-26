"""Regression tests for path confinement, negative-confidence hints, skill binding, and RECON passive mode."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.violin_guard.core.engagement import (
    deferred,
    disposition_policy,
    dispositions,
    hypotheses,
    storage,
)
from plugins.violin_guard.core.engagement.phases import Phase
from plugins.violin_guard.core.schema_records import NegativeConfidenceModel
from plugins.violin_guard.core.skills import skill_receipts
from plugins.violin_guard.gates.hypothesis_gate import check_skill_binding
from plugins.violin_guard.handlers import ptt_gates


def test_resolve_confined_path_rejects_leaf_and_ancestor_symlinks_regardless_of_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = tmp_path / "eng"
    other_cwd = tmp_path / "other"
    other_cwd.mkdir()
    ev_dir = eng / "evidence" / "exploitation"
    ev_dir.mkdir(parents=True)
    poc = ev_dir / "poc.txt"
    poc.write_text("proof\n", encoding="utf-8")

    # Simulate a symlinked leaf inside evidence/ while CWD != eng.
    real_is_symlink = Path.is_symlink

    def fake_leaf_symlink(self: Path) -> bool:
        if self == poc:
            return True
        return real_is_symlink(self)

    monkeypatch.chdir(other_cwd)
    monkeypatch.setattr(Path, "is_symlink", fake_leaf_symlink)
    with pytest.raises(storage.ConfinedPathError) as exc_info:
        storage.resolve_confined_path(
            eng,
            "evidence/exploitation/poc.txt",
            subdir="evidence",
            reject_symlinks=True,
            require_regular_file=True,
        )
    assert exc_info.value.reason == "symlink"

    # Simulate a symlinked intermediate directory inside evidence/.
    def fake_dir_symlink(self: Path) -> bool:
        if self == ev_dir:
            return True
        return real_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_dir_symlink)
    errors = hypotheses.validate_hypothesis_record(
        {
            "title": "Test finding",
            "status": "Validated",
            "runtime_evidence": "evidence/exploitation/poc.txt",
        },
        engagement_dir=eng,
    )
    assert errors, "symlinked ancestor dir must be rejected when CWD != engagement_dir"
    assert deferred._artifact_exists_on_disk(eng, "evidence/exploitation/poc.txt") is None


def test_resolve_confined_path_rejects_cross_platform_absolute_and_escape(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    (eng / "evidence").mkdir(parents=True)
    for bad in ("/etc/passwd", "\\Windows\\System32", "C:\\secret.txt", "evidence/../../x.txt"):
        with pytest.raises(storage.ConfinedPathError) as exc_info:
            storage.resolve_confined_path(eng, bad, subdir="evidence")
        assert exc_info.value.reason in {"absolute", "escape"}


def test_negative_confidence_error_template_matches_pydantic_model(tmp_path: Path) -> None:
    ev_dir = tmp_path / "evidence" / "vuln-research"
    ev_dir.mkdir(parents=True)
    (ev_dir / "probe.txt").write_text("ok\n", encoding="utf-8")

    with pytest.raises(ValueError) as exc_info:
        dispositions._validate_batch(
            tmp_path,
            "coverage",
            [
                {
                    "key": "get /api/health",
                    "status": "tested",
                    "result_disposition": "negative",
                    "evidence_or_reason": "evidence/vuln-research/probe.txt",
                }
            ],
            {"get /api/health"},
            require_corroboration=False,
            allow_partial=False,
        )

    message = str(exc_info.value)
    assert "control_check" not in message
    assert "alternate_input_check" not in message
    assert "negative_evidence" not in message
    assert "scope_confirmed" not in message
    assert disposition_policy.NEGATIVE_CONFIDENCE_TEMPLATE in message
    parsed = json.loads(disposition_policy.NEGATIVE_CONFIDENCE_TEMPLATE)
    model = NegativeConfidenceModel.model_validate(parsed)
    assert model.target_reached is True
    assert model.checks_loaded is True
    assert model.meaningful_observations is True


def test_check_skill_binding_rejects_undelivered_and_tampered_digest(tmp_path: Path) -> None:
    content = "# pentest skill"
    res = skill_receipts.prepare_delivery(
        tmp_path,
        session_id="session-a",
        skill="pentest",
        content_digest=skill_receipts.skill_content_digest(content),
        phase="recon",
    )
    assert res.owner
    done = skill_receipts.complete_delivery(
        tmp_path,
        res,
        skill_receipts.SkillViewResult(True, content=content),
        delivered_turn_id="turn-1",
    )
    assert done is not None
    skill_receipts.bind_task(tmp_path, task_id="PT-001", delivery_id=done.id)

    # Tamper delivery digest.
    store_path = tmp_path / "state" / "skills.json"
    data = json.loads(store_path.read_text(encoding="utf-8"))
    data["deliveries"][done.id]["content_digest"] = "deadbeef"
    store_path.write_text(json.dumps(data), encoding="utf-8")

    tampered = check_skill_binding(tmp_path, "PT-001", "session-a", Phase.RECON)
    assert tampered.errors

    # Restore digest, flip delivery status away from "delivered".
    data["deliveries"][done.id]["content_digest"] = skill_receipts.skill_content_digest(content)
    data["deliveries"][done.id]["status"] = "pending"
    store_path.write_text(json.dumps(data), encoding="utf-8")

    pending = check_skill_binding(tmp_path, "PT-001", "session-a", Phase.RECON)
    assert pending.errors


def test_recon_exit_missing_honors_passive_recon_mode(tmp_path: Path) -> None:
    scope_dir = tmp_path / "scope"
    scope_dir.mkdir(parents=True)
    (scope_dir / "scope.yaml").write_text(
        "mode: passive-recon\n"
        "engagement:\n"
        "  name: passive-test\n"
        "  assessment_depth: standard\n"
        "targets:\n"
        "  urls:\n"
        "    - https://example.test\n",
        encoding="utf-8",
    )
    recon_dir = tmp_path / "evidence" / "recon"
    recon_dir.mkdir(parents=True)
    (recon_dir / "dns.txt").write_text("example.test A 192.0.2.1\n", encoding="utf-8")
    (recon_dir / "robots.txt").write_text("User-agent: *\n", encoding="utf-8")
    (recon_dir / "bundle.js").write_text("// bundle\n", encoding="utf-8")
    (recon_dir / "routes.txt").write_text("GET /\n", encoding="utf-8")
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "ptt.md").write_text(
        "## Phase: RECON\n- [~] PT-001: DNS check\n- [ ] PT-002: Metadata check\n",
        encoding="utf-8",
    )

    missing = ptt_gates.recon_exit_missing(tmp_path)
    joined = "\n".join(missing)
    assert "port/service/TLS/protection discovery" not in joined
    assert "non-REST/RPC/agent surface probe" not in joined
    assert "architectural component inventory" not in joined


def test_recon_exit_missing_rejects_invalid_assessment_depth(tmp_path: Path) -> None:
    scope_dir = tmp_path / "scope"
    scope_dir.mkdir(parents=True)
    (scope_dir / "scope.yaml").write_text(
        "engagement:\n"
        "  name: bad-depth\n"
        "  assessment_depth: exhaustive\n"
        "targets:\n"
        "  urls:\n"
        "    - https://example.test\n",
        encoding="utf-8",
    )
    missing = ptt_gates.recon_exit_missing(tmp_path)
    assert any("assessment_depth" in item for item in missing)
