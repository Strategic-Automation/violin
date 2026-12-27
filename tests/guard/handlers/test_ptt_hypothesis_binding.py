"""PTT hypothesis binding validates existence before any reservation or mutation."""

import json

import pytest

from plugins.violin_guard.core.engagement import bootstrap, state
from plugins.violin_guard.handlers import ptt_handlers


@pytest.mark.parametrize("task_id", ["PT-010", "PT-030"])
@pytest.mark.parametrize("status", ["[~]", "[x]", "[-]"])
def test_missing_hypothesis_rejected_before_ptt_or_binding_mutation(
    tmp_path, monkeypatch, task_id, status
):
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    state.get_pending_sync(tmp_path)  # Acquire the normal read lock before the snapshot.
    before = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    def unexpected(*args, **kwargs):
        pytest.fail("invalid hypothesis must not reserve a skill or bind a task")

    monkeypatch.setattr(ptt_handlers, "_prepare_record_ptt_delivery", unexpected)
    monkeypatch.setattr(ptt_handlers, "bind_task", unexpected)
    result = json.loads(
        ptt_handlers.handle_record_ptt(
            {
                "eng_dir": str(tmp_path),
                "id": task_id,
                "status": status,
                "note": "Begin probe",
                "skill": "pentest",
                "technique": "probe",
                "hypothesis_id": "H-999",
            }
        )
    )
    assert result["status"] == "refused"
    assert "does not exist" in result["error"]
    assert "violin_record_hypothesis" in result["error"]
    after = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    assert after == before


@pytest.mark.parametrize(
    ("status", "expected_transition"),
    [("[~]", "start/update"), ("[x]", "close"), ("[-]", "cancel/close")],
)
def test_omitted_hypothesis_error_names_attempted_transition(tmp_path, status, expected_transition):
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    result = json.loads(
        ptt_handlers.handle_record_ptt(
            {
                "eng_dir": str(tmp_path),
                "id": "PT-030",
                "status": status,
                "note": "Close research task",
                "skill": "pentest",
                "technique": "probe",
            }
        )
    )
    assert result["status"] == "refused"
    assert "start, update, or close" in result["error"]
    assert f"attempted transition: {expected_transition}" in result["error"]
    assert "hypothesis_id='H-XXX'" in result["error"]


def test_existing_canonical_hypothesis_reaches_normal_skill_reservation(tmp_path, monkeypatch):
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    (tmp_path / "hypotheses.md").write_text(
        "# Hypotheses\n\n## Active Theories\n\n### H-001: Probe\n- Status: Candidate\n- Vulnerability Class: idor\n",
        encoding="utf-8",
    )
    captured = []
    monkeypatch.setattr(
        ptt_handlers,
        "_prepare_record_ptt_delivery",
        lambda *args, **_kwargs: captured.append(args) or (None, None, '{"status":"reserved"}'),
    )
    result = json.loads(
        ptt_handlers.handle_record_ptt(
            {
                "eng_dir": str(tmp_path),
                "id": "PT-030",
                "status": "[~]",
                "note": "Begin probe",
                "skill": "identity-auth",
                "technique": "probe",
                "hypothesis_id": "H-001",
            }
        )
    )
    assert result["status"] == "reserved"
    assert len(captured) == 1


def test_single_open_hypothesis_auto_links_id_into_task_binding(tmp_path, monkeypatch):
    from plugins.violin_guard.core.skills.skill_receipts import SkillViewResult, get_binding

    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    (tmp_path / "hypotheses.md").write_text(
        "# Hypotheses\n\n## Active Theories\n\n"
        "### H-007: IDOR on orders\n- **Status:** Candidate\n- **Vuln Class:** idor\n",
        encoding="utf-8",
    )

    class _Adapter:
        def view(self, *_args, **_kwargs):
            return SkillViewResult(True, "identity-auth guidance")

    monkeypatch.setattr(ptt_handlers, "HermesSkillViewAdapter", _Adapter)
    result = json.loads(
        ptt_handlers.handle_record_ptt(
            {
                "eng_dir": str(tmp_path),
                "id": "PT-030",
                "status": "[~]",
                "note": "Begin IDOR check",
                "skill": "identity-auth",
                "technique": "idor-probe",
            }
        )
    )
    assert result["status"] == "ok", result
    assert result["skill"]["name"] == "identity-auth"
    binding = get_binding(tmp_path, "PT-030")
    assert binding is not None and binding["hypothesis_id"] == "H-007"


def test_multiple_open_hypotheses_fail_closed_when_id_omitted(tmp_path):
    assert bootstrap.init_engagement(tmp_path, host="10.10.10.10") == 0
    (tmp_path / "hypotheses.md").write_text(
        "# Hypotheses\n\n## Active Theories\n\n"
        "### H-001: First\n- Status: Candidate\n- Vulnerability Class: idor\n\n"
        "### H-002: Second\n- Status: Candidate\n- Vulnerability Class: sqli\n",
        encoding="utf-8",
    )
    result = json.loads(
        ptt_handlers.handle_record_ptt(
            {
                "eng_dir": str(tmp_path),
                "id": "PT-030",
                "status": "[~]",
                "note": "Ambiguous probe",
                "skill": "pentest",
                "technique": "probe",
            }
        )
    )
    assert result["status"] == "refused"
    assert "hypothesis_id is required" in result["error"]
