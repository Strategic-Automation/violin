"""Unit tests for Pydantic v2 schemas and validation models in plugins/violin_guard/schemas.py."""

import json

import pytest
from pydantic import ValidationError

from plugins.violin_guard.core import schemas
from plugins.violin_guard.registry import TOOL_DEFINITIONS, _validated_handler


def test_exec_args_model_timeout_bounds():
    raw = {
        "eng_dir": "/tmp/eng",
        "phase": "RECON",
        "command": "nmap 10.0.0.1",
        "target": "10.0.0.1",
        "timeout_seconds": 9999,  # exceeds max 1800
    }
    with pytest.raises(ValidationError):
        schemas.validate_args(schemas.ExecArgsModel, raw)


def test_record_hypothesis_extra_forbidden():
    raw = {
        "eng_dir": "/tmp/eng",
        "custom_metadata": "allowed",
    }
    with pytest.raises(ValidationError):
        schemas.validate_args(schemas.RecordHypothesisArgsModel, raw)


def test_schema_exports_structure():
    assert schemas.EXEC_BURST_SCHEMA["name"] == "violin_exec_burst"
    assert schemas.TARGET_SCHEMA["name"] == "violin_target"


def test_status_and_burst_schemas_explain_inputs_and_process_boundaries() -> None:
    status_description = schemas.STATUS_SCHEMA["description"]
    assert "eng_dir" in status_description
    assert (
        "Required engagement directory"
        in schemas.StatusArgsModel.model_fields["eng_dir"].description
    )

    burst_description = schemas.EXEC_BURST_SCHEMA["description"]
    assert "separate process" in burst_description
    assert "do not carry" in burst_description
    assert "Put dependent shell steps in one command" in burst_description
    outputs = schemas.ExecBurstArgsModel.model_fields["evidence_outputs"].description
    assert "evidence_paths.manifest" in outputs
    assert "actually wrote and sealed" in outputs


def test_review_batch_keeps_the_active_task_by_default():
    model = schemas.validate_args(
        schemas.ReviewBatchArgsModel,
        {"eng_dir": "/tmp/eng", "id": "PT-001", "note": "Reviewed batch evidence"},
    )
    assert model.status == "[~]"


def test_review_batch_accepts_phase_for_exec_argument_parity():
    """`phase` is mandatory on violin_exec/violin_record_ptt.

    Rejecting it here as an unknown field cost a wasted call per run, because the
    phase is genuinely not an input to this tool. It is accepted and inert — the
    reviewed batch's phase always comes from the active PTT task — while every
    other unknown field is still refused.
    """
    model = schemas.validate_args(
        schemas.ReviewBatchArgsModel,
        {"eng_dir": "/tmp/eng", "id": "PT-001", "note": "reviewed", "phase": "VULN_RESEARCH"},
    )
    assert model.phase == "VULN_RESEARCH"

    with pytest.raises(ValidationError, match="extra_forbidden"):
        schemas.validate_args(
            schemas.ReviewBatchArgsModel,
            {"eng_dir": "/tmp/eng", "id": "PT-001", "note": "reviewed", "unexpected": True},
        )


def test_record_hypothesis_allows_research_attempted():
    model = schemas.validate_args(
        schemas.RecordHypothesisArgsModel,
        {"eng_dir": "/tmp/eng", "research_attempted": True},
    )
    assert model.research_attempted is True


def test_record_hypothesis_accepts_numeric_confidence():
    model = schemas.validate_args(
        schemas.RecordHypothesisArgsModel,
        {"eng_dir": "/tmp/eng", "confidence": 0.9},
    )
    assert model.confidence == "0.9"
    str_model = schemas.validate_args(
        schemas.RecordHypothesisArgsModel,
        {"eng_dir": "/tmp/eng", "confidence": "0.9"},
    )
    assert str_model.confidence == model.confidence


def test_record_hypothesis_accepts_integer_port():
    model = schemas.validate_args(
        schemas.RecordHypothesisArgsModel,
        {"eng_dir": "/tmp/eng", "port": 443},
    )
    assert model.port == "443"


def test_record_hypothesis_normalises_variant_vuln_class():
    model = schemas.validate_args(
        schemas.RecordHypothesisArgsModel,
        {"eng_dir": "/tmp/eng", "vuln_class": "IDOR"},
    )
    assert model.vuln_class == "idor"


def test_record_hypothesis_normalizes_human_readable_vuln_classes():
    for value, expected in (
        ("Mass assignment", "mass-assignment"),
        ("Missing authentication", "missing-authentication"),
        ("IDOR access control", "idor-access-control"),
    ):
        model = schemas.validate_args(
            schemas.RecordHypothesisArgsModel,
            {"eng_dir": "/tmp/eng", "vuln_class": value},
        )
        assert model.vuln_class == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("mass-assignmnt", "mass-assignment"),
        ("missing-auth", "missing-authentication"),
        ("xss-bypass", "xss"),
    ],
)
def test_record_hypothesis_rejects_unknown_vuln_class_with_suggestion(value: str, expected: str):
    with pytest.raises(ValidationError) as exc:
        schemas.validate_args(
            schemas.RecordHypothesisArgsModel,
            {"eng_dir": "/tmp/eng", "vuln_class": value},
        )
    message = str(exc.value)
    assert f"Did you mean '{expected}'?" in message
    assert message.index("Did you mean") < message.index("Valid classes are")


@pytest.mark.parametrize(
    ("value", "expected_suggestion"),
    (
        ("bogus-class", None),
        ("Default/weak credentials", "default-credentials"),
        ("bogus-injection", None),
    ),
)
def test_record_hypothesis_rejects_unknown_vuln_class_with_appropriate_suggestion(
    value: str, expected_suggestion: str | None
):
    with pytest.raises(ValidationError) as exc:
        schemas.validate_args(
            schemas.RecordHypothesisArgsModel,
            {"eng_dir": "/tmp/eng", "vuln_class": value},
        )
    message = str(exc.value)
    assert "unknown vuln_class" in message
    assert "Valid classes are" in message
    if expected_suggestion is None:
        assert "Did you mean" not in message
    else:
        assert f"Did you mean '{expected_suggestion}'?" in message


def test_record_hypothesis_accepts_coverage_table_vuln_class_names():
    for name in (
        "default-credentials",
        "idor-access-control",
        "jwt-attacks",
        "workflow-state-abuse",
    ):
        model = schemas.validate_args(
            schemas.RecordHypothesisArgsModel,
            {"eng_dir": "/tmp/eng", "vuln_class": name},
        )
        assert model.vuln_class == name


def test_record_hypothesis_publishes_the_vuln_class_enum():
    description = schemas.RecordHypothesisArgsModel.model_fields["vuln_class"].description or ""
    assert "idor" in description and "sqli" in description
    assert "mass-assignment" in description
    assert "missing-authentication" in description
    source_description = (
        schemas.RecordHypothesisArgsModel.model_fields["candidate_source"].description or ""
    )
    assert "api-enumeration" in source_description
    assert "api-enumeration is a technique-as-source alias for api-testing" in source_description


def test_record_hypothesis_accepts_evidence_paths_and_merges_runtime_evidence():
    model = schemas.validate_args(
        schemas.RecordHypothesisArgsModel,
        {
            "eng_dir": "/tmp/eng",
            "runtime_evidence": "evidence/recon/a.txt",
            "evidence_paths": ["evidence/recon/b.txt", "evidence/recon/a.txt"],
        },
    )
    assert model.evidence_paths == ["evidence/recon/b.txt", "evidence/recon/a.txt"]
    assert model.runtime_evidence == "evidence/recon/a.txt, evidence/recon/b.txt"


def test_review_payload_contract():
    model_type = schemas.ReviewBatchArgsModel
    required = {"eng_dir": "eng", "id": "PT-001", "note": "reviewed"}
    first = model_type.model_validate(required)
    second = model_type.model_validate(required)
    assert first.status == "[~]"
    assert first.outcome == first.next_action == first.next_technique == ""
    first.evidence_paths.append("evidence/recon/result.txt")
    assert second.evidence_paths == []
    payload = {
        **required,
        "outcome": "confirmed",
        "evidence_paths": ["evidence/recon/result.txt"],
        "next_action": "continue",
        "next_technique": "inspect",
    }
    output = model_type.model_validate(payload).model_dump()
    assert all(output[key] == value for key, value in payload.items())
    with pytest.raises(ValidationError, match="extra_forbidden"):
        model_type.model_validate({**required, "unexpected": True})
    with pytest.raises(ValidationError, match="extra_forbidden"):
        model_type.model_validate({**required, "research_attempted": True})
    with pytest.raises(ValidationError):
        model_type.model_validate({**required, "evidence_paths": "not-a-list"})
    for key in required:
        with pytest.raises(ValidationError):
            model_type.model_validate(
                {name: value for name, value in required.items() if name != key}
            )


def test_ptt_payload_rejects_batch_review_fields():
    required = {
        "eng_dir": "eng",
        "id": "PT-001",
        "skill": "pentest",
        "technique": "recon",
        "note": "started",
    }
    model = schemas.RecordPttArgsModel.model_validate(required)
    assert model.status == ""
    for field in (
        "outcome",
        "evidence_paths",
        "next_action",
        "next_technique",
        "research_attempted",
    ):
        with pytest.raises(ValidationError, match="extra_forbidden"):
            schemas.RecordPttArgsModel.model_validate({**required, field: "ignored"})


@pytest.mark.parametrize(
    "tool_name,field",
    [
        *(
            ("violin_record_ptt", field)
            for field in (
                "outcome",
                "evidence_paths",
                "next_action",
                "next_technique",
                "research_attempted",
            )
        ),
        ("violin_review_batch", "research_attempted"),
    ],
)
def test_removed_review_fields_are_absent_from_registered_schema_and_rejected(tool_name, field):
    definition = next(item for item in TOOL_DEFINITIONS if item.name == tool_name)
    assert field not in definition.schema["parameters"]["properties"]
    required = (
        {"eng_dir": "eng", "id": "PT-001", "skill": "pentest", "technique": "recon"}
        if tool_name == "violin_record_ptt"
        else {"eng_dir": "eng", "id": "PT-001", "note": "reviewed"}
    )
    response = json.loads(_validated_handler(definition)({**required, field: True}))
    assert response["status"] == "invalid_arguments"
    assert any(error["type"] == "extra_forbidden" for error in response["errors"])


def test_exec_burst_publishes_the_session_binding_rule():
    """#186: the binding rule and where the id is read are published, not discovered."""
    description = schemas.EXEC_BURST_SCHEMA["description"]
    assert "different session" in description
    assert "violin_status.skill.session_id" in description
    field = schemas.ExecBurstArgsModel.model_fields["session_id"]
    assert "violin_status.skill.session_id" in (field.description or "")


def _inline_local_refs(node: object, root: dict[str, object]) -> object:
    """Inline local ``$ref`` pointers the same way Gemini's v1beta schema normalizer does."""
    if isinstance(node, list):
        return [_inline_local_refs(item, root) for item in node]
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if isinstance(ref, str):
        assert ref.startswith("#/"), f"unexpected non-local $ref {ref!r}"
        target: object = root
        for part in ref[2:].split("/"):
            assert isinstance(target, dict) and part in target, f"unresolvable $ref {ref!r}"
            target = target[part]
        inlined = _inline_local_refs(target, root)
        assert isinstance(inlined, dict)
        siblings = {k: v for k, v in node.items() if k != "$ref"}
        return {**inlined, **_inline_local_refs(siblings, root)} if siblings else inlined
    return {key: _inline_local_refs(value, root) for key, value in node.items()}


def test_exported_tool_schemas_have_no_dangling_refs_after_defs_inlining() -> None:
    """Exported schemas must inline cleanly without OpenAPI discriminator/#/$defs leftovers."""
    for definition in TOOL_DEFINITIONS:
        params = definition.schema["parameters"]
        assert params == schemas.to_tool_schema(definition.model)["parameters"]
        inlined = _inline_local_refs(params, params)
        assert isinstance(inlined, dict)
        inlined.pop("$defs", None)
        inlined.pop("definitions", None)
        serialized = json.dumps(inlined)
        assert "discriminator" not in inlined.get("properties", {}).get("entries", {}).get(
            "items", {}
        )
        assert "#/$defs/" not in serialized, (
            f"{definition.name} leaves dangling #/$defs/ pointers after inlining"
        )
        assert '"discriminator"' not in serialized, (
            f"{definition.name} retains OpenAPI discriminator metadata"
        )

    with pytest.raises(ValidationError):
        schemas.validate_args(
            schemas.RecordBoardLogArgsModel,
            {"eng_dir": "/tmp/eng", "entries": [{"entry_kind": "unknown"}]},
        )


def test_policy_refusals_return_a_result_instead_of_a_failed_tool_call():
    """A guard refusal is an outcome the caller must read, not a crashed invocation."""
    definition = next(item for item in TOOL_DEFINITIONS if item.name == "violin_status")

    def refuse(_values, **_kwargs):
        raise ValueError("VULN_RESEARCH cannot close — fix ALL of the following: …")

    refusing = type(definition)(
        definition.name, definition.model, definition.schema, refuse, definition.emoji
    )
    payload = json.loads(_validated_handler(refusing)({"eng_dir": "/tmp/eng"}))
    assert payload["status"] == "refused"
    assert payload["tool"] == "violin_status"
    assert "cannot close" in payload["error"]


def test_invalid_arguments_lists_the_accepted_fields() -> None:
    from plugins.violin_guard import registry

    definition = next(
        item for item in registry.TOOL_DEFINITIONS if item.name == "violin_record_checkpoint"
    )
    payload = json.loads(registry._validated_handler(definition)({"eng_dir": "x", "bogus": 1}))

    assert payload["status"] == "invalid_arguments"
    assert "eng_dir" in payload["accepted_fields"]
    assert "bogus" not in payload["accepted_fields"]


def test_policy_outcomes_are_flagged_so_hermes_does_not_count_a_failure() -> None:
    """Hermes fails a result on an ``error`` key unless it is a guardrail refusal."""
    import json as _json

    from plugins.violin_guard.handlers.base import _json as guard_json

    refused = _json.loads(guard_json("refused", ok=True, error="RECON cannot close yet"))
    assert refused["guardrail_refusal"] is True
    assert refused["status"] == "refused"

    blocked = _json.loads(guard_json("blocked", error="stored-XSS needs a sink check"))
    assert blocked["guardrail_refusal"] is True

    failed = _json.loads(guard_json("error", ok=False, error="boom"))
    assert "guardrail_refusal" not in failed


def test_invalid_arguments_is_flagged_as_a_refusal() -> None:
    from plugins.violin_guard import registry

    definition = next(
        item for item in registry.TOOL_DEFINITIONS if item.name == "violin_record_checkpoint"
    )
    payload = json.loads(registry._validated_handler(definition)({"eng_dir": "x", "bogus": 1}))

    assert payload["guardrail_refusal"] is True


def test_handler_value_error_is_flagged_as_a_refusal() -> None:
    """An undecorated handler's policy refusal must not read as a failed call."""
    from pydantic import BaseModel

    from plugins.violin_guard import registry

    class _Args(BaseModel):
        eng_dir: str = "x"

    def refuse(_values, **_kwargs):
        raise ValueError("close gate: evidence missing")

    definition = registry.ToolDefinition(
        name="violin_record_checkpoint",
        model=_Args,
        schema={"type": "object", "properties": {}},
        handler=refuse,
        emoji="✓",
    )
    payload = json.loads(registry._validated_handler(definition)({"eng_dir": "x"}))

    assert payload["status"] == "refused"
    assert payload["guardrail_refusal"] is True


def test_invalid_arguments_caps_error_list_for_spurious_keys() -> None:
    """A malformed call with many extra keys must not return a huge error body."""
    from plugins.violin_guard import registry

    definition = next(
        item for item in registry.TOOL_DEFINITIONS if item.name == "violin_record_checkpoint"
    )
    spurious = {f"receipt_paths_ignore{i}": i for i in range(50)}
    payload = json.loads(registry._validated_handler(definition)({"eng_dir": "x", **spurious}))

    assert payload["status"] == "invalid_arguments"
    assert payload["guardrail_refusal"] is True
    assert len(payload["errors"]) == 10
    assert payload["omitted_errors"] == 42
    assert "+42 more validation errors omitted" in payload["error"]
