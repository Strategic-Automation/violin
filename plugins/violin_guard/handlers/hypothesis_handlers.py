"""Hypothesis tracking handlers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..core.commands.targets import _host_in_scope_data, normalize_target, scope_hosts
from ..core.engagement import hypotheses, state
from ..core.schema_base import MAX_RECORD_BATCH_SIZE
from ..core.schema_tasks import HypothesisBatchItemModel
from ..gates.scope_gate import load_scope
from .base import _json, _serialize_errors

_CANONICAL_SCHEMA = (
    "hypotheses.md needs exactly one '## Active Theories' section; each record is "
    "'### H-<number>: <title>' followed by '- **Field:** value' lines"
)


def _make_scope_resolver(eng_path: Path):
    """Build a scope resolver caching the parsed scope document."""
    scope_path = eng_path / "scope" / "scope.yaml"
    cached_scope: dict[str, Any] | None = None
    cached_hosts: set[str] | None = None
    loaded = False

    def resolve(_index: int, _h_id: str, target: str) -> set[str] | None:
        nonlocal cached_scope, cached_hosts, loaded
        if not scope_path.exists():
            if target.strip():
                raise ValueError("targeted hypotheses require a valid scope/scope.yaml")
            return None
        if not loaded:
            cached_scope = load_scope(scope_path)
            cached_hosts = scope_hosts(cached_scope)
            loaded = True
        assert cached_scope is not None and cached_hosts is not None
        hosts = set(cached_hosts)
        normalized = normalize_target(target) if target.strip() else ""
        if normalized and _host_in_scope_data(cached_scope, normalized):
            hosts.add(normalized)
        return hosts

    return resolve


def _normalize_batch_items(raw_items: Any, single_fields: dict[str, Any]) -> list[dict[str, Any]]:
    """Validate batch container shape and coerce each entry preserving omitted fields."""
    if single_fields:
        conflicting = ", ".join(sorted(single_fields))
        raise ValueError(
            "provide either single-record hypothesis fields or 'hypotheses' batch, not both "
            f"(conflicting top-level fields: {conflicting})"
        )
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError(
            f"hypotheses must be a non-empty list of 1 to {MAX_RECORD_BATCH_SIZE} hypothesis objects"
        )
    if len(raw_items) > MAX_RECORD_BATCH_SIZE:
        raise ValueError(f"hypotheses batch supports at most {MAX_RECORD_BATCH_SIZE} items")

    normalized: list[dict[str, Any]] = []
    for index, raw_item in enumerate(raw_items):
        if not isinstance(raw_item, dict):
            raise ValueError(f"hypotheses[{index}]: expected an object")
        try:
            item_model = HypothesisBatchItemModel.model_validate(raw_item, strict=True)
        except ValidationError as exc:
            raise ValueError(f"hypotheses[{index}]: {exc}") from exc
        if not item_model.model_fields_set:
            raise ValueError(f"hypotheses[{index}] must set at least one hypothesis field")
        normalized.append(item_model.model_dump(exclude_unset=True))
    return normalized


def _has_research_evidence(fields: dict[str, Any]) -> bool:
    return bool(
        fields.get("cve_research")
        or fields.get("exploit_research")
        or fields.get("research_attempted")
    )


def _routed_skill_for_record(record: Any) -> str:
    """Return the canonical skill routed from a hypothesis's vuln_class/candidate_source."""
    from ..core.skills.skill_policy import resolve_skill_route

    decision = resolve_skill_route(
        "VULN_RESEARCH",
        getattr(record, "vuln_class", None) or None,
        getattr(record, "candidate_source", None) or None,
    )
    return decision.selected or ""


@_serialize_errors
def handle_record_hypothesis(args, **kwargs):
    """Record or update one hypothesis or an atomic batch of hypotheses.

    Safe retry: when a response is lost or an invocation is retried, inspect
    ``hypotheses.md`` first or supply an explicit ``id`` (such as ``H-001``) on
    the record/batch item so updates apply idempotently without creating
    duplicate sequential hypotheses.
    """
    eng_path = state.require_existing_eng_dir(args.get("eng_dir", ""))
    board_path = eng_path / "hypotheses.md"
    single_fields = {k: v for k, v in args.items() if k not in {"eng_dir", "hypotheses"}}

    if args.get("hypotheses") is not None:
        batch_items = _normalize_batch_items(args["hypotheses"], single_fields)
        with state.workflow_lock(eng_path), state.lock_file(board_path):
            batch_results = hypotheses.update_hypotheses_batch(
                board_path,
                batch_items,
                scope_resolver=_make_scope_resolver(eng_path),
            )
            if any(_has_research_evidence(item) for item in batch_items):
                state.record_research_attempt(eng_path, "hypothesis_research", True)
        warnings: list[str] = []
        for record, _action in batch_results:
            warnings.extend(hypotheses.not_implemented_rejection_close_warnings(record))
        extra: dict[str, Any] = {"warnings": warnings} if warnings else {}
        return _json(
            "ok",
            count=len(batch_results),
            results=[
                {
                    "index": index,
                    "id": record.id,
                    "action": action,
                    "status": record.canonical_status(),
                    "routed_skill": _routed_skill_for_record(record),
                }
                for index, (record, action) in enumerate(batch_results)
            ],
            **extra,
        )

    if not single_fields:
        raise ValueError(
            "provide either single-record hypothesis fields or a non-empty 'hypotheses' batch"
        )

    try:
        validated_single = HypothesisBatchItemModel.model_validate(
            single_fields, strict=True
        ).model_dump(exclude_unset=True)
    except ValidationError as exc:
        raise ValueError(str(exc)) from exc

    scope_resolver = _make_scope_resolver(eng_path)
    with state.workflow_lock(eng_path), state.lock_file(board_path):
        in_scope = scope_resolver(0, "", str(validated_single.get("target") or ""))
        requested_id = str(validated_single.get("id") or "").strip()
        existing = {hypothesis.id for hypothesis in hypotheses.parse_hypotheses(board_path)}
        hypothesis_record = hypotheses.update_hypothesis(
            board_path, in_scope_hosts=in_scope, **validated_single
        )
        if _has_research_evidence(validated_single):
            state.record_research_attempt(eng_path, "hypothesis_research", True)
    operation = "updated" if requested_id and hypothesis_record.id in existing else "created"
    warnings = hypotheses.not_implemented_rejection_close_warnings(hypothesis_record)
    extra = {"warnings": warnings} if warnings else {}
    return _json(
        "ok",
        operation=operation,
        hypothesis=hypothesis_record.to_dict(),
        routed_skill=_routed_skill_for_record(hypothesis_record),
        canonical_schema=_CANONICAL_SCHEMA,
        **extra,
    )
