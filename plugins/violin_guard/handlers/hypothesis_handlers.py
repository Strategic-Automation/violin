"""Hypothesis tracking handlers."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from ..core.commands.targets import _host_in_scope_data, normalize_target, scope_hosts
from ..core.engagement import hypotheses, state
from ..core.schema_tasks import HypothesisBatchItemModel
from ..gates.scope_gate import load_scope
from .base import _eng_path, _json, _serialize_errors

_CANONICAL_SCHEMA = (
    "hypotheses.md needs exactly one '## Active Theories' section; each record is "
    "'### H-<number>: <title>' followed by '- **Field:** value' lines"
)
_MAX_BATCH_SIZE = 25


def _scope_hosts(eng_dir: str, target: str) -> set[str] | None:
    """Return canonical scope hosts, requiring a valid scope for targeted records.

    A targeted hypothesis may name a host that is covered only by a CIDR or
    range; that host is added to the set so the membership check accepts it.
    """
    scope_path = _eng_path(eng_dir) / "scope" / "scope.yaml"
    if not scope_path.exists():
        if target.strip():
            raise ValueError("targeted hypotheses require a valid scope/scope.yaml")
        return None
    scope = load_scope(scope_path)
    hosts = scope_hosts(scope)
    normalized = normalize_target(target) if target.strip() else ""
    if normalized and _host_in_scope_data(scope, normalized):
        hosts.add(normalized)
    return hosts


def _make_batch_scope_resolver(eng_dir: str):
    """Build a per-batch scope resolver caching the parsed scope document."""
    scope_path = _eng_path(eng_dir) / "scope" / "scope.yaml"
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
        raise ValueError("hypotheses must be a non-empty list of 1 to 25 hypothesis objects")
    if len(raw_items) > _MAX_BATCH_SIZE:
        raise ValueError(f"hypotheses batch supports at most {_MAX_BATCH_SIZE} items")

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


@_serialize_errors
def handle_record_hypothesis(args, **kwargs):
    """Record or update one hypothesis or an atomic batch of hypotheses.

    Safe retry: when a response is lost or an invocation is retried, inspect
    ``hypotheses.md`` first or supply an explicit ``id`` (such as ``H-001``) on
    the record/batch item so updates apply idempotently without creating
    duplicate sequential hypotheses.
    """
    eng_dir = args["eng_dir"]
    board_path = _eng_path(eng_dir) / "hypotheses.md"
    single_fields = {k: v for k, v in args.items() if k not in {"eng_dir", "hypotheses"}}

    if args.get("hypotheses") is not None:
        batch_items = _normalize_batch_items(args["hypotheses"], single_fields)
        with state.workflow_lock(eng_dir), state.lock_file(board_path):
            batch_results = hypotheses.update_hypotheses_batch(
                board_path,
                batch_items,
                scope_resolver=_make_batch_scope_resolver(eng_dir),
            )
            if any(_has_research_evidence(item) for item in batch_items):
                state.record_research_attempt(eng_dir, "hypothesis_research", True)
        return _json(
            "ok",
            count=len(batch_results),
            results=[
                {
                    "index": index,
                    "id": record.id,
                    "action": action,
                    "status": record.canonical_status(),
                }
                for index, (record, action) in enumerate(batch_results)
            ],
        )

    if not single_fields:
        raise ValueError(
            "provide either single-record hypothesis fields or a non-empty 'hypotheses' batch"
        )

    in_scope = _scope_hosts(eng_dir, str(single_fields.get("target") or ""))
    with state.workflow_lock(eng_dir), state.lock_file(board_path):
        requested_id = str(single_fields.get("id") or "").strip()
        existing = {hypothesis.id for hypothesis in hypotheses.parse_hypotheses(board_path)}
        hypothesis_record = hypotheses.update_hypothesis(
            board_path, in_scope_hosts=in_scope, **single_fields
        )
        if _has_research_evidence(single_fields):
            state.record_research_attempt(eng_dir, "hypothesis_research", True)
    operation = "updated" if requested_id and hypothesis_record.id in existing else "created"
    return _json(
        "ok",
        operation=operation,
        hypothesis=hypothesis_record.to_dict(),
        canonical_schema=_CANONICAL_SCHEMA,
    )
