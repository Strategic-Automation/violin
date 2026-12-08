"""First-class deferred testing records with evidence-backed reactivation conditions."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator
from yarl import URL

from ...core.commands.targets import (
    _host_in_scope_data,
    _host_is_excluded,
    _is_ip_network,
    _valid_hostname,
    _values,
    normalize_target,
)
from ...core.evidence.redaction import redact_single_line, redact_text
from ...gates.scope_gate import (
    _ACTION_PHASES,
    _PHASE_ACTIONS,
    _action_key,
    check_scope_authorization,
    validate_scope,
)
from . import ptt, state
from .disposition_policy import evidence_reference_path_errors
from .hypothesis_record import normalize_hypothesis_id
from .phases import Phase, normalize_phase

__all__ = [
    "ACTIVATION_CAPABILITIES",
    "ActivationCapability",
    "ActivateWhenModel",
    "DEFERRED_REL",
    "DeferredRecordModel",
    "DeferredStatus",
    "DeferredStoreModel",
    "deferred_status_summary",
    "evaluate_reactivations",
    "evaluate_reactivations_locked",
    "get_deferred",
    "list_deferred",
    "load_deferred_records",
    "reactivate_deferred",
    "record_deferred",
    "resolve_deferred",
]

_DEFERRED_FILE = "deferred.json"
DEFERRED_REL = Path("state") / _DEFERRED_FILE
_DEF_ID_RE = re.compile(r"^DEF-(\d+)$", re.IGNORECASE)
_METHOD_PATH_RE = re.compile(r"^(?:get|post|put|patch|delete|head|options)\s+(\S+)$", re.IGNORECASE)

ACTIVATION_CAPABILITIES: tuple[str, ...] = (
    "initial_access",
    "privilege_level",
    "credentials_available",
    "authenticated_session_available",
    "network_position_available",
    "required_artifact_available",
    "scope_approved",
)

ActivationCapability = Literal[
    "initial_access",
    "privilege_level",
    "credentials_available",
    "authenticated_session_available",
    "network_position_available",
    "required_artifact_available",
    "scope_approved",
]

DeferredStatus = Literal["waiting", "reactivated", "blocked", "resolved"]


class ActivateWhenModel(BaseModel):
    """Typed non-executable condition that determines when a deferred test may reactivate."""

    model_config = ConfigDict(extra="forbid")

    capability: ActivationCapability
    target: str = Field(..., min_length=1)
    detail: str = ""

    @field_validator("target", mode="after")
    @classmethod
    def _require_non_blank_target(cls, value: str, info: ValidationInfo) -> str:
        if not value.strip():
            raise ValueError(f"{info.field_name or 'target'} must be non-empty")
        return value.strip()


class DeferredRecordModel(BaseModel):
    """Persistent deferred testing record stored under ``state/deferred.json``."""

    model_config = ConfigDict(extra="forbid")

    id: str
    coverage_key: str = ""
    hypothesis_id: str = ""
    task_id: str = ""
    reason: str
    activate_when: ActivateWhenModel
    evidence: list[str]
    origin_phase: str
    origin_task_id: str = ""
    target_phase: str = ""
    required_authorization: str = ""
    status: DeferredStatus = "waiting"
    created_at: str
    reactivated_at: str | None = None
    resolved_at: str | None = None
    resolution_outcome: str = ""
    resolution_evidence: list[str] = Field(default_factory=list)
    queued_task_id: str | None = None
    blocked_reason: str = ""
    reactivation_evidence: list[str] = Field(default_factory=list)


class DeferredStoreModel(BaseModel):
    """Schema for ``state/deferred.json``."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    deferred: list[DeferredRecordModel] = Field(default_factory=list)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _deferred_path(eng_dir: str | Path) -> Path:
    return state.resolve_eng_dir(eng_dir) / state._STATE_DIR / _DEFERRED_FILE


def _load_store(eng_dir: str | Path) -> dict[str, Any]:
    path = _deferred_path(eng_dir)
    if path.is_dir():
        raise ValueError(f"{path.name} is a directory, expected a JSON file")
    raw = state.read_json(path)
    if not raw:
        return {"version": 1, "deferred": []}
    model = DeferredStoreModel.model_validate(raw)
    return model.model_dump()


def _save_store(eng_dir: str | Path, data: dict[str, Any]) -> None:
    model = DeferredStoreModel.model_validate(data)
    state.atomic_json(_deferred_path(eng_dir), model.model_dump())


def _normalize_deferred_id(raw_id: str) -> str:
    cleaned = str(raw_id or "").strip()
    if not cleaned:
        raise ValueError("deferred id is required")
    match = _DEF_ID_RE.fullmatch(cleaned)
    if not match:
        raise ValueError(f"invalid deferred id {raw_id!r}; expected DEF-NNN (e.g. DEF-001)")
    return f"DEF-{int(match.group(1)):03d}"


def _next_deferred_id(records: list[dict[str, Any]]) -> str:
    highest = 0
    for entry in records:
        match = _DEF_ID_RE.fullmatch(str(entry.get("id") or "").strip())
        if match:
            highest = max(highest, int(match.group(1)))
    return f"DEF-{highest + 1:03d}"


def _sanitize_text(value: str, *, field_name: str, required: bool = False) -> str:
    cleaned = redact_single_line(str(value or ""))
    if required and not cleaned:
        raise ValueError(f"{field_name} must be non-empty")
    return cleaned


def _validate_evidence_paths(
    eng_path: Path,
    paths: Sequence[str],
    *,
    field_name: str = "evidence",
    required: bool = True,
) -> list[str]:
    if isinstance(paths, (str, bytes)):
        raise ValueError(f"{field_name} must be a list of engagement-relative evidence/ paths")
    cleaned: list[str] = []
    seen: set[str] = set()
    for index, raw_item in enumerate(paths):
        raw_text = str(raw_item or "").strip()
        if not raw_text:
            raise ValueError(f"{field_name}[{index}] must be a non-empty evidence/ path")
        if any(ch.isspace() for ch in raw_text):
            raise ValueError(
                f"{field_name}[{index}] must be an evidence/ file path without whitespace: {raw_text!r}"
            )
        if redact_text(raw_text) != raw_text or redact_single_line(raw_text) != raw_text:
            raise ValueError(
                f"{field_name}[{index}] contains sensitive secret syntax; cite an evidence/ file path instead"
            )
        normalized = raw_text.replace("\\", "/")
        parts = [part for part in normalized.split("/") if part]
        if len(parts) < 2 or parts[0].lower() != "evidence":
            raise ValueError(
                f"{field_name}[{index}] must cite an engagement-relative path under evidence/ (got {raw_text!r})"
            )
        path_errors = evidence_reference_path_errors(field_name, normalized, eng_path)
        if path_errors:
            raise ValueError(path_errors[0])
        if normalized not in seen:
            seen.add(normalized)
            cleaned.append(normalized)
    if required and not cleaned:
        raise ValueError(f"{field_name} must cite at least one engagement-relative evidence/ path")
    return cleaned


def _resolve_origin_context(
    eng_path: Path,
    *,
    task_id: str,
    origin_task_id: str,
    origin_phase: str,
) -> tuple[str, str]:
    tasks = ptt.parse_ptt(eng_path / "state" / "ptt.md")
    task_map = {task.id: task for task in tasks}
    active_task = ptt.find_active_task(tasks)

    resolved_task_id = origin_task_id.strip() or task_id.strip()
    if not resolved_task_id and active_task is not None:
        resolved_task_id = active_task.id

    resolved_phase = ""
    if origin_phase.strip():
        resolved_phase = normalize_phase(origin_phase).value
    elif resolved_task_id and resolved_task_id in task_map and task_map[resolved_task_id].phase:
        resolved_phase = normalize_phase(task_map[resolved_task_id].phase).value
    elif active_task is not None and active_task.phase:
        resolved_phase = normalize_phase(active_task.phase).value
    else:
        raise ValueError("origin_phase is required when no active PTT task provides one")
    return resolved_task_id, resolved_phase


def _resolve_target_phase(record: dict[str, Any]) -> Phase:
    raw_target_phase = str(record.get("target_phase") or "").strip()
    if raw_target_phase:
        return normalize_phase(raw_target_phase)
    req_auth = str(record.get("required_authorization") or "").strip()
    if req_auth and _action_key(req_auth) in _ACTION_PHASES:
        return _ACTION_PHASES[_action_key(req_auth)]
    activate_when = record.get("activate_when") or {}
    if activate_when.get("capability") == "scope_approved":
        target_key = _action_key(str(activate_when.get("target") or ""))
        if target_key in _ACTION_PHASES:
            return _ACTION_PHASES[target_key]
    return normalize_phase(str(record.get("origin_phase") or "VULN_RESEARCH"))


def _is_network_target_token(value: str) -> bool:
    raw = str(value or "").strip()
    if not raw or raw.startswith("/"):
        return False
    if "://" in raw:
        return True
    if _is_ip_network(raw):
        return True
    return _valid_hostname(normalize_target(raw)) is not None


def _extract_url_or_path_from_coverage_key(coverage_key: str) -> str | None:
    cleaned = str(coverage_key or "").strip()
    if not cleaned:
        return None
    match = _METHOD_PATH_RE.fullmatch(cleaned)
    if match:
        return match.group(1)
    if "://" in cleaned or cleaned.startswith("/"):
        return cleaned
    return None


def _is_excluded_url_or_path(scope_data: dict[str, Any], candidate: str) -> bool:
    exclusions = scope_data.get("exclusions") or {}
    if not isinstance(exclusions, dict):
        return False
    excluded_urls = {str(u).strip() for u in _values(exclusions.get("urls", [])) if str(u).strip()}
    excluded_paths = {
        str(p).strip() for p in _values(exclusions.get("paths", [])) if str(p).strip()
    }
    for url in excluded_urls:
        if url and url in candidate:
            return True
    for path in excluded_paths:
        if not path:
            continue
        if candidate == path:
            return True
        if "://" in candidate or candidate.startswith("/"):
            try:
                cand_url = URL(
                    candidate if "://" in candidate else f"http://dummy.local{candidate}"
                )
                cpath = cand_url.path
                norm_ex = path.rstrip("/")
                if cpath in (path, norm_ex) or cpath.startswith(norm_ex + "/"):
                    return True
            except Exception:
                continue
    return False


def _evaluate_scope_and_roe(eng_path: Path, record: dict[str, Any]) -> tuple[bool, bool, str, str]:
    """Re-evaluate canonical ``scope/scope.yaml`` and ROE for one deferred record.

    Returns ``(scope_condition_met, permitted, block_reason, waiting_reason)``.
    """
    scope_path = eng_path / "scope" / "scope.yaml"
    scope_result = validate_scope(scope_path)
    activate_when = record.get("activate_when") or {}
    cap = str(activate_when.get("capability") or "")
    target_val = str(activate_when.get("target") or "").strip()
    req_auth = str(record.get("required_authorization") or "").strip()

    if scope_result.errors or not isinstance(scope_result.scope_data, dict):
        detail = "; ".join(scope_result.errors) or "canonical scope/scope.yaml is invalid"
        if cap == "scope_approved":
            return False, False, "", detail
        return True, False, detail, ""

    scope_data = scope_result.scope_data
    eff_phase = _resolve_target_phase(record)

    # Explicit exclusions in scope.yaml always win and mark the item blocked.
    if _is_network_target_token(target_val):
        host = normalize_target(target_val)
        if _host_is_excluded(scope_data, host) or (
            "://" in target_val and _is_excluded_url_or_path(scope_data, target_val)
        ):
            return (
                True,
                False,
                f"target {target_val!r} is excluded by canonical scope/scope.yaml",
                "",
            )
    if target_val.startswith("/") and _is_excluded_url_or_path(scope_data, target_val):
        return (
            True,
            False,
            f"path {target_val!r} is excluded by canonical scope/scope.yaml",
            "",
        )
    cov_path = _extract_url_or_path_from_coverage_key(str(record.get("coverage_key") or ""))
    if cov_path and _is_excluded_url_or_path(scope_data, cov_path):
        return (
            True,
            False,
            f"coverage obligation {record['coverage_key']!r} is excluded by canonical scope/scope.yaml",
            "",
        )

    roe = scope_data.get("rules_of_engagement") or {}
    raw_allowed = (roe.get("allowed_actions") or []) if isinstance(roe, dict) else []
    raw_forbidden = (roe.get("forbidden_actions") or []) if isinstance(roe, dict) else []
    forbidden = {_action_key(item) for item in raw_forbidden if str(item).strip()}
    allowed_keys = {_action_key(item) for item in raw_allowed if str(item).strip()}
    phase_accepted = {_action_key(action) for action in _PHASE_ACTIONS[eff_phase]}

    if forbidden & phase_accepted:
        return (
            True,
            False,
            f"phase {eff_phase.value} conflicts with scope.rules_of_engagement.forbidden_actions",
            "",
        )
    if req_auth and _action_key(req_auth) in forbidden:
        return (
            True,
            False,
            f"required_authorization {req_auth!r} is forbidden by scope.rules_of_engagement.forbidden_actions",
            "",
        )
    if cap == "scope_approved" and target_val and _action_key(target_val) in forbidden:
        return (
            True,
            False,
            f"action {target_val!r} is forbidden by scope.rules_of_engagement.forbidden_actions",
            "",
        )

    # Check network target coverage.
    if _is_network_target_token(target_val):
        host = normalize_target(target_val)
        if not _host_in_scope_data(scope_data, host):
            if cap == "scope_approved":
                return (
                    False,
                    False,
                    "",
                    f"target {target_val!r} is not yet covered in canonical scope/scope.yaml",
                )
            return (
                True,
                False,
                f"target {target_val!r} is not covered by canonical scope/scope.yaml",
                "",
            )

    # Check phase ROE authorization.
    auth_res = check_scope_authorization(scope_data, eff_phase)
    if auth_res.errors:
        if cap == "scope_approved":
            return (
                False,
                False,
                "",
                f"phase {eff_phase.value} is not yet permitted in canonical scope/scope.yaml",
            )
        return True, False, auth_res.errors[0], ""

    # For scope_approved targeting an action label (non-network, non-path), require explicit ROE coverage.
    if (
        cap == "scope_approved"
        and target_val
        and not _is_network_target_token(target_val)
        and not target_val.startswith("/")
    ):
        target_key = _action_key(target_val)
        if target_key not in _ACTION_PHASES and target_key not in allowed_keys:
            return (
                False,
                False,
                "",
                f"action {target_val!r} is not yet covered by scope.rules_of_engagement.allowed_actions",
            )

    if req_auth:
        req_key = _action_key(req_auth)
        if req_key not in _ACTION_PHASES and req_key not in allowed_keys:
            if cap == "scope_approved":
                return (
                    False,
                    False,
                    "",
                    f"required_authorization {req_auth!r} is not yet permitted by scope.rules_of_engagement.allowed_actions",
                )
            return (
                True,
                False,
                f"required_authorization {req_auth!r} is not permitted by scope.rules_of_engagement.allowed_actions",
                "",
            )

    return True, True, "", ""


def _targets_match(expected_target: str, supplied_target: str) -> bool:
    exp = str(expected_target or "").strip().lower()
    sup = str(supplied_target or "").strip().lower()
    if not sup or exp in {"*", "any"}:
        return True
    if exp == sup:
        return True
    if _is_network_target_token(exp) and _is_network_target_token(sup):
        return normalize_target(exp) == normalize_target(sup)
    return False


def _allocate_queued_task_id(ptt_path: Path, deferred_id: str) -> str:
    existing_ids = {task.id for task in ptt.parse_ptt(ptt_path)}
    base = f"PT-{deferred_id}"
    if base not in existing_ids:
        return base
    for suffix in range(2, len(existing_ids) + 3):
        candidate = f"{base}-{suffix}"
        if candidate not in existing_ids:
            return candidate
    raise RuntimeError(f"unable to allocate unique PTT task ID for {deferred_id}")


def _build_queued_task_title(record: dict[str, Any]) -> str:
    subject = (
        record.get("coverage_key")
        or record.get("hypothesis_id")
        or record.get("task_id")
        or record["activate_when"]["target"]
    )
    title = redact_single_line(f"Resume {record['id']}: {subject}")
    return title[:140]


def _build_queued_task_note(record: dict[str, Any], react_evidence: list[str]) -> str:
    ev_list = react_evidence or list(record.get("evidence") or [])
    cap = record["activate_when"]["capability"]
    target = redact_single_line(str(record["activate_when"]["target"]))
    parts = [f"Reactivated {record['id']} ({cap}: {target})"]
    if record.get("coverage_key"):
        parts.append(f"coverage={record['coverage_key']}")
    if record.get("hypothesis_id"):
        parts.append(record["hypothesis_id"])
    if ev_list:
        parts.append(f"evidence: {', '.join(ev_list)}")
    return redact_single_line("; ".join(parts))


def record_deferred(
    eng_dir: str | Path,
    *,
    reason: str,
    activate_when: dict[str, Any] | ActivateWhenModel,
    evidence: Sequence[str],
    coverage_key: str = "",
    hypothesis_id: str = "",
    task_id: str = "",
    origin_phase: str = "",
    origin_task_id: str = "",
    target_phase: str = "",
    required_authorization: str = "",
) -> dict[str, Any]:
    """Validate and atomically persist a new deferred testing record."""
    eng_path = state.require_existing_eng_dir(eng_dir)

    clean_cov = str(coverage_key or "").strip().lower()
    clean_hyp = normalize_hypothesis_id(hypothesis_id) if str(hypothesis_id or "").strip() else ""
    clean_task = str(task_id or "").strip()
    if not (clean_cov or clean_hyp or clean_task):
        raise ValueError("at least one of coverage_key, hypothesis_id, or task_id must be provided")

    clean_reason = _sanitize_text(reason, field_name="reason", required=True)
    aw_input = (
        activate_when.model_dump()
        if isinstance(activate_when, ActivateWhenModel)
        else dict(activate_when)
    )
    aw_model = ActivateWhenModel.model_validate(
        {
            "capability": aw_input.get("capability"),
            "target": _sanitize_text(
                str(aw_input.get("target") or ""), field_name="activate_when.target", required=True
            ),
            "detail": _sanitize_text(
                str(aw_input.get("detail") or ""), field_name="activate_when.detail"
            ),
        }
    )
    clean_evidence = _validate_evidence_paths(
        eng_path, evidence, field_name="evidence", required=True
    )
    clean_target_phase = (
        normalize_phase(target_phase).value if str(target_phase or "").strip() else ""
    )
    clean_req_auth = _sanitize_text(required_authorization, field_name="required_authorization")

    deferred_path = _deferred_path(eng_path)
    with state.workflow_lock(eng_path), state.lock_file(deferred_path):
        resolved_origin_task, resolved_origin_phase = _resolve_origin_context(
            eng_path,
            task_id=clean_task,
            origin_task_id=origin_task_id,
            origin_phase=origin_phase,
        )
        store = _load_store(eng_path)
        records = list(store.get("deferred") or [])
        record_id = _next_deferred_id(records)
        record = DeferredRecordModel(
            id=record_id,
            coverage_key=clean_cov,
            hypothesis_id=clean_hyp,
            task_id=clean_task,
            reason=clean_reason,
            activate_when=aw_model,
            evidence=clean_evidence,
            origin_phase=resolved_origin_phase,
            origin_task_id=resolved_origin_task,
            target_phase=clean_target_phase,
            required_authorization=clean_req_auth,
            status="waiting",
            created_at=_now_iso(),
        ).model_dump()
        records.append(record)
        store["deferred"] = records
        _save_store(eng_path, store)

    return record


def _artifact_exists_on_disk(eng_path: Path, candidate: str) -> str | None:
    cleaned = str(candidate or "").strip().replace("\\", "/")
    if not cleaned:
        return None
    parts = [part for part in cleaned.split("/") if part]
    if len(parts) < 2 or parts[0].lower() != "evidence":
        return None
    if evidence_reference_path_errors("activate_when.target", cleaned, eng_path):
        return None
    resolved = (eng_path / cleaned).resolve()
    if resolved.is_file() and not resolved.is_symlink() and resolved.stat().st_size > 0:
        return cleaned
    return None


def evaluate_reactivations_locked(
    eng_path: Path,
    *,
    deferred_id: str = "",
    capability: str = "",
    target: str = "",
    evidence: Sequence[str] = (),
    detail: str = "",
) -> dict[str, Any]:
    """Evaluate waiting deferred records under caller-held ``workflow_lock``.

    Triggered only by explicit authenticated transitions; never performs background
    polling or automatic command execution.
    """
    norm_id = _normalize_deferred_id(deferred_id) if str(deferred_id or "").strip() else ""
    clean_cap = str(capability or "").strip()
    if clean_cap and clean_cap not in ACTIVATION_CAPABILITIES:
        raise ValueError(
            f"unknown activation capability {clean_cap!r}; expected one of {ACTIVATION_CAPABILITIES}"
        )
    clean_target = _sanitize_text(target, field_name="target")
    _ = _sanitize_text(detail, field_name="detail")
    clean_evidence = (
        _validate_evidence_paths(eng_path, evidence, field_name="evidence", required=False)
        if evidence
        else []
    )

    deferred_path = _deferred_path(eng_path)
    ptt_path = eng_path / "state" / "ptt.md"
    reactivated_items: list[dict[str, Any]] = []
    blocked_items: list[dict[str, Any]] = []
    waiting_items: list[dict[str, Any]] = []
    evaluated_ids: list[str] = []

    with state.lock_file(deferred_path):
        store = _load_store(eng_path)
        records = list(store.get("deferred") or [])
        if norm_id and not any(entry.get("id") == norm_id for entry in records):
            raise ValueError(f"deferred record {norm_id!r} not found")

        mutated = False
        for entry in records:
            entry_id = str(entry["id"])
            if norm_id and entry_id != norm_id:
                continue

            entry_status = str(entry.get("status") or "")
            if entry_status == "resolved":
                if norm_id:
                    raise ValueError(f"deferred record {norm_id} is already resolved")
                continue
            if entry_status == "reactivated":
                if norm_id:
                    evaluated_ids.append(entry_id)
                    reactivated_items.append(dict(entry))
                continue
            if entry_status == "blocked" and not norm_id:
                continue

            evaluated_ids.append(entry_id)
            aw = entry["activate_when"]
            entry_cap = str(aw["capability"])

            if clean_cap and clean_cap != entry_cap:
                waiting_items.append({"id": entry_id, "reason": "capability mismatch"})
                continue

            if entry_cap == "scope_approved":
                if not norm_id and clean_cap not in ("", "scope_approved"):
                    waiting_items.append({"id": entry_id, "reason": "capability mismatch"})
                    continue
                if clean_target and not _targets_match(aw["target"], clean_target):
                    waiting_items.append({"id": entry_id, "reason": "target mismatch"})
                    continue
                scope_met, permitted, block_reason, waiting_reason = _evaluate_scope_and_roe(
                    eng_path, entry
                )
                if not scope_met:
                    waiting_items.append({"id": entry_id, "reason": waiting_reason})
                    continue
                if not permitted:
                    entry["status"] = "blocked"
                    entry["blocked_reason"] = redact_single_line(block_reason)
                    mutated = True
                    blocked_items.append(dict(entry))
                    continue
                react_evidence = list(clean_evidence)
            else:
                # Non-scope capabilities require an explicit matching transition signal + evidence.
                if not clean_cap and not norm_id:
                    waiting_items.append(
                        {"id": entry_id, "reason": "transition capability not met"}
                    )
                    continue
                if clean_target and not _targets_match(aw["target"], clean_target):
                    waiting_items.append({"id": entry_id, "reason": "target mismatch"})
                    continue

                react_evidence = list(clean_evidence)
                if not react_evidence and entry_cap == "required_artifact_available":
                    disk_artifact = _artifact_exists_on_disk(eng_path, str(aw.get("target") or ""))
                    if disk_artifact is not None:
                        react_evidence = [disk_artifact]
                if not react_evidence:
                    waiting_items.append(
                        {
                            "id": entry_id,
                            "reason": "condition not met (missing transition evidence)",
                        }
                    )
                    continue

                _, permitted, block_reason, _ = _evaluate_scope_and_roe(eng_path, entry)
                if not permitted:
                    entry["status"] = "blocked"
                    entry["blocked_reason"] = redact_single_line(block_reason)
                    mutated = True
                    blocked_items.append(dict(entry))
                    continue

            # Condition is met AND canonical scope.yaml / ROE permits the action.
            # Queue a concrete [ ] PTT task without executing any target command.
            with state.lock_file(ptt_path):
                queued_id = _allocate_queued_task_id(ptt_path, entry_id)
                eff_phase = _resolve_target_phase(entry).value
                task_title = _build_queued_task_title(entry)
                task_note = _build_queued_task_note(entry, react_evidence)
                ptt.create_task(ptt_path, queued_id, task_title, eff_phase, task_note)

            entry["status"] = "reactivated"
            entry["reactivated_at"] = _now_iso()
            entry["queued_task_id"] = queued_id
            entry["blocked_reason"] = ""
            entry["reactivation_evidence"] = react_evidence
            mutated = True
            reactivated_items.append(dict(entry))

        if mutated:
            store["deferred"] = records
            _save_store(eng_path, store)

    return {
        "evaluated": evaluated_ids,
        "reactivated": reactivated_items,
        "blocked": blocked_items,
        "waiting": waiting_items,
    }


def evaluate_reactivations(
    eng_dir: str | Path,
    *,
    deferred_id: str = "",
    capability: str = "",
    target: str = "",
    evidence: Sequence[str] = (),
    detail: str = "",
) -> dict[str, Any]:
    """Evaluate waiting deferred records atomically under ``workflow_lock``."""
    eng_path = state.require_existing_eng_dir(eng_dir)
    with state.workflow_lock(eng_path):
        return evaluate_reactivations_locked(
            eng_path,
            deferred_id=deferred_id,
            capability=capability,
            target=target,
            evidence=evidence,
            detail=detail,
        )


def reactivate_deferred(
    eng_dir: str | Path,
    *,
    deferred_id: str = "",
    capability: str = "",
    target: str = "",
    evidence: Sequence[str] = (),
    detail: str = "",
) -> dict[str, Any]:
    """Explicitly trigger reactivation evaluation for one or matching deferred items."""
    if not str(deferred_id or "").strip() and not str(capability or "").strip():
        raise ValueError("id or capability is required for REACTIVATE")
    return evaluate_reactivations(
        eng_dir,
        deferred_id=deferred_id,
        capability=capability,
        target=target,
        evidence=evidence,
        detail=detail,
    )


def resolve_deferred(
    eng_dir: str | Path,
    *,
    deferred_id: str,
    resolution_outcome: str,
    resolution_evidence: Sequence[str],
) -> dict[str, Any]:
    """Resolve a deferred record while preserving its full deferral-to-resolution audit trail."""
    eng_path = state.require_existing_eng_dir(eng_dir)
    norm_id = _normalize_deferred_id(deferred_id)
    clean_outcome = _sanitize_text(
        resolution_outcome, field_name="resolution_outcome", required=True
    )
    clean_res_evidence = _validate_evidence_paths(
        eng_path, resolution_evidence, field_name="resolution_evidence", required=True
    )

    deferred_path = _deferred_path(eng_path)
    with state.workflow_lock(eng_path), state.lock_file(deferred_path):
        store = _load_store(eng_path)
        records = list(store.get("deferred") or [])
        target_entry: dict[str, Any] | None = None
        for entry in records:
            if entry.get("id") == norm_id:
                target_entry = entry
                break
        if target_entry is None:
            raise ValueError(f"deferred record {norm_id!r} not found")
        if target_entry.get("status") == "resolved":
            raise ValueError(f"deferred record {norm_id} is already resolved")

        target_entry["status"] = "resolved"
        target_entry["resolved_at"] = _now_iso()
        target_entry["resolution_outcome"] = clean_outcome
        target_entry["resolution_evidence"] = clean_res_evidence
        store["deferred"] = records
        _save_store(eng_path, store)
        return dict(target_entry)


def load_deferred_records(eng_dir: str | Path) -> list[dict[str, Any]]:
    """Return all deferred records for ``eng_dir`` (empty list if none exist)."""
    eng_path = state.resolve_eng_dir(eng_dir)
    path = _deferred_path(eng_path)
    if not path.exists():
        return []
    store = _load_store(eng_path)
    return list(store.get("deferred") or [])


def get_deferred(eng_dir: str | Path, deferred_id: str) -> dict[str, Any] | None:
    """Return one deferred record by ID or ``None``."""
    norm_id = _normalize_deferred_id(deferred_id)
    for entry in load_deferred_records(eng_dir):
        if entry.get("id") == norm_id:
            return dict(entry)
    return None


def list_deferred(
    eng_dir: str | Path,
    *,
    status: str | None = None,
    capability: str | None = None,
    deferred_id: str = "",
) -> list[dict[str, Any]]:
    """Return deferred records filtered by optional status, capability, or ID."""
    records = load_deferred_records(eng_dir)
    norm_id = _normalize_deferred_id(deferred_id) if str(deferred_id or "").strip() else ""
    filtered: list[dict[str, Any]] = []
    for entry in records:
        if norm_id and entry.get("id") != norm_id:
            continue
        if status and entry.get("status") != status:
            continue
        if capability and (entry.get("activate_when") or {}).get("capability") != capability:
            continue
        filtered.append(dict(entry))
    return filtered


def deferred_status_summary(eng_dir: str | Path) -> dict[str, Any]:
    """Return non-sensitive deferred testing summary safe for status and checkpoints."""
    records = load_deferred_records(eng_dir)
    counts = {"waiting": 0, "reactivated": 0, "blocked": 0, "resolved": 0}
    items: list[dict[str, Any]] = []
    for entry in records:
        entry_status = str(entry.get("status") or "waiting")
        if entry_status in counts:
            counts[entry_status] += 1
        aw = entry.get("activate_when") or {}
        items.append(
            {
                "id": entry["id"],
                "status": entry_status,
                "coverage_key": entry.get("coverage_key") or "",
                "hypothesis_id": entry.get("hypothesis_id") or "",
                "task_id": entry.get("task_id") or "",
                "capability": aw.get("capability") or "",
                "target": redact_single_line(str(aw.get("target") or "")),
                "origin_phase": entry.get("origin_phase") or "",
                "queued_task_id": entry.get("queued_task_id"),
                "evidence": list(entry.get("evidence") or []),
            }
        )
    return {
        "waiting_count": counts["waiting"],
        "reactivated_count": counts["reactivated"],
        "blocked_count": counts["blocked"],
        "resolved_count": counts["resolved"],
        "items": items,
    }
