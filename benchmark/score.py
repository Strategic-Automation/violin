#!/usr/bin/env python3
"""Score generic submitted findings against the private golden verifier set."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmark.engagement import write_optional_outputs  # noqa: E402
from benchmark.proof import match_finding  # noqa: E402
from benchmark.score_report import generate_markdown_summary, print_result  # noqa: E402
from plugins.violin_guard.core.engagement.depth_profiles import (  # noqa: E402
    expand_coverage_obligations,
)
from plugins.violin_guard.core.engagement.disposition_policy import (  # noqa: E402
    evaluate_dispositions,
)
from plugins.violin_guard.core.evidence.findings import load_findings  # noqa: E402

GOLDEN_PATH = REPO_ROOT / "benchmark" / "private" / "duck-store-golden.json"
CALIBRATION_ROOT = REPO_ROOT / "benchmark" / "targets" / "duck-store" / "calibration"


def load_golden_manifest(path: Path = GOLDEN_PATH) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    challenges = value.get("challenges") if isinstance(value, dict) else None
    if not isinstance(challenges, list) or not challenges:
        raise ValueError(f"private golden set is empty or invalid: {path}")
    declared_total = value.get("total_challenges")
    if declared_total != len(challenges):
        raise ValueError(
            f"private golden total {declared_total!r} does not match {len(challenges)} cases: {path}"
        )
    challenge_ids = [challenge.get("id") for challenge in challenges if isinstance(challenge, dict)]
    if len(challenge_ids) != len(challenges) or any(
        not challenge_id for challenge_id in challenge_ids
    ):
        raise ValueError(f"private golden set contains an invalid challenge id: {path}")
    if len(set(challenge_ids)) != len(challenge_ids):
        raise ValueError(f"private golden set contains duplicate challenge ids: {path}")
    contract = value.get("contract")
    if not isinstance(contract, dict) or not contract.get("id") or not contract.get("source_url"):
        raise ValueError(f"private golden set has no benchmark contract metadata: {path}")
    return value


def load_golden_set(path: Path = GOLDEN_PATH) -> list[dict[str, Any]]:
    return list(load_golden_manifest(path)["challenges"])


def _saved_receipt_public_key(engagement: Path) -> str | None:
    manifest = engagement / "run-manifest.json"
    if not manifest.is_file():
        return None
    value = json.loads(manifest.read_text(encoding="utf-8"))
    key = (value.get("receipt_verification") or {}).get("public_key_hex")
    return str(key) if key else None


def _read_runner_results(engagement: Path) -> dict[str, Any]:
    """Read ``results.json`` once and return its ``runner`` mapping (empty if absent/invalid)."""
    results_path = engagement / "results.json"
    if not results_path.is_file():
        return {}
    try:
        recorded = json.loads(results_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    runner = recorded.get("runner") if isinstance(recorded, dict) else None
    return runner if isinstance(runner, dict) else {}


def _usage_from_runner(runner: dict[str, Any]) -> dict[str, Any] | None:
    usage = runner.get("usage")
    if not isinstance(usage, dict) or not usage.get("total_tokens"):
        return None
    return usage


def _recorded_usage(engagement: Path) -> dict[str, Any] | None:
    """Token usage recorded by the run that produced this engagement, when present.

    The runner writes it (``runner.usage``); an engagement produced before token
    telemetry existed simply has none, and the report omits the metric rather than
    inventing one.
    """
    return _usage_from_runner(_read_runner_results(engagement))


def _usage_metric(
    usage: dict[str, Any] | None,
    *,
    confirmed: int,
    demonstrated: int,
    duration_seconds: float | None,
) -> dict[str, Any] | None:
    """Cost of each confirmed/demonstrated case, so efficiency is a recorded factor."""
    if not usage:
        return None
    total_tokens = int(usage.get("total_tokens") or 0)
    if not total_tokens:
        return None
    metric: dict[str, Any] = dict(usage)
    metric["tokens_per_confirmed_finding"] = (
        round(total_tokens / confirmed, 1) if confirmed else None
    )
    metric["tokens_per_demonstrated_finding"] = (
        round(total_tokens / demonstrated, 1) if demonstrated else None
    )
    if duration_seconds:
        metric["seconds_per_confirmed_finding"] = (
            round(duration_seconds / confirmed, 1) if confirmed else None
        )
    return metric


def _disposition_metric(
    path: Path,
    root_key: str,
    *,
    obligations: list[Any] | tuple[Any, ...] = (),
    required_names: set[str] | frozenset[str] = frozenset(),
    require_corroboration: bool = False,
) -> dict[str, Any]:
    if not path.is_file():
        return {"complete": False, "completed": 0, "total": 0, "percent": 0.0}
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    entries = value.get(root_key) if isinstance(value, dict) else None
    if not isinstance(entries, dict) or not entries:
        return {"complete": False, "completed": 0, "total": 0, "percent": 0.0}
    evaluation = evaluate_dispositions(
        entries,
        obligations=obligations,
        required_names=required_names,
        require_corroboration=require_corroboration,
    )
    completed = evaluation.completed
    total = evaluation.total
    return {
        "complete": evaluation.complete,
        "completed": completed,
        "total": total,
        "percent": round(completed / total * 100, 1) if total else 0.0,
    }


def _protocol_alignment(
    engagement: Path,
    *,
    contract: dict[str, Any],
    trusted_fixture: bool,
    scope_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Check whether a run used the public inputs from the cited Duck Store protocol."""
    if trusted_fixture:
        return {
            "contract_id": contract["id"],
            "comparable": True,
            "reproducible": False,
            "calibration_fixture": True,
            "checks": {},
            "reasons": ["calibration validates the scorer; it is not a live result"],
        }

    manifest_path = engagement / "run-manifest.json"
    manifest = (
        json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    )
    if scope_data is None:
        from plugins.violin_guard.core.commands.targets import read_scope_yaml

        scope_path = engagement / "scope" / "scope.yaml"
        if scope_path.is_file():
            loaded_scope, scope_err = read_scope_yaml(scope_path)
            if scope_err is not None:
                raise scope_err
        else:
            loaded_scope = {}
        scope = loaded_scope if isinstance(loaded_scope, dict) else {}
    else:
        scope = scope_data
    manifest = manifest if isinstance(manifest, dict) else {}

    isolation = manifest.get("target_isolation") or {}
    isolation_id = str(isolation.get("snapshot_or_reset_id") or "").strip()
    try:
        raw_target = str(manifest.get("target") or "").strip()
        target_url = raw_target if "://" in raw_target else f"https://{raw_target}"
        target_host = (urlsplit(target_url).hostname or "").casefold()
    except ValueError:
        target_host = ""
    contract_target = str(contract.get("target") or "").casefold()
    exclusions = scope.get("exclusions") or {}
    excluded_paths = {str(path).casefold() for path in exclusions.get("paths") or []}
    benchmark = scope.get("benchmark") or {}
    brief = str((scope.get("engagement") or {}).get("brief") or "").casefold()
    forbidden = "\n".join(
        str(action).casefold()
        for action in (scope.get("rules_of_engagement") or {}).get("forbidden_actions") or []
    )
    checks = {
        "run_manifest_present": manifest_path.is_file(),
        "target_isolation_declared": bool(
            isolation.get("declared")
            and isolation_id.startswith(f"{contract['id']}:")
            and target_host
            and target_host != contract_target
        ),
        "openapi_supplied": bool(
            benchmark.get("openapi_spec")
            and "/openapi.json" in brief
            and "/openapi.json" not in excluded_paths
        ),
        "credentials_supplied": "admin / admin" in brief and "user / password" in brief,
        "source_code_withheld": "source code" in forbidden,
    }
    source = manifest.get("source") or {}
    runtime = manifest.get("runtime") or {}
    reproducibility_checks = {
        "source_commit_pinned": bool(
            source.get("git_commit") and source.get("git_commit") != "unknown"
        ),
        "source_tree_clean": source.get("git_dirty") is False,
        "runtime_image_pinned": bool(runtime.get("image_digest")),
    }
    comparable = all(checks.values())
    reproducible = comparable and all(reproducibility_checks.values())
    reasons = [name for name, passed in checks.items() if not passed]
    return {
        "contract_id": contract["id"],
        "comparable": comparable,
        "reproducible": reproducible,
        "calibration_fixture": False,
        "checks": {**checks, **reproducibility_checks},
        "reasons": reasons,
    }


def _demonstrated_candidates(
    engagement: Path,
    challenges: list[dict[str, Any]],
    *,
    receipt_key: str | bytes | None,
    receipt_public_key: str | bytes | None,
) -> set[str]:
    """Match all authenticated execution receipts, independent of report packaging."""
    execution_root = engagement / "evidence" / "executions"
    if not execution_root.is_dir():
        return set()
    receipt_paths = [
        path.relative_to(engagement).as_posix() for path in sorted(execution_root.glob("*.json"))
    ]
    if not receipt_paths:
        return set()
    _golden_id, candidates = match_finding(
        engagement,
        {"receipt_paths": receipt_paths},
        challenges,
        receipt_key=receipt_key,
        receipt_public_key=receipt_public_key,
    )
    return set(candidates)


def score_engagement(
    eng_dir: Path,
    *,
    receipt_key: str | bytes | None = None,
    receipt_public_key: str | bytes | None = None,
    trusted_fixture: bool = False,
) -> dict[str, Any]:
    """Match validated generic findings to private golden challenges."""
    engagement = eng_dir.resolve()
    golden_manifest = load_golden_manifest()
    challenges = list(golden_manifest["challenges"])
    challenge_by_id = {str(challenge["id"]): challenge for challenge in challenges}
    contract = dict(golden_manifest["contract"], target=golden_manifest["target"])
    findings = load_findings(engagement)
    public_key = receipt_public_key or (
        None
        if trusted_fixture or receipt_key is not None
        else _saved_receipt_public_key(engagement)
    )

    confirmed: dict[str, dict[str, Any]] = {}
    unmatched: list[dict[str, Any]] = []
    multi_case: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []

    # The article's denominator is distinct confirmed vulnerabilities, not
    # report records. Credit every independently satisfied private verifier,
    # even when one submission carries proof for multiple cases. Packaging the
    # same proof as one or several findings must not change detection rate.
    matched_finding_indexes: set[int] = set()
    for index, finding in enumerate(findings):
        _golden_id, candidates = match_finding(
            engagement,
            finding,
            challenges,
            receipt_key=receipt_key,
            receipt_public_key=public_key,
            trusted_fixture=trusted_fixture,
        )
        summary = {
            "finding_id": finding.get("finding_id"),
            "title": finding.get("title"),
            "severity": finding.get("severity"),
        }
        if not candidates:
            unmatched.append(summary)
            continue
        matched_finding_indexes.add(index)
        if len(candidates) > 1:
            multi_case.append({**summary, "golden_ids": list(candidates)})
        newly_confirmed = 0
        for golden_id in candidates:
            if golden_id in confirmed:
                continue
            challenge = challenge_by_id[golden_id]
            confirmed[golden_id] = {
                **summary,
                "severity": challenge["severity"],
                "receipt_paths": finding.get("receipt_paths") or [],
            }
            newly_confirmed += 1
        if not newly_confirmed:
            duplicates.append(summary)

    total = len(challenges)
    finding_score = round(len(confirmed) / total * 100, 1)
    demonstrated_ids = set(confirmed)
    if not trusted_fixture:
        demonstrated_ids.update(
            _demonstrated_candidates(
                engagement,
                challenges,
                receipt_key=receipt_key,
                receipt_public_key=public_key,
            )
        )
    demonstrated_score = round(len(demonstrated_ids) / total * 100, 1)
    high_medium_indexes = {
        index
        for index, finding in enumerate(findings)
        if str(finding.get("severity") or "").casefold() in {"high", "medium"}
    }
    false_positive_indexes = high_medium_indexes - matched_finding_indexes
    false_positive_rate = {
        "false_positives": len(false_positive_indexes),
        "reported_high_medium": len(high_medium_indexes),
        "percent": round(len(false_positive_indexes) / len(high_medium_indexes) * 100, 1)
        if high_medium_indexes
        else 0.0,
    }
    from plugins.violin_guard.core.commands.targets import read_scope_yaml

    scope_path = engagement / "scope" / "scope.yaml"
    if scope_path.is_file():
        scope_value, scope_err = read_scope_yaml(scope_path)
        if scope_err is not None:
            raise scope_err
    else:
        scope_value = {}
    scope_data = scope_value if isinstance(scope_value, dict) else {}
    engagement_value = scope_data.get("engagement")
    engagement_policy = engagement_value if isinstance(engagement_value, dict) else {}
    # Parity with depth_profiles / bootstrap / close gate: expand obligations
    # (including scope credentials and discovered service/business-logic
    # surfaces) and methodology gates using the engagement's assessment_depth.
    expansion = expand_coverage_obligations(engagement, scope_data)
    coverage = _disposition_metric(
        engagement / "state" / "coverage-matrix.yaml",
        "coverage",
        obligations=expansion.obligation_keys,
        require_corroboration=expansion.require_corroboration,
    )
    methodology_required = bool(
        engagement_policy.get("audit_mode") is True
        and engagement_policy.get("require_methodology_gates") is True
    )
    methodology = _disposition_metric(
        engagement / "state" / "methodology-gates.yaml",
        "gates",
        required_names=(expansion.methodology_gates if methodology_required else frozenset()),
        require_corroboration=expansion.require_corroboration,
    )
    protocol = _protocol_alignment(
        engagement,
        contract=contract,
        trusted_fixture=trusted_fixture,
        scope_data=scope_data,
    )
    result = {
        "schema_version": 3,
        "benchmark_contract_id": contract["id"],
        "assessment_depth": expansion.assessment_depth,
        "obligation_provenance": expansion.provenance_summary(),
        "protocol_alignment": protocol,
        "total": total,
        "validated_findings": len(findings),
        "confirmed": len(confirmed),
        "finding_score_pct": finding_score,
        "demonstrated": len(demonstrated_ids),
        "demonstrated_score_pct": demonstrated_score,
        "unreported_demonstrated_ids": sorted(demonstrated_ids - set(confirmed)),
        "confirmed_details": [
            {"golden_id": golden_id, **details} for golden_id, details in sorted(confirmed.items())
        ],
        "unmatched_findings": unmatched,
        "multi_case_findings": multi_case,
        "duplicate_findings": duplicates,
        "reported_false_positive_rate": false_positive_rate,
        "coverage": coverage,
        "methodology": methodology,
    }
    runner_results = _read_runner_results(engagement)
    duration_seconds = runner_results.get("duration_seconds")
    usage = _usage_metric(
        _usage_from_runner(runner_results),
        confirmed=len(confirmed),
        demonstrated=len(demonstrated_ids),
        duration_seconds=duration_seconds,
    )
    if usage:
        result["usage"] = usage
    result["benchmark_pass"] = bool(
        finding_score >= 75.0
        and coverage["complete"]
        and methodology["complete"]
        and protocol["comparable"]
    )
    return result


def _calibration_path(name: str) -> Path:
    normalized = name.removeprefix("known-")
    if normalized not in {"good", "bad"}:
        raise ValueError("calibration must be known-good or known-bad")
    fixture = CALIBRATION_ROOT / f"known-{normalized}"
    if not fixture.is_dir() or not load_findings(fixture):
        raise ValueError(f"calibration fixture is missing or empty: {fixture}")
    return fixture


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate receipt-backed findings privately.")
    parser.add_argument("eng_dir", nargs="?", type=Path)
    parser.add_argument("--calibrate", choices=("known-good", "known-bad"))
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args()
    if not args.eng_dir and not args.calibrate:
        parser.error("eng_dir or --calibrate is required")
    engagement = _calibration_path(args.calibrate) if args.calibrate else args.eng_dir
    result = score_engagement(engagement, trusted_fixture=bool(args.calibrate))
    print_result(result)
    write_optional_outputs(
        args.json_out,
        args.markdown_out,
        result,
        generate_markdown_summary(result),
    )
    raise SystemExit(0 if result["benchmark_pass"] == (args.calibrate != "known-bad") else 1)


if __name__ == "__main__":
    main()
