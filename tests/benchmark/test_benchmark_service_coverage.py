"""Coverage parity between the framework close gate and the benchmark scorer.

``#151`` derives per-service coverage obligations from the engagement's service
inventory. The framework close gate requires a disposition for the declared
obligations *plus* those dynamic obligations. The scorer must evaluate the same
obligation set, otherwise a compliant engagement that dispositions a discovered
service is reported as having unrecognised keys and incomplete coverage.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from benchmark.score import score_engagement
from plugins.violin_guard.core.engagement.service_inventory import (
    ServiceInstance,
    obligation_key,
    service_checks,
)


def _engagement(root: Path, *, include_service_cells: bool) -> list[str]:
    root.mkdir(parents=True, exist_ok=True)
    (root / "scope").mkdir(exist_ok=True)
    (root / "state").mkdir(exist_ok=True)
    declared = "get /api/v1/users/"
    (root / "scope" / "scope.yaml").write_text(
        yaml.safe_dump({"engagement": {"coverage_obligations": [declared]}}),
        encoding="utf-8",
    )
    instance = ServiceInstance(
        host="duck-store.escape.tech",
        transport="tcp",
        port=443,
        service="https",
        tls=True,
        confidence=9,
    )
    (root / "state" / "service-inventory.jsonl").write_text(
        json.dumps(
            {
                "type": "service_observation",
                "host": instance.host,
                "transport": instance.transport,
                "port": instance.port,
                "service": instance.service,
                "tls": instance.tls,
                "confidence": instance.confidence,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    service_keys = [obligation_key(instance, check) for check in service_checks(instance)]
    matrix = {
        declared: {"status": "tested", "evidence_or_reason": "evidence/recon/users-unauth.txt"},
    }
    if include_service_cells:
        matrix.update(
            {
                key: {"status": "tested", "evidence_or_reason": "evidence/recon/service-banner.txt"}
                for key in service_keys
            }
        )
    (root / "state" / "coverage-matrix.yaml").write_text(
        yaml.safe_dump({"coverage": matrix}),
        encoding="utf-8",
    )
    return service_keys


def test_scorer_requires_a_disposition_for_every_discovered_service(
    tmp_path: Path,
) -> None:
    service_keys = _engagement(tmp_path, include_service_cells=False)

    result = score_engagement(tmp_path)

    coverage = result["coverage"]
    assert coverage["total"] == 1 + len(service_keys)
    assert coverage["completed"] == 1
    assert coverage["complete"] is False


def test_scorer_credits_discovered_service_obligations_once_dispositioned(
    tmp_path: Path,
) -> None:
    service_keys = _engagement(tmp_path, include_service_cells=True)
    assert service_keys

    result = score_engagement(tmp_path)

    coverage = result["coverage"]
    assert coverage["complete"] is True
    assert coverage["completed"] == coverage["total"]
    assert coverage["percent"] == 100.0
