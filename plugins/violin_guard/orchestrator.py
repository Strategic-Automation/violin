"""Deterministic, surface-driven multi-wave orchestrator (generic OWASP/API9/PTES).

Turns discovered engagement artifacts (OpenAPI/Swagger schemas, JS bundles, service
inventory, hypotheses, findings) into independent specialist lane specs so parallel
sub-agent coverage does not depend on single-prompt LLM whim. Contains zero
target-specific rules or evaluator knowledge.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

__all__ = [
    "LANE_OUTPUT_SCHEMA",
    "build_wave_plan",
    "discover_schema_families",
    "route_skill_for_family",
]

# Structured summary contract for specialist delegate_task / wave lanes.
LANE_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["lane_id", "tested_operations", "finding_ids"],
    "properties": {
        "lane_id": {"type": "string"},
        "tested_operations": {"type": "array", "items": {"type": "string"}},
        "finding_ids": {"type": "array", "items": {"type": "string"}},
        "follow_up_leads": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "string"},
    },
}

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})

_FAMILY_SKILL_HINTS: tuple[tuple[re.Pattern[str], tuple[str, str]], ...] = (
    (re.compile(r"auth|login|token|jwt|totp|mfa|2fa|oauth|session|user|admin|role|profile"), ("identity-auth", "idor-access-control")),
    (re.compile(r"upload|import|export|fetch|webhook|url|file|avatar|media"), ("web-app", "ssrf")),
    (re.compile(r"product|search|filter|query|sort|catalog|review|comment|testimonial"), ("web-app", "sqli")),
    (re.compile(r"cart|order|checkout|coupon|referral|billing|payment|credit|wallet|price"), ("business-logic", "workflow-state-abuse")),
)


def route_skill_for_family(family: str) -> tuple[str, str]:
    """Select a generic specialist skill and default technique for an API path family."""
    key = family.strip().lower()
    for pattern, choice in _FAMILY_SKILL_HINTS:
        if pattern.search(key):
            return choice
    return ("pentest", "recon")


def _load_openapi_spec(eng_dir: Path) -> dict[str, Any] | None:
    recon_dir = eng_dir / "evidence" / "recon"
    if not recon_dir.is_dir():
        return None
    specs = sorted(recon_dir.rglob("*openapi*.json")) + sorted(recon_dir.rglob("*swagger*.json"))
    for spec_path in specs:
        try:
            raw = spec_path.read_text(encoding="utf-8", errors="replace")
            if "{" not in raw:
                continue
            parsed = json.loads(raw[raw.index("{") :])
        except (OSError, ValueError):
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("paths"), dict):
            return parsed
    return None


def _family_for_path(path: str) -> str:
    parts = [p for p in path.strip("/").split("/") if p and not p.startswith("{")]
    # Skip common API version prefixes (/api/v1/users -> users).
    idx = 0
    while idx < len(parts) and re.fullmatch(r"api|v\d+(?:\.\d+)?", parts[idx], re.I):
        idx += 1
    if idx < len(parts):
        return parts[idx].lower()
    return parts[0].lower() if parts else "root"


def _tested_exec_blob(eng_dir: Path) -> str:
    exec_dir = eng_dir / "evidence" / "executions"
    if not exec_dir.is_dir():
        return ""
    parts: list[str] = []
    for rec in exec_dir.glob("*.json"):
        try:
            data = json.loads(rec.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        parts.append(str(data.get("command") or ""))
    return "\n".join(parts).lower()


def discover_schema_families(eng_dir: str | Path) -> list[dict[str, Any]]:
    """Group discovered OpenAPI/Swagger operations by path family with tested status."""
    root = Path(eng_dir)
    spec = _load_openapi_spec(root)
    if spec is None:
        return []
    exec_blob = _tested_exec_blob(root)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for path, item in sorted(spec["paths"].items()):
        if not isinstance(item, dict):
            continue
        family = _family_for_path(path)
        pat = re.compile(
            re.escape(re.sub(r"\{[^}]+\}", "___", path.lower())).replace("___", r"[^/?\s'\"]+")
        )
        seen_in_exec = bool(exec_blob and pat.search(exec_blob))
        for method in sorted(item):
            if method.lower() in _HTTP_METHODS:
                grouped[family].append(
                    {
                        "op": f"{method.upper()} {path}",
                        "tested": seen_in_exec,
                    }
                )
    families: list[dict[str, Any]] = []
    for family in sorted(grouped):
        ops = grouped[family]
        untested = [entry["op"] for entry in ops if not entry["tested"]]
        skill, technique = route_skill_for_family(family)
        families.append(
            {
                "family": family,
                "skill": skill,
                "technique": technique,
                "total_ops": len(ops),
                "untested_ops": untested,
                "all_ops": [entry["op"] for entry in ops],
            }
        )
    return families


def _js_bundle_paths(eng_dir: Path) -> list[str]:
    recon_dir = eng_dir / "evidence" / "recon"
    if not recon_dir.is_dir():
        return []
    return sorted(
        p.relative_to(eng_dir).as_posix()
        for p in recon_dir.rglob("*.js")
        if p.is_file() and p.stat().st_size > 0
    )


def build_wave_plan(
    eng_dir: str | Path,
    target: str,
    *,
    only_untested: bool = True,
) -> dict[str, Any]:
    """Build a deterministic 4-wave multi-agent plan from discovered engagement state."""
    root = Path(eng_dir)
    families = discover_schema_families(root)
    js_files = _js_bundle_paths(root)

    family_lanes: list[dict[str, Any]] = []
    for fam in families:
        ops = fam["untested_ops"] if only_untested else fam["all_ops"]
        if not ops:
            continue
        lane_id = f"api-{re.sub(r'[^a-z0-9-]+', '-', fam['family']).strip('-') or 'root'}"
        family_lanes.append(
            {
                "lane_id": lane_id,
                "role": "prober",
                "phase": "VULN_RESEARCH",
                "skill": fam["skill"],
                "technique": fam["technique"],
                "operations": ops,
                "goal": (
                    f"Exhaustively test the '{fam['family']}' endpoint family on {target} "
                    f"({len(ops)} operation(s)) across unauthenticated, low-privilege, second-user, "
                    "and elevated contexts using direct curl -isS commands via violin_exec / "
                    "violin_exec_burst. Submit one atomic violin_submit_finding per distinct flaw."
                ),
            }
        )

    waves: list[dict[str, Any]] = [
        {
            "wave": 1,
            "name": "recon",
            "parallel": False,
            "lanes": [
                {
                    "lane_id": "recon-lead",
                    "role": "prober",
                    "phase": "RECON",
                    "skill": "pentest",
                    "technique": "recon",
                    "goal": (
                        f"Execute exhaustive multi-domain recon for {target} per "
                        "skills/pentest/references/recon-matrix.md: record planned sweeps in "
                        "state/ptt.md (status='[ ]'), run full DNS attribution, nmap/TLS, "
                        "metafiles/API schemas, JS bundles, and secondary HTTP methods/routes."
                    ),
                }
            ],
        },
        {
            "wave": 2,
            "name": "api_families",
            "parallel": True,
            "lanes": family_lanes,
        },
        {
            "wave": 3,
            "name": "client_and_workflow",
            "parallel": True,
            "lanes": [
                {
                    "lane_id": "js-audit",
                    "role": "researcher",
                    "phase": "VULN_RESEARCH",
                    "skill": "pentest",
                    "technique": "recon",
                    "artifacts": js_files,
                    "goal": (
                        "Analyze saved client-side JS bundles and schemas for undocumented routes, "
                        "hidden parameters, DOM/HTML injection sinks, redirect handling, and "
                        "client-side auth/role logic. Return concrete follow-up leads."
                    ),
                },
                {
                    "lane_id": "boundary-and-workflow",
                    "role": "prober",
                    "phase": "VULN_RESEARCH",
                    "skill": "business-logic",
                    "technique": "workflow-state-abuse",
                    "goal": (
                        f"Probe multi-step workflows and boundary tokens on {target}: partial-auth "
                        "or algorithm-confused tokens, rate-limiting/lockout sampling, negative/zero/"
                        "oversized numeric inputs, replay/reuse, and client-controlled pricing/credit."
                    ),
                },
            ],
        },
        {
            "wave": 4,
            "name": "adversarial_closeout",
            "parallel": False,
            "lanes": [
                {
                    "lane_id": "closeout-audit",
                    "role": "researcher",
                    "phase": "REPORTING",
                    "skill": "pentest",
                    "technique": "reporting",
                    "goal": (
                        "Audit hypotheses.md, evidence/findings.jsonl, and untested OpenAPI "
                        "operations: confirm every Validated/Demonstrated flaw has its own atomic "
                        "finding with literal HTTP response headers, flag missed auth/upload/write "
                        "checks, complete dispositions, and generate the final report."
                    ),
                }
            ],
        },
    ]
    return {
        "schema_version": 1,
        "target": target,
        "eng_dir": str(root),
        "total_schema_families": len(families),
        "untested_family_lanes": len(family_lanes),
        "output_schema": LANE_OUTPUT_SCHEMA,
        "waves": waves,
    }
