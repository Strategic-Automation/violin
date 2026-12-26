"""Render structured findings into closeout report artifacts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from ...core.engagement import depth_profiles, state

_SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")


def generate_findings_yaml(
    engagement: Path, records: list[dict[str, Any]], *, force: bool = False
) -> Path:
    """Render a machine-readable finding summary from validated records."""
    if not records:
        raise ValueError(
            "no validated findings in evidence/findings.jsonl; submit confirmed findings "
            "with violin_submit_finding, or record tested negative results with the required dispositions"
        )
    output = engagement / "evidence" / "reporting" / "findings.yaml"
    state.ensure_dir(output.parent)
    with state.lock_file(output):
        if output.exists() and not force:
            raise ValueError("findings.yaml exists; pass force=True to regenerate")
        expansion = depth_profiles.expand_coverage_obligations(engagement)
        depth_changes = depth_profiles.read_depth_changes(engagement)
        payload: dict[str, Any] = {
            "engagement": engagement.name,
            "assessment_depth": expansion.assessment_depth,
            "obligation_provenance": expansion.provenance_summary(),
            "findings": records,
        }
        if depth_changes:
            payload["depth_changes"] = depth_changes
        if expansion.limitations:
            payload["limitations"] = list(expansion.limitations)
        state.atomic_text(
            output,
            yaml.safe_dump(
                payload,
                sort_keys=False,
                allow_unicode=True,
            ),
        )
    return output


def _evidence_lines(record: dict[str, Any]) -> list[str]:
    """Render the per-finding Evidence section with both proof roles labelled.

    Receipts authenticate that the cited command executed and name the files it
    wrote; the declared ``evidence_paths`` carry the decisive response bytes the
    finding rests on. Both sets are rendered, the difference between them is
    stated when they are not identical (rather than dropping either), and a
    finding with no declared evidence is visibly marked under the
    ``evidence_complete`` semantics.
    """
    receipts = list(record.get("receipt_paths") or [])
    evidence = list(record.get("evidence_paths") or [])
    lines = [
        "### Evidence",
        "",
        "**Authenticating receipts (signed execution receipts):**",
        "",
        *[f"- `{path}`" for path in receipts],
        "",
        "**Declared evidence (decisive response bytes):**",
        "",
    ]
    if evidence:
        lines.extend(f"- `{path}`" for path in evidence)
    else:
        lines.append(
            "> Note: no declared evidence_paths — evidence_complete: false "
            "(proof carries no literal HTTP response bytes)."
        )
    lines.append("")
    if set(evidence) != set(receipts):
        lines.extend(
            [
                "> The declared evidence and the authenticating receipts are distinct "
                + "sets: the receipts prove the command executed, while the declared "
                + "evidence holds the decisive response bytes.",
                "",
            ]
        )
    return lines


def _provenance_and_limitations_lines(engagement: Path) -> tuple[str, list[str]]:
    """Build report metadata, provenance summary, and quick-depth limitations lines."""
    expansion = depth_profiles.expand_coverage_obligations(engagement)
    summary = expansion.provenance_summary()
    by_prov = summary["by_provenance"]
    depth_changes = depth_profiles.read_depth_changes(engagement)

    lines: list[str] = []
    if expansion.assessment_depth == "quick":
        lines.extend(
            [
                "## Limitations",
                "",
                f"> **Quick Assessment Depth:** {depth_profiles.QUICK_DEPTH_LIMITATION_NOTICE}",
                "",
            ]
        )

    lines.extend(
        [
            "## Coverage & Obligation Provenance",
            "",
            f"- **Assessment Depth:** `{expansion.assessment_depth}`",
            f"- **Independent Negative Corroboration Required:** `{summary['require_corroboration']}`",
            f"- **Coverage Obligations Total:** {summary['total_coverage_obligations']} "
            f"(blocked by scope/ROE guard: {summary['blocked_coverage_obligations']})",
            f"- **Methodology Gates Total:** {summary['total_methodology_gates']}",
            "",
            "| Provenance Source | Obligation Count |",
            "|-------------------|------------------|",
            f"| `client_scope` | {by_prov['client_scope']} |",
            f"| `discovered_surface` | {by_prov['discovered_surface']} |",
            f"| `baseline_methodology` | {by_prov['baseline_methodology']} |",
            f"| `depth_profile` | {by_prov['depth_profile']} |",
            "",
        ]
    )
    if depth_changes:
        lines.extend(
            [
                "### Mid-Engagement Depth Changes",
                "",
                "| Timestamp (UTC) | Transition | Approved By | Reason |",
                "|-----------------|------------|-------------|--------|",
            ]
        )
        for change in depth_changes:
            lines.append(
                f"| {change['timestamp']} | `{change['previous_depth']}` -> `{change['new_depth']}` | "
                f"{change['approved_by']} | {change['reason']} |"
            )
        lines.append("")

    return expansion.assessment_depth, lines


def generate_report_md(
    engagement: Path, records: list[dict[str, Any]], *, target: str, force: bool = False
) -> Path:
    """Render the human report from validated structured finding records."""
    if not records:
        raise ValueError(
            "no validated findings in evidence/findings.jsonl; submit confirmed findings "
            "with violin_submit_finding, or record tested negative results with the required dispositions"
        )
    output = engagement / "reporting" / "report.md"
    state.ensure_dir(output.parent)
    with state.lock_file(output):
        if output.exists() and not force:
            raise ValueError("report.md exists; pass force=True to regenerate")
        assessment_depth, provenance_lines = _provenance_and_limitations_lines(engagement)
        counts = {
            severity: sum(1 for record in records if record["severity"] == severity)
            for severity in _SEVERITY_ORDER
        }
        lines = [
            f"# Security Assessment Report — {target}",
            "",
            f"- **Engagement:** {engagement.name}",
            f"- **Target:** {target}",
            f"- **Assessment Depth:** `{assessment_depth}`",
            f"- **Findings:** {len(records)}",
            "",
            "## Executive Summary",
            "",
            "<!-- Describe engagement posture, threat context, and overall risk here. -->",
            "",
            "",
            *provenance_lines,
            "## Severity Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            *[f"| {severity} | {counts[severity]} |" for severity in _SEVERITY_ORDER],
            "",
        ]
        for record in records:
            lines.extend(
                [
                    f"## {record['finding_id']}: {record['title']}",
                    "",
                    f"- **Severity:** {record['severity']}",
                    "",
                    record["summary"],
                    "",
                    *_evidence_lines(record),
                ]
            )
        state.atomic_text(output, "\n".join(lines).rstrip() + "\n")
    return output
