"""Phase exit gates, methodology gates, coverage matrix, and note redaction."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from ..core.engagement import deferred, hypotheses, ptt
from ..core.engagement.component_inventory import (
    COMPONENT_INVENTORY_RELATIVE_PATH,
    VALID_LAYERS,
    read_component_inventory,
)
from ..core.engagement.depth_profiles import (
    DepthExpansionResult,
    expand_coverage_obligations,
    load_assessment_depth,
    resolve_assessment_depth,
)
from ..core.engagement.disposition_policy import (
    EXPECTED_METHODOLOGY_GATES,
    evaluate_dispositions,
    evaluate_negative_confidence,
)
from ..core.engagement.openapi_inventory import discover_schema_families
from ..core.engagement.phases import canonical_phase_key
from ..core.engagement.service_inventory import credential_obligations
from ..core.evidence import findings, history
from ..core.evidence.redaction import redact_single_line
from ..gates import scope_gate

# A REPORTING close is satisfied by a command that produced authenticated proof of
# impact: one executed in an exploitation/later phase, or one executed under VULN_RESEARCH
# with a trusting receipt (validation proof-of-concepts legitimately live there).
_LATER_PROOF_PHASES = frozenset({"EXPLOITATION", "POST_EXPLOITATION", "PRIVESC", "FLAGS"})


def _redact_sensitive_note(note: str) -> str:
    """Prevent credentials and bearer tokens from entering PTT state notes."""
    return redact_single_line(note)


def _with_skill_token(note: str, skill: str, digest: str) -> str:
    """Keep exactly one replaceable selection token in a PTT note."""
    token = f"[skill:{skill}@{digest}]"
    stripped = re.sub(r"\s*\[skill:[^\]]+\]", "", note).strip()
    return f"{stripped} {token}".strip()


def recon_exit_missing(engagement: Path, *, force: bool = False) -> list[str]:
    """Return missing scope-aware RECON evidence categories (empty when satisfied)."""
    from ..core.commands.targets import read_scope_yaml

    scope_path = engagement / "scope" / "scope.yaml"
    if scope_path.is_file():
        scope_data, scope_err = read_scope_yaml(scope_path)
        if scope_err is not None:
            return [f"invalid scope.yaml: {scope_err}"]
    else:
        scope_data = {}
    resolved_depth = "standard"
    has_http_target = False
    has_domain_or_host = False
    has_network_target = False
    passive_only = False
    if isinstance(scope_data, dict):
        passive_only = str(scope_data.get("mode") or "").strip().lower() == "passive-recon"
        if scope_data:
            try:
                resolved_depth = resolve_assessment_depth(scope_data)
            except ValueError as exc:
                return [f"invalid engagement.assessment_depth in scope.yaml: {exc}"]
        targets_cfg = scope_data.get("targets")
        raw_urls: list[str] = []
        raw_domains: list[str] = []
        raw_ips: list[str] = []
        if isinstance(targets_cfg, dict):
            for key in ("urls", "in_scope_urls", "include"):
                vals = targets_cfg.get(key)
                if isinstance(vals, list):
                    raw_urls.extend(str(v) for v in vals)
            for key in ("domains", "hosts"):
                vals = targets_cfg.get(key)
                if isinstance(vals, list):
                    raw_domains.extend(str(v) for v in vals)
            for key in ("ips", "ip_addresses", "cidrs", "networks"):
                vals = targets_cfg.get(key)
                if isinstance(vals, list):
                    raw_ips.extend(str(v) for v in vals)
        has_http_target = any(
            u.strip().lower().startswith(("http://", "https://")) for u in raw_urls
        )
        has_domain_or_host = bool(raw_domains) or has_http_target
        has_network_target = bool(raw_ips) or has_domain_or_host
    recon_dir = engagement / "evidence" / "recon"
    exec_dir = engagement / "evidence" / "executions"
    has_recon_activity = (
        force
        or resolved_depth == "deep"
        or (recon_dir.is_dir() and any(p.is_file() for p in recon_dir.rglob("*")))
        or (exec_dir.is_dir() and any(p.is_file() for p in exec_dir.rglob("*.json")))
    )
    if not (has_network_target and resolved_depth != "quick" and has_recon_activity):
        return []
    files = (
        [p for p in recon_dir.rglob("*") if p.is_file() and p.stat().st_size > 0]
        if recon_dir.is_dir()
        else []
    )
    names_lower = [p.name.lower() for p in files]
    recon_ptt_tasks = [
        t
        for t in ptt.parse_ptt(engagement / "state" / "ptt.md")
        if ptt.normalize_phase(t.phase).value == "RECON"
    ]
    missing: list[str] = []
    if len(recon_ptt_tasks) < 2:
        missing.append(
            f"recon plan in PTT (RECON needs >= 2 tasks in state/ptt.md, found {len(recon_ptt_tasks)}; "
            "add a queued sweep task with status='[ ]', e.g. "
            "violin_record_ptt(id='PT-104', phase='RECON', status='[ ]', skill='pentest', "
            "technique='recon', title='...', note='...'))"
        )
    if has_domain_or_host and not any(
        re.search(
            r"dns|domain|subdomain|subfinder|dig|amass|crt|vhost|whois|rdap|asn|hosts",
            n,
        )
        for n in names_lower
    ):
        missing.append(
            "domain/DNS/host attribution (A/AAAA/CNAME/MX/TXT/NS, WHOIS/RDAP/CT, vhost or subdomain check)"
        )
    inv = engagement / "state" / "service-inventory.jsonl"
    has_service_inv = (inv.is_file() and inv.stat().st_size > 0) or any(
        re.search(
            r"nmap|masscan|naabu|rustscan|tls|ssl|cert|port|service|banner|testssl|openssl|waf",
            n,
        )
        for n in names_lower
    )
    if not passive_only and not has_service_inv:
        missing.append(
            "port/service/TLS/protection discovery (state/service-inventory.jsonl or nmap/tls capture under evidence/recon/)"
        )
    if has_http_target:
        if not any(
            re.search(
                r"robots|sitemap|security\.txt|well[-_]?known|openapi|swagger|graphql|wsdl|redoc|docs|schema|wayback|gau|archive",
                n,
            )
            for n in names_lower
        ):
            missing.append(
                "crawler/metadata/API-schema check (robots.txt, sitemap.xml, /.well-known/, openapi/graphql/docs, or archive leads)"
            )
        if not passive_only and not any(
            re.search(r"mcp|jsonrpc|graphql|grpc|sse|websocket|ws[-_]?probe|agent[-_]?surface", n)
            for n in names_lower
        ):
            missing.append(
                "non-REST/RPC/agent surface probe (check /mcp/, /sse, /graphql, or JSON-RPC "
                "endpoints — on any 406 mentioning text/event-stream, retry with "
                "Accept: application/json, text/event-stream and POST initialize/tools/list — "
                "save raw response or note absent under evidence/recon/)"
            )
        if not any(
            re.search(r"\.js$|bundle|script|asset|spa|frontend|source[-_]?map", n)
            for n in names_lower
        ):
            missing.append(
                "client-side JS bundle / source-map discovery (save bundle or note none present)"
            )
        if not any(
            re.search(
                r"options|verb|method|routes|ffuf|gobuster|ferox|dirsearch|kiterunner|arjun|wordlist|paths|param",
                n,
            )
            for n in names_lower
        ):
            missing.append(
                "secondary HTTP methods / hidden params / non-obvious route check (OPTIONS/HEAD/PUT/PATCH/DELETE or route probe)"
            )
        comp_path = engagement / COMPONENT_INVENTORY_RELATIVE_PATH
        try:
            has_components = bool(read_component_inventory(comp_path))
        except (OSError, ValueError) as exc:
            has_components = False
            missing.append(f"valid architectural component inventory ({exc})")
        if not passive_only and not has_components:
            missing.append(
                f"architectural component inventory ({COMPONENT_INVENTORY_RELATIVE_PATH.as_posix()} "
                'with JSONL rows {"layer": "<'
                + "|".join(VALID_LAYERS)
                + '>", "name": "<component>", "entrypoint": "<path or route>"})'
            )
    return missing


def deferred_hypothesis_ids(engagement: Path) -> set[str]:
    """Return normalized hypothesis IDs currently held in non-resolved deferred entries."""
    return {
        str(entry.get("hypothesis_id") or "").strip().upper().removeprefix("H-")
        for entry in deferred.list_deferred(engagement)
        if entry.get("hypothesis_id")
        and str(entry.get("status") or "waiting").strip().lower() != "resolved"
    }


def unresolved_hypotheses(
    engagement: Path,
    board: list[Any] | None = None,
    *,
    deferred_hyps: set[str] | None = None,
) -> list[str]:
    """Return H-IDs that block VULN_RESEARCH closure under the authoritative rule."""
    resolved_board = (
        board if board is not None else hypotheses.parse_hypotheses(engagement / "hypotheses.md")
    )
    resolved_deferred = (
        deferred_hyps if deferred_hyps is not None else deferred_hypothesis_ids(engagement)
    )
    return [
        f"H-{item.id}"
        for item in resolved_board
        if item.id.upper().removeprefix("H-") not in resolved_deferred
        and (
            item.canonical_status() == "Candidate"
            or (
                item.canonical_status() == "Likely"
                and not (item.cve_research.strip() and item.exploit_research.strip())
            )
        )
    ]


def attach_deferred_surfacing(
    payload: dict[str, Any],
    eng_dir: str | Path,
    eval_result: dict[str, Any] | None = None,
    *,
    newly_reactivated: list[dict[str, Any]] | None = None,
    newly_blocked: list[dict[str, Any]] | None = None,
) -> None:
    """Attach newly reactivated/blocked or pending-reactivated deferral notices to payload."""
    reactivated = (
        list(newly_reactivated)
        if newly_reactivated is not None
        else list((eval_result or {}).get("reactivated") or [])
    )
    blocked = (
        list(newly_blocked)
        if newly_blocked is not None
        else list((eval_result or {}).get("blocked") or [])
    )
    summary = deferred.deferred_status_summary(eng_dir)
    if reactivated or blocked or summary["reactivated_count"] > 0:
        payload["deferred_reactivations"] = {
            "newly_reactivated": reactivated,
            "newly_blocked": blocked,
            "summary": summary,
        }


def check_negative_confidence_for_close(
    eng_dir: str | Path,
    task_id: str,
    *,
    result_disposition: Any,
    negative_confidence: Any,
) -> tuple[str, ...]:
    """Evaluate negative-confidence requirements when disposition/confidence fields are given."""
    if result_disposition is None and negative_confidence is None:
        return ()
    depth = load_assessment_depth(Path(eng_dir))
    return evaluate_negative_confidence(
        task_id,
        result_disposition=result_disposition,
        negative_confidence=negative_confidence,
        require_corroboration=(depth == "deep"),
    )


def pending_close_errors(engagement: Path, task_id: str) -> list[str]:
    """Return what a close of ``task_id`` would refuse on, without raising."""
    try:
        _validate_phase_exit(engagement, task_id, "[x]")
    except ValueError as exc:
        return [str(exc)]
    return []


def _validate_phase_exit(engagement: Path, task_id: str, status: str) -> None:
    """Block phase completion while required evidence or dispositions are incomplete."""
    if status != "[x]":
        return
    task = next(
        (item for item in ptt.parse_ptt(engagement / "state" / "ptt.md") if item.id == task_id),
        None,
    )
    if task is None:
        raise ValueError(f"PTT task {task_id!r} is missing")
    phase = ptt.normalize_phase(task.phase)
    board = hypotheses.parse_hypotheses(engagement / "hypotheses.md")

    if phase.value == "RECON":
        missing = recon_exit_missing(engagement)
        if missing:
            raise ValueError(
                "RECON cannot close yet for this scope — "
                "save evidence under evidence/recon/ (or state/service-inventory.jsonl) for: "
                + "; ".join(missing)
                + ". Consult references/recon-matrix.md and save a short note file if a category is genuinely absent, passive-only, or excluded by RoE."
            )

    if phase.value == "VULN_RESEARCH":
        scope_path = engagement / "scope" / "scope.yaml"
        scope_data = scope_gate.load_scope(scope_path) if scope_path.is_file() else {}
        close_errors: list[str] = []
        expansion: DepthExpansionResult | None = None
        if isinstance(scope_data, dict):
            try:
                resolve_assessment_depth(scope_data)
            except ValueError as exc:
                close_errors.append(f"invalid engagement.assessment_depth in scope.yaml: {exc}")
        audit_mode = isinstance(scope_data, dict) and (
            (scope_data.get("engagement") or {}).get("audit_mode") is True
        )
        cred_obligations = credential_obligations(
            scope_data if isinstance(scope_data, dict) else None
        )
        if (audit_mode or cred_obligations) and not close_errors:
            expansion = expand_coverage_obligations(engagement, scope_data)
            gates_required = bool(
                audit_mode
                and (scope_data.get("engagement") or {}).get("require_methodology_gates") is True
            )
            if gates_required:
                close_errors.extend(
                    _methodology_gate_errors(engagement, scope_data, expansion=expansion)
                )
            matrix_path = engagement / "state" / "coverage-matrix.yaml"
            if not matrix_path.is_file():
                close_errors.append(
                    "VULN_RESEARCH cannot close until state/coverage-matrix.yaml exists"
                )
            else:
                matrix = yaml.safe_load(matrix_path.read_text(encoding="utf-8"))
                entries = matrix.get("coverage") if isinstance(matrix, dict) else None
                if not isinstance(entries, dict) or not entries:
                    close_errors.append("coverage matrix must contain a non-empty coverage mapping")
                else:
                    obligations = list(expansion.obligation_keys)
                    evaluation = evaluate_dispositions(
                        entries,
                        obligations=obligations,
                        eng_dir=engagement,
                        require_corroboration=expansion.require_corroboration,
                    )
                    existing_keys = {str(key).strip().lower() for key in entries}
                    absent_obligations = [
                        obligation
                        for obligation in evaluation.missing_obligations
                        if obligation not in existing_keys
                    ]
                    unresolved_coverage = [
                        f"{obligation} (no coverage-matrix cell)"
                        for obligation in absent_obligations
                    ]
                    unresolved_coverage.extend(evaluation.entry_errors)
                    unresolved_coverage.extend(evaluation.unrecognized_entries)
                    first_missing = next(iter(absent_obligations), None)
                    if unresolved_coverage:
                        hints = [
                            "how to fix: each obligation needs a coverage-matrix cell",
                            "  - keys are the EXACT lowercased obligation strings from scope.yaml in a flat",
                            "    'coverage:' mapping (no 'routes:' block, no slugified keys)",
                            "  - 'tested' cells: evidence_or_reason cites evidence/ or a hypothesis id",
                            "  - 'not_applicable' cells: cite the probe artifact; 'blocked' cells: name the guard",
                            "  - minimal cell: 'post /api/v1/auth/login': {status: tested,",
                            "    evidence_or_reason: 'evidence/...login.txt HTTP status line'}",
                        ]
                        # Enumerate every key the engagement still owes. A bounded
                        # sample plus "First missing" made the agent guess the rest
                        # one failed close at a time; the keys are cheap (a name,
                        # not a cell) and the guard's contract is to list the
                        # outstanding work together so it can be resolved in one
                        # pass. Cap it so a pathological matrix cannot bloat the
                        # message without bound.
                        if absent_obligations:
                            listed = [str(obligation) for obligation in absent_obligations[:12]]
                            keys = ", ".join(listed)
                            overflow = len(absent_obligations) - len(listed)
                            if overflow:
                                keys += f", +{overflow} more"
                            hints.append(f"  - all {len(absent_obligations)} missing keys: {keys}")
                        shown = unresolved_coverage[:3]
                        remainder = len(unresolved_coverage) - len(shown)
                        message = "undispositioned coverage: " + "; ".join(shown)
                        if remainder:
                            message += f"; +{remainder} more"
                        if first_missing:
                            message += (
                                f". First missing: {first_missing} — use this exact lowercased key"
                            )
                        close_errors.append(message + ". " + " ".join(hints))

        deferred_hyps = deferred_hypothesis_ids(engagement)
        unresolved = unresolved_hypotheses(engagement, board, deferred_hyps=deferred_hyps)
        if unresolved:
            close_errors.append("unresolved hypotheses: " + ", ".join(unresolved))
        else:
            untested_note = engagement / "evidence" / "vuln-research" / "untested-routes.md"
            note_text = (
                untested_note.read_text(encoding="utf-8", errors="replace").lower()
                if untested_note.is_file()
                else ""
            )

            untested_families = [
                fam
                for fam in discover_schema_families(engagement)
                if fam["untested_ops"] and fam["family"].lower() not in note_text
            ]
            if untested_families:
                summary = ", ".join(
                    f"{fam['family']}({len(fam['untested_ops'])})" for fam in untested_families
                )
                total_untested = sum(len(fam["untested_ops"]) for fam in untested_families)
                unmatched_ops = [op for fam in untested_families for op in fam["untested_ops"]]
                listed = ", ".join(unmatched_ops[:25])
                if len(unmatched_ops) > 25:
                    listed += f", +{len(unmatched_ops) - 25} more"
                close_errors.append(
                    f"OWASP API9 inventory gap: {total_untested} discovered OpenAPI/Swagger "
                    f"operation(s) have no matching method+path receipt across families: {summary} "
                    f"unmatched: {listed}. Matching contract: per-segment curl/wget HTTP "
                    "method + URL path in evidence/executions/*.json receipts. "
                    "Dispatch untested families in parallel batches of "
                    "up to 4 via native delegate_task under violin_guard (no canary needed), "
                    "or justify each deferred family by name in evidence/vuln-research/untested-routes.md "
                    "(note: low-privilege probes against admin PUT/DELETE routes test authorization safely "
                    "without mutating state when enforced — test those rather than deferring as destructive)."
                )
            untested_disposals: list[str] = []
            for item in board:
                if item.canonical_status() != "Rejected":
                    continue
                if item.id.upper().removeprefix("H-") in deferred_hyps:
                    continue
                if hypotheses.is_untested_not_implemented_rejection(item):
                    untested_disposals.append(
                        f"H-{item.id} (cheapest test: {(item.cheapest_test or '?').strip()!r})"
                    )
            if untested_disposals:
                close_errors.append(
                    "rejections that never ran their cheapest discriminating test: "
                    + ", ".join(untested_disposals)
                    + ". Execute the test and record Test Command/Test Response/Runtime "
                    "Evidence (or keep the hypothesis active) before closing."
                )

        unconfirmed_stored_xss: list[str] = []
        for item in board:
            if item.canonical_status() != "Rejected":
                continue
            if hypotheses.stored_xss_rejection_errors(item.to_dict()):
                unconfirmed_stored_xss.append(f"H-{item.id}")
        if unconfirmed_stored_xss:
            close_errors.append(
                "stored-XSS rejections without rendered-sink confirmation: "
                + ", ".join(unconfirmed_stored_xss)
                + ". Confirm the rendered HTML/DOM sink as a viewing principal and record "
                "the rendered-sink check before closing."
            )

        if close_errors:
            raise ValueError(
                "VULN_RESEARCH cannot close — fix ALL of the following (they are listed "
                "together so you can resolve them in one pass):\n  - " + "\n  - ".join(close_errors)
            )

    if phase.value == "REPORTING":
        validated = [item for item in board if item.canonical_status() == "Validated"]
        if validated:
            reported_proofs: dict[str, set[Path]] = {}
            for record in findings.load_findings(engagement):
                finding_id = str(record.get("finding_id") or "<unknown>")
                proof_paths: set[Path] = set()
                for receipt_path in record["receipt_paths"]:
                    try:
                        _, evidence = findings._verified_receipt(engagement, receipt_path)
                    except ValueError as exc:
                        raise ValueError(
                            f"finding {record['finding_id']} cites a receipt that does not "
                            f"authenticate its evidence: {exc}"
                        ) from exc
                    proof_paths.add((engagement / receipt_path).resolve())
                    proof_paths.update(evidence.authenticated)
                reported_proofs[finding_id] = proof_paths
            unreported = []
            for item in validated:
                evidence_paths = {
                    (engagement / value.strip()).resolve()
                    for value in item.runtime_evidence.split(",")
                    if value.strip()
                }
                if not evidence_paths:
                    unreported.append(f"H-{item.id} (no runtime evidence recorded)")
                    continue
                for proof_paths in reported_proofs.values():
                    if evidence_paths & proof_paths:
                        break  # a finding authenticates at least one runtime-evidence path
                else:
                    if reported_proofs:
                        first_id, first_proof = next(iter(reported_proofs.items()))
                        candidate = min(evidence_paths - first_proof)
                        unreported.append(
                            f"H-{item.id}: finding {first_id} cites none of its runtime "
                            f"evidence; citing a receipt for {candidate.name} would satisfy it"
                        )
                    else:
                        unreported.append(f"H-{item.id}: no receipt-backed findings submitted")
            if unreported:
                raise ValueError(
                    "REPORTING cannot close: validated hypotheses without a receipt-backed "
                    "finding: "
                    + "; ".join(unreported)
                    + ". Submit findings whose receipts authenticate at least one "
                    "runtime-evidence path."
                )
            if len(reported_proofs) < len(validated):
                raise ValueError(
                    f"REPORTING cannot close: {len(validated)} Validated hypotheses but only "
                    f"{len(reported_proofs)} finding(s) submitted in evidence/findings.jsonl. "
                    "Submit one standalone finding per distinct validated flaw instead of "
                    "sharing one finding's receipt across multiple hypotheses."
                )
        scope_path = engagement / "scope" / "scope.yaml"
        scope_data = scope_gate.load_scope(scope_path) if scope_path.is_file() else {}
        if isinstance(scope_data, dict) and (
            (scope_data.get("engagement") or {}).get("audit_mode") is True
        ):
            proof_commands: list[str] = []
            unreceipted: list[str] = []
            for entry in history.load_history(engagement):
                entry_phase = canonical_phase_key(entry.phase)
                if entry_phase in _LATER_PROOF_PHASES or (
                    entry_phase == "VULN_RESEARCH" and bool(entry.receipt)
                ):
                    proof_commands.append(entry.command)
                elif entry_phase == "VULN_RESEARCH":
                    unreceipted.append(entry.command)
            if not proof_commands:
                if unreceipted:
                    command = unreceipted[-1]
                    remedy = (
                        f"Record a trusting receipt for validation command {command!r} "
                        "(run it under VULN_RESEARCH) — its output is already cited by "
                        "the findings."
                    )
                else:
                    remedy = (
                        "Run a proof-capture command under EXPLOITATION (or a later "
                        "phase), or under VULN_RESEARCH with a trusting receipt."
                    )
                raise ValueError(
                    "REPORTING cannot close: no receipt-backed proof command was executed in "
                    f"VULN_RESEARCH, EXPLOITATION, or a later phase. {remedy}"
                )
        reactivated_deferred = [
            str(item["id"])
            for item in deferred.load_deferred_records(engagement)
            if item.get("status") == "reactivated"
        ]
        if reactivated_deferred:
            raise ValueError(
                "REPORTING cannot close: reactivated deferred items remain unresolved: "
                + ", ".join(reactivated_deferred)
                + ". Complete their queued PTT tasks and resolve them via violin_manage_deferred."
            )


def _methodology_gate_errors(
    engagement: Path,
    scope_data: dict[str, Any],
    *,
    expansion: DepthExpansionResult | None = None,
) -> list[str]:
    """Return every methodology-gate close failure as a list (empty = pass).

    Refactored from _validate_methodology_gates so the phase-exit gate can
    surface ALL missing preconditions in one error instead of one at a time.
    """
    resolved_expansion = (
        expansion
        if expansion is not None
        else expand_coverage_obligations(engagement, scope_data or {})
    )
    expected_gates = resolved_expansion.methodology_gates or EXPECTED_METHODOLOGY_GATES
    gates_path = engagement / "state" / "methodology-gates.yaml"
    if not gates_path.is_file():
        return [
            "state/methodology-gates.yaml exists (disposition each WSTG category: "
            "tested / not_applicable / blocked with evidence). The following is a partial "
            "illustration only; every category in EXPECTED_METHODOLOGY_GATES is required. "
            "Start from skills/pentest/templates/methodology-gates.yaml and disposition each "
            "canonical category before closure:\n"
            "  gates:\n"
            "    authentication-session:\n"
            "      status: tested\n"
            "      evidence_or_reason: 'evidence/vuln-research/login.txt' (e.g. no lockout,\n"
            "        no 429 after N rapid attempts if claiming a rate-limit finding)\n"
            "    client-side:\n"
            "      status: not_applicable\n"
            "      evidence_or_reason: 'evidence/vuln-research/redirect-probe.txt' shows\n"
            "        no unvalidated redirect sink\n"
            "    business-logic:\n"
            "      status: blocked\n"
            "      evidence_or_reason: 'guard blocked referral param enumeration out of scope'"
        ]
    gates = yaml.safe_load(gates_path.read_text(encoding="utf-8"))
    entries = gates.get("gates") if isinstance(gates, dict) else None
    if not isinstance(entries, dict) or not entries:
        return ["methodology gates must contain a non-empty 'gates:' mapping"]

    evaluation = evaluate_dispositions(
        entries,
        required_names=expected_gates,
        eng_dir=engagement,
        require_corroboration=resolved_expansion.require_corroboration,
    )
    errors: list[str] = []
    if evaluation.missing_required_names:
        errors.append(
            "undispositioned methodology gates: "
            + ", ".join(evaluation.missing_required_names)
            + ". Add each category under a flat 'gates:' mapping (e.g. "
            "'authentication-session:') with status and evidence_or_reason."
        )
    errors.extend(evaluation.entry_errors)
    return errors


__all__ = [
    "_methodology_gate_errors",
    "_redact_sensitive_note",
    "_validate_phase_exit",
    "_with_skill_token",
    "attach_deferred_surfacing",
    "check_negative_confidence_for_close",
    "deferred_hypothesis_ids",
    "pending_close_errors",
    "recon_exit_missing",
    "unresolved_hypotheses",
]
