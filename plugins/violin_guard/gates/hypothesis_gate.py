"""Hypothesis board freshness, skill bindings, and command pattern sub-guards."""

from __future__ import annotations

import contextlib
import re
import shlex
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ..core.commands.http_proof import has_capture_flag
from ..core.commands.remote_shell import detect_remote_shell_pipeline
from ..core.commands.targets import normalize_target, resolve_command_targets
from ..core.engagement import hypotheses, state
from ..core.engagement.hypothesis_record import normalize_hypothesis_id
from ..core.engagement.phases import Phase, normalize_phase, requires_hypothesis
from ..core.results import GuardResult
from ..core.skills.skill_receipts import get_binding
from .scope_gate import validate_scope


def _parse_hypothesis_timestamp(value: str) -> datetime | None:
    candidate = value.strip().removesuffix(" UTC").removesuffix("Z").strip()
    with contextlib.suppress(ValueError):
        ts = datetime.fromisoformat(candidate)
        return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
    return None


# Grace window for the record-as-you-go recency gate: evidence newer than the
# hypothesis board's last update by more than this many seconds blocks further
# target commands. 30 minutes is generous enough for burst timing/clock skew
# while still catching run-long bookkeeping deferral.
_RECORD_AS_YOU_GO_GRACE = 30 * 60

_DESTRUCTIVE_PATTERNS: list[tuple[str, str]] = [
    (
        r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\b",
        "destructive filesystem deletion (rm -rf) is blocked",
    ),
    (
        r"\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\b",
        "destructive filesystem deletion (rm -fr) is blocked",
    ),
    (
        r"\brm\s+(?:[^\n]*\s)?(?:-r\b[^\n]*-f\b|-f\b[^\n]*-r\b|--recursive\b[^\n]*--force\b|--force\b[^\n]*--recursive\b)",
        "destructive filesystem deletion (rm -r -f) is blocked",
    ),
    (r"\bmkfs\.[a-z]+\b", "filesystem format (mkfs) is blocked"),
    (r"\bdd\b[^\n]*\bof=/dev/", "raw device overwrite (dd of=/dev/...) is blocked"),
    (r"\bwipefs\b", "filesystem wipe (wipefs) is blocked"),
    (r"\bshred\b[^\n]*\s/dev/", "device shred is blocked"),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "fork bomb is blocked"),
    (r">\s*/dev/sd[a-z]", "overwriting a block device is blocked"),
    (r"\bchmod\s+-R\s+0", "recursive permission wipe (chmod -R 0...) is blocked"),
    (r"\bchown\s+-R\b", "recursive ownership change (chown -R) is blocked"),
]


@dataclass
class HypothesisResult(GuardResult):
    """Hypothesis validation result."""


def check_destructive_patterns(command: str) -> HypothesisResult:
    """Return a BLOCK if the command matches a destructive pattern."""
    result = HypothesisResult()
    for pattern, reason in _DESTRUCTIVE_PATTERNS:
        if re.search(pattern, command):
            result.add_error(reason)
            break
    # Command-position-aware floor: a downloader piped into ANY shell (alternate,
    # wrapped, quoted, or full-path) is blocked unconditionally on violin_exec /
    # violin_exec_burst too, not only through the raw-terminal gate.
    remote_shell = detect_remote_shell_pipeline(command)
    if remote_shell:
        result.add_error(remote_shell)
    return result


def check_local_artifact_paths(command: str) -> HypothesisResult:
    """Remind operators that locally-created scripts belong in the engagement."""
    result = HypothesisResult()
    if re.search(r"(?:>|\btee\s+)\s*/tmp/[^\s]+\.(?:py|pl|rb|sh)(?=\s|$)", command):
        result.add_info("local script path uses /tmp; save it under $ENG_DIR/exploits instead")
    return result


def check_http_proof_flags(command: str) -> HypothesisResult:
    """Review direct HTTP clients that omit an explicit status observation."""
    result = HypothesisResult()
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return result
    clients = [Path(token).name.lower() for token in tokens]
    if not any(client in {"curl", "wget"} for client in clients):
        return result
    if not any(token.lower().startswith(("http://", "https://")) for token in tokens):
        return result
    for client in ("curl", "wget"):
        if client in clients and not has_capture_flag(command, client):
            result.add_warning(
                "HTTP probe without an explicit status observation: use curl `-i`/`-w` or "
                "wget `-S`; batch scripts should emit JSONL http_observation records"
            )
            break
    return result


# HTTP(S) URL tokens: their path components are remote, not local filesystem
# paths, so a remote `/engagements/<name>` segment must not be read as a local
# engagement reference.
_URL_TOKEN_RE = re.compile(r"""(?i)\bhttps?://[^\s'"`|]+""")


def check_cross_engagement_paths(command: str, active_eng_dir: Path) -> HypothesisResult:
    """Block commands that reference a foreign engagement directory under engagements/."""
    result = HypothesisResult()
    # Exclude HTTP(S) URLs before scanning so remote path segments are never
    # mistaken for local engagement directories; a local path that names a
    # foreign engagement (outside any URL) is still rejected.
    scannable = _URL_TOKEN_RE.sub(" ", command)
    pattern = r"""(?i)(?:[/\\]|^)engagements[/\\]([^/\\\s'"`|;]+)"""
    active_name = active_eng_dir.name
    for match in re.finditer(pattern, scannable):
        ref_name = match.group(1).rstrip(".,:)")
        if ref_name and ref_name != active_name:
            result.add_error(
                f"cross-engagement path access blocked: command references foreign engagement directory '{ref_name}' "
                f"while active engagement is '{active_name}'"
            )
            break
    return result


def check_skill_binding(
    eng_dir: Path, task_id: str, session_id: str, phase: Phase
) -> HypothesisResult:
    """Require a delivered, current-context receipt binding for target work."""
    result = HypothesisResult()
    binding = get_binding(eng_dir, task_id, session_id)
    if not binding:
        result.add_error(
            f"skill receipt binding missing for active task {task_id} — "
            "deliver the skill first (skill_view/skill view the required skill for "
            "this task), then re-run the command in the same session."
        )
        return result
    from ..core.engagement import sessions as _sessions

    owner_session = str(binding.get("session_id") or "")
    inherited_by_child = (
        owner_session != session_id
        and bool(owner_session)
        and _sessions.parent_of(eng_dir, session_id) == owner_session
    )
    if owner_session != session_id and not inherited_by_child:
        result.add_error(
            "skill receipt binding belongs to a different session — re-view the "
            "skill in THIS session (skill_view) so the binding is re-issued here."
        )
    # Generation is tracked per session: compare against the binding owner's
    # context (parent's context when a verified child inherits it read-only).
    skills_doc = state.read_json(eng_dir / "state" / "skills.json")
    contexts = skills_doc.get("contexts")
    gen_session = owner_session if inherited_by_child else session_id
    entry = contexts.get(gen_session) if isinstance(contexts, dict) else None
    if not isinstance(entry, dict):
        result.add_error(
            "skill context is missing for this session — prepare the selected "
            "skill again so a per-session context generation exists."
        )
    elif binding.get("context_generation") != entry.get("generation"):
        result.add_error(
            "skill receipt binding is stale after context reset — re-view the "
            "required skill via skill_view to refresh the binding for the current "
            "context generation."
        )
    if not result.errors:
        result.add_info(f"skill receipt binding verified: {binding.get('skill')}")
    return result


def _add_staleness_and_recency_hints(
    eng_dir: Path,
    hyps: list[hypotheses.Hypothesis],
    relevant: list[hypotheses.Hypothesis],
    *,
    is_burst: bool,
    result: HypothesisResult,
) -> None:
    """Append non-blocking 48h staleness and record-as-you-go recency hints."""
    stale = 0
    now = datetime.now(UTC)
    for hypothesis in hyps:
        if not hypothesis.updated:
            continue
        ts = _parse_hypothesis_timestamp(hypothesis.updated)
        if ts is not None and (now - ts).total_seconds() > 48 * 3600:
            stale += 1

    if stale:
        result.add_hint(
            f"hint: hypothesis guard: {stale} hypothesis(es) not updated in 48h — "
            "review hypothesis board at a natural checkpoint. This is a hint, not a block."
        )

    exec_dir = eng_dir / "evidence" / "executions"
    newest_evidence = 0.0
    if exec_dir.is_dir():
        for path in exec_dir.iterdir():
            if path.suffix == ".json" and not path.name.endswith((".lock", ".tmp")):
                try:
                    newest_evidence = max(newest_evidence, path.stat().st_mtime)
                except OSError:
                    continue
    if newest_evidence and not is_burst and not state.has_pending_sync(eng_dir):
        stale_ids: list[str] = []
        for hypothesis in relevant:
            if not hypothesis.updated:
                continue
            updated_ts = _parse_hypothesis_timestamp(hypothesis.updated)
            if updated_ts is None:
                continue
            if (newest_evidence - updated_ts.timestamp()) > _RECORD_AS_YOU_GO_GRACE:
                stale_ids.append(f"H-{hypothesis.id}")

        if stale_ids:
            summary_ids = ", ".join(stale_ids[:3]) + (
                f" (+{len(stale_ids) - 3} more)" if len(stale_ids) > 3 else ""
            )
            result.add_hint(
                f"hint: hypothesis {summary_ids} predates the latest execution evidence — record the "
                "batch result on the hypothesis board at a natural checkpoint "
                "(violin_record_hypothesis: status, Test Response, Runtime Evidence, "
                "Updated). This is a hint, not a block."
            )


def check_hypothesis_freshness(
    eng_dir: Path,
    phase: Phase,
    command: str,
    primary_target: str | None = None,
    hypothesis_id: str | None = None,
    *,
    match_command_target: bool = True,
    is_burst: bool = False,
    task_id: str | None = None,
) -> HypothesisResult:
    """Ensure hypotheses exist and are fresh for phases that require them."""
    result = HypothesisResult()

    if not requires_hypothesis(phase):
        return result

    is_operational_task = bool(task_id and task_id.strip().upper() in {"PT-103", "PT-104"})

    hyp_path = eng_dir / "hypotheses.md"
    try:
        hyps = hypotheses.parse_hypotheses(hyp_path)
    except ValueError as exc:
        # A structurally broken board (duplicate/missing '## Active Theories',
        # malformed heading) raises during parse. Fail closed with the same
        # diagnostic shape as the empty-board branch instead of crashing.
        result.add_error(
            f"phase {phase.value} requires at least one hypothesis in hypotheses.md. "
            f"The board is not canonical: {exc}. "
            f"{hypotheses.describe_hypotheses_board(hyp_path)}. "
            f"Use violin_record_hypothesis (e.g. id='H-001' title='...' target='...' "
            f"phase='{phase.value}' status='Candidate') to record a canonical hypothesis."
        )
        return result

    if not hyps:
        if phase == Phase.EXPLOITATION and is_operational_task and not hypothesis_id:
            result.add_info(
                f"operational check under {task_id} in EXPLOITATION: hypothesis binding optional"
            )
            return result
        result.add_error(
            f"phase {phase.value} requires at least one hypothesis in hypotheses.md. "
            f"{hypotheses.describe_hypotheses_board(hyp_path)}. "
            f"Use violin_record_hypothesis (e.g. id='H-001' title='...' target='...' "
            f"phase='{phase.value}' status='Candidate') before executing target commands."
        )
        return result

    acceptable_phases = {
        Phase.VULN_RESEARCH: {Phase.RECON, Phase.VULN_RESEARCH},
        Phase.EXPLOITATION: {Phase.RECON, Phase.VULN_RESEARCH, Phase.EXPLOITATION},
        Phase.POST_EXPLOITATION: {
            Phase.RECON,
            Phase.VULN_RESEARCH,
            Phase.EXPLOITATION,
            Phase.POST_EXPLOITATION,
        },
        Phase.PRIVESC: {
            Phase.RECON,
            Phase.VULN_RESEARCH,
            Phase.EXPLOITATION,
            Phase.POST_EXPLOITATION,
            Phase.PRIVESC,
        },
        Phase.FLAGS: {
            Phase.RECON,
            Phase.VULN_RESEARCH,
            Phase.EXPLOITATION,
            Phase.POST_EXPLOITATION,
            Phase.PRIVESC,
            Phase.FLAGS,
        },
    }.get(phase, {phase})
    scope_path = eng_dir / "scope" / "scope.yaml"
    scope_data = validate_scope(scope_path).scope_data if scope_path.exists() else None
    targets = resolve_command_targets(command, primary_target=primary_target, scope_data=scope_data)

    norm_hyp_id = normalize_hypothesis_id(hypothesis_id) if hypothesis_id else None

    relevant = []
    for hypothesis in hyps:
        if not hypothesis.target:
            continue
        if hypothesis.canonical_status() == "Rejected" and norm_hyp_id is None:
            continue
        try:
            hypothesis_phase = normalize_phase(hypothesis.phase)
        except ValueError:
            # Incomplete phase bindings are not admitted; the denial below
            # names the missing field and the explicit repair path.
            continue
        target = normalize_target(hypothesis.target)

        if norm_hyp_id is not None and hypothesis.id != norm_hyp_id:
            continue

        if hypothesis_phase in acceptable_phases and (
            not match_command_target or not targets or target in targets
        ):
            relevant.append(hypothesis)
    if not relevant:
        if phase == Phase.EXPLOITATION and is_operational_task and not hypothesis_id:
            result.add_info(
                f"operational check under {task_id} in EXPLOITATION: hypothesis binding optional"
            )
            return result
        eligible = [
            f"H-{hypothesis.id}@{normalize_target(hypothesis.target)}[phase:{hypothesis.phase}]"
            for hypothesis in hyps
            if hypothesis.canonical_status() != "Rejected" and hypothesis.target
        ]
        incomplete = []
        for hypothesis in hyps:
            missing_fields = [
                field
                for field, value in (("target", hypothesis.target), ("phase", hypothesis.phase))
                if not str(value or "").strip()
            ]
            if missing_fields and hypothesis.canonical_status() != "Rejected":
                incomplete.append(f"H-{hypothesis.id} (missing {', '.join(missing_fields)})")
        msg = (
            f"phase {phase.value} requires a non-rejected hypothesis matching the command target and acceptable phase "
            f"(acceptable phases for {phase.value}: {', '.join(phase_item.value for phase_item in sorted(acceptable_phases, key=lambda phase_candidate: phase_candidate.value))})"
        )
        if norm_hyp_id:
            msg += f" (linked H-{norm_hyp_id.zfill(3)})"
        msg += (
            f"; parsed target(s): {', '.join(sorted(targets)) or 'none'}; "
            f"available hypotheses: {', '.join(eligible) or 'none'}; "
            f"incomplete bindings: {', '.join(incomplete) or 'none'}. "
            f"Use violin_record_hypothesis with explicit target and phase values to bind "
            f"incomplete records; do not infer a target or hypothesis."
        )
        result.add_error(msg)
        return result

    if phase in {
        Phase.EXPLOITATION,
        Phase.POST_EXPLOITATION,
        Phase.PRIVESC,
        Phase.FLAGS,
    }:
        any_research = any(
            hypothesis.cve_research.strip() and hypothesis.exploit_research.strip()
            for hypothesis in relevant
        )
        if not any_research:
            example = relevant[0] if relevant else None
            result.add_hint(
                "hint: no CVE/Exploit research recorded yet — before writing a "
                "custom exploit, try a web search for prior work (CVE databases, "
                "ExploitDB, GitHub PoCs). Record the outcome via "
                "violin_record_hypothesis "
                f"id=H-{example.id if example else '00N'} "
                "cve_research='...' exploit_research='...' — 'no results', "
                "'not applicable', or 'source unavailable' are valid truthful "
                "outcomes. This is a hint, not a block: execution may proceed."
            )

    _add_staleness_and_recency_hints(eng_dir, hyps, relevant, is_burst=is_burst, result=result)

    if relevant:
        result.add_info("relevant active hypothesis found")
    return result


__all__ = [
    "HypothesisResult",
    "_RECORD_AS_YOU_GO_GRACE",
    "check_cross_engagement_paths",
    "check_destructive_patterns",
    "check_http_proof_flags",
    "check_hypothesis_freshness",
    "check_local_artifact_paths",
    "check_skill_binding",
]
