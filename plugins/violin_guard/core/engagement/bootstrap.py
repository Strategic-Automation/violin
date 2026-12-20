"""Bootstrap & auto-repair for engagement directories.

Creates guard-clean artifacts from templates. No subprocess calls.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

from ...core.engagement.depth_profiles import (
    expand_coverage_obligations,
    load_assessment_depth,
    required_methodology_gates,
)
from ...core.engagement.disposition_policy import EXPECTED_METHODOLOGY_GATES
from ...core.engagement.state import (
    atomic_text,
    ensure_dir,
    lock_file,
    record_session_id,
    resolve_eng_dir,
    workflow_lock,
)
from ..results import GuardResult

__all__ = [
    "init_engagement",
    "check_bootstrap",
    "seed_guard_state",
    "BootstrapResult",
]

_HOST_RE = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")

_REPAIR_TEMPLATES = {
    Path("scope/scope.yaml"): ("skills/pentest/templates/scope-template.yaml", None),
    Path("state/ptt.md"): ("skills/pentest/templates/ptt.md", None),
    Path("hypotheses.md"): ("skills/pentest/templates/hypothesis-board.md", None),
    Path("state/history.md"): (None, "# Command History — repair placeholder\n"),
    Path("state/coverage-matrix.yaml"): (
        "skills/pentest/templates/coverage-matrix.yaml",
        None,
    ),
    Path("state/methodology-gates.yaml"): (
        "skills/pentest/templates/methodology-gates.yaml",
        None,
    ),
    Path("state/checkpoint.json"): ("skills/pentest/templates/checkpoint.json", None),
}

# Guard-owned state files both ``init_engagement`` and the benchmark harness
# must seed. Kept in ``_REPAIR_TEMPLATES`` order so auto-repair/init remain
# consistent; ``seed_guard_state`` re-uses the same creation path.
_GUARD_STATE_REL = (
    Path("state/checkpoint.json"),
    Path("state/methodology-gates.yaml"),
)


_ARTIFACT_DIRECTORIES = (
    "exploits",
    "evidence/recon",
    "evidence/vuln-research",
    "evidence/exploitation",
    "evidence/post-exploitation",
    "evidence/privesc",
    "evidence/flags",
    "evidence/reporting",
    "evidence/retrospective",
    "evidence/executions",
    "reporting",
    "retrospective",
)


@dataclass
class BootstrapResult(GuardResult):
    def __int__(self) -> int:
        return self.exit_code()

    def print(self) -> None:
        for error in self.errors:
            print(f"ERROR: {error}")
        for warning in self.warnings:
            print(f"WARNING: {warning}")
        for info in self.infos:
            print(f"INFO: {info}")


def _derive_host(eng_dir: Path) -> str:
    match = _HOST_RE.search(eng_dir.name)
    return match.group(1) if match else "unknown-host"


def _profile_root() -> Path:
    """Return the profile root containing the bundled skill templates."""
    return Path(__file__).resolve().parents[4]


def _render_checkpoint(eng_dir: Path, host: str, template_content: str) -> str:
    """Render the checkpoint template into a valid initial state document.

    The shipped template carries placeholders (``$ENG_DIR``, ``target-YYYY-MM-DD``,
    a dummy timestamp); a real initial checkpoint must carry the resolved paths,
    engagement id, and a concrete ``last_checkpoint`` so resuming sessions read
    usable state rather than template tokens.
    """
    try:
        data = json.loads(template_content)
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("version", 1)
    data["engagement_id"] = f"{host}-{date.today().isoformat()}"
    data["eng_dir"] = str(eng_dir)
    data["last_checkpoint"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    for key, default in (
        ("scope_file", "scope/scope.yaml"),
        ("phase_current", "SCOPING"),
        ("ptt_file", "state/ptt.md"),
        ("history_file", "state/history.md"),
        ("hypotheses_file", "hypotheses.md"),
        ("phase_summary_file", "state/phase-summary.md"),
        ("open_items", []),
        (
            "deferred",
            {
                "waiting_count": 0,
                "reactivated_count": 0,
                "blocked_count": 0,
                "resolved_count": 0,
                "items": [],
            },
        ),
    ):
        data.setdefault(key, default)
    return json.dumps(data, indent=2) + "\n"


def _render_methodology_gates(
    template_content: str,
    *,
    required_gates: frozenset[str] | None = None,
) -> str:
    """Render state/methodology-gates.yaml with all expected categories pending.

    Preserves leading template comments and key ordering while guaranteeing every
    category in ``required_gates`` starts with ``status: pending`` and
    ``evidence_or_reason: ""``.
    """
    expected_gates = required_gates if required_gates is not None else EXPECTED_METHODOLOGY_GATES
    comment_lines: list[str] = []
    for line in template_content.splitlines():
        if line.lstrip().startswith("#") or not line.strip():
            comment_lines.append(line)
        else:
            break
    header = "\n".join(comment_lines).rstrip()
    try:
        parsed = yaml.safe_load(template_content)
    except yaml.YAMLError:
        parsed = {}
    template_gates = parsed.get("gates") if isinstance(parsed, dict) else None
    ordered_keys = [
        str(key).strip().lower()
        for key in (template_gates if isinstance(template_gates, dict) else {})
        if str(key).strip().lower() in expected_gates
    ]
    for gate in sorted(expected_gates):
        if gate not in ordered_keys:
            ordered_keys.append(gate)
    gates = {gate: {"status": "pending", "evidence_or_reason": ""} for gate in ordered_keys}
    body = yaml.safe_dump({"gates": gates}, sort_keys=False, default_flow_style=False)
    return f"{header}\n{body}" if header else body


def _create_artifact(
    eng_dir: Path,
    rel: Path,
    template_rel: str | None,
    placeholder: str | None,
    host: str | None = None,
    ctf: bool = False,
) -> None:
    target = eng_dir / rel
    with lock_file(target):
        if target.exists():
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        if placeholder is not None:
            atomic_text(target, placeholder)
            return
        assert template_rel is not None
        src = _profile_root() / template_rel
        content = src.read_text(encoding="utf-8")
        if rel == Path("scope/scope.yaml"):
            data = yaml.safe_load(content)
            data["targets"]["ip_addresses"] = [host or _derive_host(eng_dir)]
            data["engagement"]["date"] = date.today().isoformat()
            content = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
        if rel == Path("state/ptt.md"):
            content = re.sub(
                r"\*Last updated:.*\*",
                f"*Last updated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M')}*",
                content,
            )
            if ctf:
                content = _ctf_ptt(host or _derive_host(eng_dir))
        if rel == Path("state/checkpoint.json"):
            content = _render_checkpoint(eng_dir, host or _derive_host(eng_dir), content)
        if rel == Path("state/methodology-gates.yaml"):
            try:
                depth = load_assessment_depth(eng_dir)
                gates = required_methodology_gates(depth)
            except ValueError:
                gates = EXPECTED_METHODOLOGY_GATES
            content = _render_methodology_gates(content, required_gates=gates)
        atomic_text(target, content)


def _ctf_ptt(host: str) -> str:
    today = date.today().isoformat()
    return f"""# CTF Task Tree — {host} {today}

*Last updated: {datetime.now(UTC).strftime("%Y-%m-%d %H:%M")}*

## Phase: RECON
| ID | Status | Task | Evidence / Notes |
|----|--------|------|------------------|
| PT-CTF-001 | [~] | Enumerate services and attack surface | evidence/recon/ |

## Phase: EXPLOITATION
| ID | Status | Task | Evidence / Notes |
|----|--------|------|------------------|
| PT-CTF-002 | [ ] | Validate an in-scope foothold | evidence/exploitation/ |

## Phase: PRIVESC
| ID | Status | Task | Evidence / Notes |
|----|--------|------|------------------|
| PT-CTF-003 | [ ] | Enumerate and validate privilege escalation | evidence/exploitation/ |

## Phase: FLAGS
| ID | Status | Task | Evidence / Notes |
|----|--------|------|------------------|
| PT-CTF-004 | [ ] | Capture user.txt and root.txt | evidence/flags/ |
"""


def _seed_coverage_matrix(eng_dir: Path, scope_data: dict) -> None:
    """Pre-key state/coverage-matrix.yaml with the engagement's depth-aware obligations.

    Seeds coverage with the shared engagement shape (lowercased obligation
    keys, ``pending`` status, or ``blocked`` with guard reason when ROE prohibits
    a depth-expanded action) so a fresh engagement's matrix matches the keys the
    VULN_RESEARCH close gate expects instead of placeholder example paths.
    """
    expansion = expand_coverage_obligations(eng_dir, scope_data or {})
    if not expansion.obligations:
        # No declared vocabulary or supplied credentials yet: leave the empty template.
        return
    coverage = {
        "coverage": {
            spec.key: {
                "status": spec.initial_status,
                "evidence_or_reason": spec.initial_reason,
            }
            for spec in expansion.obligations
        }
    }
    target = eng_dir / "state" / "coverage-matrix.yaml"
    with lock_file(target):
        atomic_text(target, yaml.safe_dump(coverage, sort_keys=False))


def _ctf_scope(host: str) -> dict:
    return {
        "targets": {"ip_addresses": [host], "in_scope_urls": []},
        "assessment_hosts": {"callback_hosts": []},
        "authorized_parties": ["lab owner (user)"],
        "rules_of_engagement": {
            "allowed_actions": [
                "host/port discovery",
                "banner grabbing",
                "version detection",
                "vulnerability scanning",
                "vulnerability research",
                "cve-research",
                "exploitdb",
                "exploit validation (in-scope, non-destructive)",
                "privilege escalation",
                "flag capture (user.txt, root.txt)",
            ],
            "forbidden_actions": [],
        },
        "authorisation": {"confirmed": True, "confirmed_by": "user (HTB lab owner)"},
        "engagement": {
            "name": f"CTF {host}",
            "date": date.today().isoformat(),
            "type": "ctf",
            "mode": "standard-pentest",
            "depth": "black-box",
            "focus_areas": ["recon", "exploitation", "privilege-escalation", "flag-capture"],
        },
    }


def seed_guard_state(
    eng_dir: str | Path,
    host: str | None = None,
    *,
    ctf: bool = False,
) -> list[str]:
    """Create the guard-owned state files idempotently; return created rel paths.

    Seeds ``state/checkpoint.json`` and ``state/methodology-gates.yaml`` from
    their templates. Existing files are left untouched, so an operator's
    caller-authored state is never clobbered and the call is safe to repeat.
    Shared by ``init_engagement`` and the benchmark harness so both produce the
    same required state.
    """
    eng_dir = resolve_eng_dir(eng_dir)
    resolved_host = (host or "").strip() or _derive_host(eng_dir)
    created: list[str] = []
    for rel in _GUARD_STATE_REL:
        template_rel, placeholder = _REPAIR_TEMPLATES[rel]
        target = eng_dir / rel
        if target.exists():
            continue
        _create_artifact(eng_dir, rel, template_rel, placeholder, resolved_host, ctf)
        created.append(rel.as_posix())
    return created


def init_engagement(
    eng_dir: str | Path, host: str | None = None, *, ctf: bool = False, session_id: str = ""
) -> int:
    """Create a complete, guard-clean engagement directory from templates."""
    eng_dir = resolve_eng_dir(eng_dir)
    result = BootstrapResult()
    host = (host or "").strip() or _derive_host(eng_dir)

    with workflow_lock(eng_dir):
        ensure_dir(eng_dir)
        record_session_id(eng_dir, session_id)
        matrix_created_here = not (eng_dir / "state" / "coverage-matrix.yaml").exists()
        for rel in _ARTIFACT_DIRECTORIES:
            ensure_dir(eng_dir / rel)
        for rel, (template_rel, placeholder) in _REPAIR_TEMPLATES.items():
            target = eng_dir / rel
            if target.exists():
                continue
            _create_artifact(eng_dir, rel, template_rel, placeholder, host, ctf)
            result.add_info(f"created {rel}")
        # Re-run the shared guard-state seeder so the required state files are
        # produced by one explicit path (idempotent: the loop above already
        # created them and this is a no-op).
        seed_guard_state(eng_dir, host, ctf=ctf)

        if ctf:
            scope_path = eng_dir / "scope" / "scope.yaml"
            with lock_file(scope_path):
                atomic_text(scope_path, yaml.safe_dump(_ctf_scope(host), sort_keys=False))
            result.add_info("wrote CTF scope")

        if matrix_created_here:
            scope_path = eng_dir / "scope" / "scope.yaml"
            try:
                scope_data = (
                    yaml.safe_load(scope_path.read_text(encoding="utf-8"))
                    if scope_path.is_file()
                    else {}
                )
                _seed_coverage_matrix(eng_dir, scope_data if isinstance(scope_data, dict) else {})
            except (ValueError, yaml.YAMLError) as exc:
                result.add_error(f"invalid scope.yaml assessment_depth: {exc}")

    if result.errors or result.warnings:
        result.add_error("init-engagement produced an incomplete or non-compliant engagement")
        result.print()
        return 1

    if ctf:
        result.add_info(f"engagement initialized and ready for authorized CTF work: {eng_dir}")
    else:
        result.add_info(
            f"engagement initialized; confirm scope authorization before target work: {eng_dir}"
        )
    result.print()
    return 0


def check_bootstrap(
    eng_dir: str | Path,
    auto_repair: bool = False,
) -> BootstrapResult:
    """Verify engagement bootstrap is complete (and optionally auto-repair)."""
    result = BootstrapResult()
    eng_dir = resolve_eng_dir(eng_dir)

    if not eng_dir.exists():
        result.add_error("BOOTSTRAP REQUIRED: engagement directory not found")
        return result

    required = [
        (eng_dir, "engagement directory"),
        (eng_dir / "scope" / "scope.yaml", "scope file"),
        (eng_dir / "state" / "ptt.md", "Pentesting Task Tree"),
        (eng_dir / "hypotheses.md", "hypothesis board"),
        (eng_dir / "state" / "history.md", "command history"),
        (eng_dir / "state" / "checkpoint.json", "checkpoint state file"),
    ]

    for path, label in required:
        if not path.exists():
            result.add_error(f"BOOTSTRAP REQUIRED: missing {label} at {path}")
        elif path != eng_dir and path.is_dir():
            template = (
                "hypothesis-board.md"
                if path.name == "hypotheses.md"
                else "ptt.md"
                if path.name == "ptt.md"
                else "history.md"
                if path.name == "history.md"
                else "scope-template.yaml"
            )
            result.add_error(
                f"BOOTSTRAP CORRUPT: {label} at {path} is a DIRECTORY but must be a FILE. "
                f'Fix: rm -rf "{path}" && cp skills/pentest/templates/{template} "{path}"'
            )
        elif path.is_file() and path.stat().st_size == 0:
            result.add_warning(f"bootstrap artifact is empty: {path}")

    for path_str in _ARTIFACT_DIRECTORIES:
        directory = eng_dir / path_str
        if not directory.exists():
            result.add_error(f"missing artifact directory: {path_str}")
        elif not directory.is_dir():
            result.add_error(f"artifact path is not a directory: {path_str}")

    if eng_dir.exists() and not (eng_dir / "scope" / "scope.yaml").exists():
        result.add_info(
            "create scope with: cp skills/pentest/templates/scope-template.yaml <ENG_DIR>/scope/scope.yaml"
        )
    if eng_dir.exists() and not (eng_dir / "state" / "ptt.md").exists():
        result.add_info(
            "create the PTT with: cp skills/pentest/templates/ptt.md <ENG_DIR>/state/ptt.md"
        )
    if eng_dir.exists() and not (eng_dir / "hypotheses.md").exists():
        result.add_info(
            "create the hypothesis board with: cp skills/pentest/templates/hypothesis-board.md <ENG_DIR>/hypotheses.md"
        )
    if eng_dir.exists() and not (eng_dir / "state" / "history.md").exists():
        result.add_info(
            'initialize command history with: echo "# Command History — $(date +%F)" > <ENG_DIR>/state/history.md'
        )
    if eng_dir.exists() and not (eng_dir / "state" / "checkpoint.json").exists():
        result.add_info(
            "create the resume checkpoint with: cp skills/pentest/templates/checkpoint.json <ENG_DIR>/state/checkpoint.json"
        )

    # Stale PTT detection (warn only on resumed sessions where history contains executed commands)
    if eng_dir.exists():
        ptt_check = eng_dir / "state" / "ptt.md"
        hist_check = eng_dir / "state" / "history.md"
        has_history = (
            hist_check.exists()
            and len(
                [
                    line
                    for line in hist_check.read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.startswith("#")
                ]
            )
            > 0
        )
        if ptt_check.exists() and _ptt_is_stale(ptt_check) and has_history:
            result.add_warning(
                "PTT has never been updated (all PT-XXX rows are [ ]); possible drift at session resume"
            )
        scope_check = eng_dir / "scope" / "scope.yaml"
        if scope_check.is_file():
            try:
                load_assessment_depth(eng_dir)
            except ValueError as exc:
                result.add_error(f"invalid engagement.assessment_depth in scope.yaml: {exc}")

    if auto_repair:
        with workflow_lock(eng_dir):
            result = _auto_repair_corrupt_artifacts(eng_dir, result)

    if not result.errors and not result.warnings:
        result.add_info(f"bootstrap complete: {eng_dir}")

    return result


def _ptt_is_stale(ptt_path: Path) -> bool:
    """True if every PT-XXX row is still [ ] (pristine)."""
    content = ptt_path.read_text(encoding="utf-8")
    rows = [line for line in content.splitlines() if line.strip().startswith("| PT-")]
    return all("[ ]" in row for row in rows)


def _auto_repair_corrupt_artifacts(eng_dir: Path, result: BootstrapResult) -> BootstrapResult:
    """Repair directory drift and missing artifacts."""
    new_errors, new_warnings, new_infos = [], [], list(result.infos)

    if not eng_dir.exists():
        try:
            ensure_dir(eng_dir)
            new_infos.append(f"AUTO-REPAIR: created missing engagement directory {eng_dir}")
        except Exception as exc:
            new_errors.append(f"AUTO-REPAIR FAILED creating {eng_dir}: {exc}")

    for rel in _ARTIFACT_DIRECTORIES:
        try:
            ensure_dir(eng_dir / rel)
        except OSError as exc:
            new_errors.append(f"AUTO-REPAIR FAILED creating {eng_dir / rel}: {exc}")

    for rel, (template_rel, placeholder) in _REPAIR_TEMPLATES.items():
        target = eng_dir / rel

        if target.is_dir():
            try:
                shutil.rmtree(target)
                _create_artifact(eng_dir, rel, template_rel, placeholder)
                new_infos.append(
                    f"AUTO-REPAIR: removed dir {target} and re-created as file from "
                    f"{template_rel or 'inline placeholder'}"
                )
            except Exception as exc:
                new_errors.append(f"AUTO-REPAIR FAILED for {rel} at {target}: {exc}")
            continue

        if not target.exists():
            try:
                _create_artifact(eng_dir, rel, template_rel, placeholder)
                new_infos.append(f"AUTO-REPAIR: created missing {target} from template")
            except Exception as exc:
                new_errors.append(f"AUTO-REPAIR FAILED for {rel} at {target}: {exc}")
            continue

    # Strip repaired errors
    repaired_keys = {
        "missing engagement directory",
        "missing artifact directory",
        "scope file",
        "Pentesting Task Tree",
        "hypothesis board",
        "command history",
        "scope/scope.yaml",
        "state/ptt.md",
        "hypotheses.md",
        "state/history.md",
        "state/checkpoint.json",
        "checkpoint state file",
    }
    for error in result.errors:
        e_norm = error.replace("\\", "/")
        if any(key in e_norm for key in repaired_keys):
            new_infos.append(f"resolved: {error}")
            continue
        new_errors.append(error)

    for warning in result.warnings:
        new_warnings.append(warning)

    return BootstrapResult(errors=new_errors, warnings=new_warnings, infos=new_infos)
