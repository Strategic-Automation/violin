"""Bootstrap & auto-repair for engagement directories.

Creates guard-clean artifacts from templates. No subprocess calls.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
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
    repo_root,
    resolve_eng_dir,
    workflow_lock,
)
from ...core.evidence import history as history_mod
from ..results import GuardResult
from . import ptt

__all__ = [
    "ARTIFACT_DIRECTORIES",
    "init_engagement",
    "check_bootstrap",
    "derive_host_from_name",
    "seed_coverage_matrix",
    "seed_guard_state",
    "BootstrapResult",
]

_IPV4_EXTRACT_RE = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])")
_IPV6_EXTRACT_RE = re.compile(
    r"(?<![0-9a-fA-F:])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?![0-9a-fA-F:])"
)
_DOMAIN_EXTRACT_RE = re.compile(
    r"(?<![a-zA-Z0-9.-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63})(?![a-zA-Z0-9.-])"
)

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


ARTIFACT_DIRECTORIES = (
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
_ARTIFACT_DIRECTORIES = ARTIFACT_DIRECTORIES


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


def derive_host_from_name(name: str) -> str:
    """Extract a validated IPv4, IPv6, or domain host token from an engagement name."""
    for match in _IPV4_EXTRACT_RE.finditer(name):
        candidate = match.group(1)
        try:
            ipaddress.IPv4Address(candidate)
            return candidate
        except ValueError:
            continue
    for match in _IPV6_EXTRACT_RE.finditer(name):
        candidate = match.group(1)
        try:
            ipaddress.IPv6Address(candidate)
            return candidate
        except ValueError:
            continue
    match = _DOMAIN_EXTRACT_RE.search(name)
    return match.group(1) if match else ""


def _derive_host(eng_dir: Path) -> str:
    return derive_host_from_name(eng_dir.name) or "unknown-host"


def _profile_root() -> Path:
    """Return the profile root containing the bundled skill templates."""
    return repo_root()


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
    data["engagement_id"] = f"{host}-{datetime.now(UTC).date().isoformat()}"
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
            data["engagement"]["date"] = datetime.now(UTC).date().isoformat()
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
    today = datetime.now(UTC).date().isoformat()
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


def seed_coverage_matrix(eng_dir: Path, scope_data: dict) -> None:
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


_seed_coverage_matrix = seed_coverage_matrix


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
        "mode": "standard-pentest",
        "depth": "black-box",
        "focus_areas": ["recon", "exploitation", "privilege-escalation", "flag-capture"],
        "engagement": {
            "name": f"CTF {host}",
            "date": datetime.now(UTC).date().isoformat(),
            "type": "ctf",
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

        if ctf:
            scope_path = eng_dir / "scope" / "scope.yaml"
            with lock_file(scope_path):
                atomic_text(scope_path, yaml.safe_dump(_ctf_scope(host), sort_keys=False))
            result.add_info("wrote CTF scope")

        if matrix_created_here:
            from ..commands.targets import read_scope_yaml

            scope_path = eng_dir / "scope" / "scope.yaml"
            try:
                if scope_path.is_file():
                    scope_data, scope_err = read_scope_yaml(scope_path)
                    if scope_err is not None:
                        raise scope_err
                else:
                    scope_data = {}
                seed_coverage_matrix(eng_dir, scope_data if isinstance(scope_data, dict) else {})
            except (OSError, ValueError, yaml.YAMLError) as exc:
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


def _validate_bootstrap(eng_dir: Path) -> BootstrapResult:
    """Inspect engagement directory state without mutating disk."""
    result = BootstrapResult()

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
            rel = path.relative_to(eng_dir)
            template_rel = _REPAIR_TEMPLATES.get(rel, (None, None))[0]
            template_hint = (
                f"cp {template_rel}" if template_rel else "cp skills/pentest/templates/<template>"
            )
            result.add_error(
                f"BOOTSTRAP CORRUPT: {label} at {path} is a DIRECTORY but must be a FILE. "
                f'Fix: rm -rf "{path}" && {template_hint} "{path}"'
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
        has_history = False
        try:
            has_history = bool(history_mod.load_history(eng_dir))
        except (OSError, ValueError):
            has_history = False
        if not has_history and hist_check.exists():
            has_history = any(
                line.strip() and not line.startswith("#")
                for line in hist_check.read_text(encoding="utf-8").splitlines()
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

    return result


def check_bootstrap(eng_dir: str | Path, auto_repair: bool = False) -> BootstrapResult:
    """Validate engagement directory bootstrap artifacts, optionally repairing drift."""
    eng_path = resolve_eng_dir(eng_dir)
    if not auto_repair:
        if not eng_path.exists():
            result = BootstrapResult()
            result.add_error("BOOTSTRAP REQUIRED: engagement directory not found")
            return result
        result = _validate_bootstrap(eng_path)
    else:
        with workflow_lock(eng_path):
            repair_errors, repair_infos = _auto_repair_corrupt_artifacts(eng_path)
            result = _validate_bootstrap(eng_path)
            result.errors = [*repair_errors, *result.errors]
            result.infos = [*repair_infos, *result.infos]

    if not result.errors and not result.warnings:
        result.add_info(f"bootstrap complete: {eng_path}")

    return result


def _ptt_is_stale(ptt_path: Path) -> bool:
    """True if every PT-XXX row is still [ ] (pristine)."""
    tasks = ptt.parse_ptt(ptt_path)
    return bool(tasks) and all(task.status == "[ ]" for task in tasks)


def _auto_repair_corrupt_artifacts(eng_dir: Path) -> tuple[list[str], list[str]]:
    """Repair directory drift and missing artifacts, returning (repair_errors, repair_infos)."""
    repair_errors: list[str] = []
    repair_infos: list[str] = []

    if not eng_dir.exists():
        try:
            ensure_dir(eng_dir)
            repair_infos.append(f"AUTO-REPAIR: created missing engagement directory {eng_dir}")
        except Exception as exc:
            repair_errors.append(f"AUTO-REPAIR FAILED creating {eng_dir}: {exc}")

    for rel in _ARTIFACT_DIRECTORIES:
        target_dir = eng_dir / rel
        try:
            ensure_dir(target_dir)
        except OSError as exc:
            repair_errors.append(f"AUTO-REPAIR FAILED creating {target_dir}: {exc}")

    for rel, (template_rel, placeholder) in _REPAIR_TEMPLATES.items():
        target = eng_dir / rel

        if target.is_dir():
            try:
                shutil.rmtree(target)
                _create_artifact(eng_dir, rel, template_rel, placeholder)
                repair_infos.append(
                    f"AUTO-REPAIR: removed dir {target} and re-created as file from "
                    f"{template_rel or 'inline placeholder'}"
                )
            except Exception as exc:
                repair_errors.append(f"AUTO-REPAIR FAILED for {rel} at {target}: {exc}")
            continue

        if not target.exists():
            try:
                _create_artifact(eng_dir, rel, template_rel, placeholder)
                repair_infos.append(f"AUTO-REPAIR: created missing {target} from template")
            except Exception as exc:
                repair_errors.append(f"AUTO-REPAIR FAILED for {rel} at {target}: {exc}")

    return repair_errors, repair_infos
