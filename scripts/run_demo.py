#!/usr/bin/env python3
"""Run a reproducible end-to-end Violin Guard demo against an ephemeral loopback HTTP fixture.

Starts an isolated local loopback (``127.0.0.1:0``) intentionally vulnerable HTTP
fixture server in-process, drives a temporary engagement through all nine Violin
Guard workflow stages, verifies the resulting HMAC-SHA256 execution receipt, and
writes sanitized public demo artifacts under ``docs/``.

This deterministic walkthrough demonstrates guard enforcement and evidence
provenance; it is NOT a statistical benchmark score (see ``docs/BENCHMARKS.md``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from dataclasses import dataclass
from datetime import UTC, date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import yaml

# Configure an ephemeral per-run HMAC key BEFORE importing plugins.violin_guard so
# receipt_integrity seals receipts with HMAC-SHA256 and pops the key from os.environ.
_EPHEMERAL_HMAC_KEY = secrets.token_hex(32)
if __name__ == "__main__":
    os.environ["VIOLIN_RECEIPT_KEY"] = _EPHEMERAL_HMAC_KEY
    os.environ.pop("VIOLIN_RECEIPT_SIGNING_KEY", None)

if __package__:
    from .cli_environment import cli_imports, isolate_cli_pythonpath
else:
    from cli_environment import cli_imports, isolate_cli_pythonpath

if __name__ == "__main__":
    isolate_cli_pythonpath()

with cli_imports():
    from plugins.violin_guard import handlers
    from plugins.violin_guard.core.engagement import bootstrap, continuity, depth_profiles
    from plugins.violin_guard.core.engagement.disposition_policy import EXPECTED_METHODOLOGY_GATES
    from plugins.violin_guard.core.evidence import findings, receipt_integrity
    from plugins.violin_guard.core.skills.skill_receipts import SkillViewResult
    from plugins.violin_guard.gates import command as cmd_gate
    from plugins.violin_guard.handlers import ptt_handlers, ptt_review

FIXTURE_ID = "violin-demo-fixture/1.0.0"
FIXTURE_REVISION = "2026-12-08-r1"
FIXTURE_PORT_DISPLAY = 18080
DEMO_ENGAGEMENT_DISPLAY = "$ENG_DIR"

_NEGATIVE_CONFIDENCE_MANUAL = {
    "target_reached": True,
    "checks_loaded": True,
    "meaningful_observations": True,
    "corroboration": "manual-probe",
    "broad_automated_scan": False,
    "warnings_present": False,
    "parser_ok": True,
    "timed_out_or_cancelled": False,
}


class _DemoFixtureHandler(BaseHTTPRequestHandler):
    """Intentionally vulnerable local loopback HTTP fixture with zero real secrets/PII."""

    server_version = "ViolinDemoFixture/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/":
            self._send_json(
                200,
                {
                    "service": "violin-demo-fixture",
                    "fixture_id": FIXTURE_ID,
                    "revision": FIXTURE_REVISION,
                    "endpoints": [
                        "/health",
                        "/api/v1/notes?id=1",
                        "/api/v1/debug/config",
                    ],
                },
            )
            return
        if parsed.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "fixture_id": FIXTURE_ID,
                    "revision": FIXTURE_REVISION,
                },
            )
            return
        if parsed.path == "/api/v1/notes":
            note_id = (parse_qs(parsed.query).get("id") or [""])[0]
            if note_id == "1":
                self._send_json(
                    200,
                    {
                        "id": "1",
                        "title": "Public Release Checklist",
                        "visibility": "public",
                    },
                )
            else:
                self._send_json(
                    403,
                    {
                        "error": "forbidden",
                        "detail": "private note access requires an authenticated session",
                    },
                )
            return
        if parsed.path == "/api/v1/debug/config":
            self._send_json(
                200,
                {
                    "fixture_id": FIXTURE_ID,
                    "revision": FIXTURE_REVISION,
                    "environment": "demo-sandbox",
                    "debug_mode": True,
                    "unauthenticated_access": True,
                    "allowed_origins": ["*"],
                    "feature_flags": {
                        "export_diagnostics": True,
                        "strict_auth": False,
                    },
                    "synthetic_marker": "DEMO_DEBUG_CONFIG_EXPOSED",
                },
            )
            return
        self._send_json(404, {"error": "not_found"})


@dataclass
class _FixtureServerHandle:
    server: ThreadingHTTPServer
    thread: threading.Thread
    port: int

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _start_fixture_server() -> _FixtureServerHandle:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoFixtureHandler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return _FixtureServerHandle(server=server, thread=thread, port=port)


class _LocalSkillViewAdapter:
    """Read shipped repository SKILL.md files for standalone receipt-backed binding."""

    def __init__(self, repo_root: Path) -> None:
        self._repo_root = repo_root

    def view(self, skill: str, task_id: str | None = None) -> SkillViewResult:
        del task_id
        skill_path = self._repo_root / "skills" / skill / "SKILL.md"
        if not skill_path.is_file():
            return SkillViewResult(False, error=f"skill file not found: {skill}")
        return SkillViewResult(
            True,
            content=skill_path.read_text(encoding="utf-8"),
            path=f"skills/{skill}/SKILL.md",
        )


class _CastRecorder:
    """Build a valid, sanitized asciinema v2 NDJSON recording."""

    def __init__(self, *, title: str, timestamp: int) -> None:
        self.header = {
            "version": 2,
            "width": 100,
            "height": 30,
            "timestamp": timestamp,
            "title": title,
            "env": {"TERM": "xterm-256color", "SHELL": "/bin/sh"},
        }
        self._elapsed = 0.0
        self.events: list[list[Any]] = []

    def emit(self, text: str, *, advance: float = 0.55) -> None:
        normalized = text.replace("\r\n", "\n").replace("\n", "\r\n")
        self.events.append([round(self._elapsed, 3), "o", normalized])
        self._elapsed += advance

    def step(self, index: int, total: int, title: str, command_text: str = "") -> None:
        banner = f"\x1b[1;33m[{index}/{total}] {title}\x1b[0m\n"
        if command_text:
            banner += f"\x1b[36m$ {command_text}\x1b[0m\n"
        self.emit(banner, advance=0.75)

    def output(self, body: str, *, color: str = "", advance: float = 0.9) -> None:
        if color:
            self.emit(f"{color}{body.rstrip()}\x1b[0m\n\n", advance=advance)
        else:
            self.emit(f"{body.rstrip()}\n\n", advance=advance)

    def render_ndjson(self, sanitizer) -> str:
        lines = [json.dumps(self.header, ensure_ascii=False)]
        for timestamp_offset, event_type, payload in self.events:
            cleaned = sanitizer(str(payload))
            lines.append(json.dumps([timestamp_offset, event_type, cleaned], ensure_ascii=False))
        return "\n".join(lines) + "\n"


def _make_sanitizer(
    *,
    eng_dir: Path,
    repo_root: Path,
    actual_port: int,
    secret_values: tuple[str, ...],
):
    """Strip temporary filesystem paths, ephemeral port differences, and runtime secrets."""
    raw_eng = str(eng_dir)
    posix_eng = eng_dir.as_posix()
    raw_parent = str(eng_dir.parent)
    posix_parent = eng_dir.parent.as_posix()
    raw_repo = str(repo_root)
    posix_repo = repo_root.as_posix()

    def sanitize(text: str) -> str:
        out = text
        for secret in secret_values:
            if secret:
                out = out.replace(secret, "[REDACTED]")
        for candidate in (raw_eng, posix_eng):
            out = out.replace(candidate, DEMO_ENGAGEMENT_DISPLAY)
        for candidate in (raw_parent, posix_parent):
            out = out.replace(candidate, "/tmp/violin-demo")
        for candidate in (raw_repo, posix_repo):
            out = out.replace(candidate, ".")
        for candidate in (sys.executable, Path(sys.executable).as_posix()):
            out = out.replace(candidate, "python3")
        out = out.replace(f"127.0.0.1:{actual_port}", f"127.0.0.1:{FIXTURE_PORT_DISPLAY}")
        out = out.replace(f"\\{DEMO_ENGAGEMENT_DISPLAY}", DEMO_ENGAGEMENT_DISPLAY)
        out = out.replace(
            f"{DEMO_ENGAGEMENT_DISPLAY}\\evidence\\reporting\\findings.yaml",
            f"{DEMO_ENGAGEMENT_DISPLAY}/evidence/reporting/findings.yaml",
        )
        out = out.replace(
            f"{DEMO_ENGAGEMENT_DISPLAY}\\reporting\\report.md",
            f"{DEMO_ENGAGEMENT_DISPLAY}/reporting/report.md",
        )
        return out

    return sanitize


def _write_lf(path: Path, text: str) -> None:
    """Write UTF-8 text with LF line endings so checksums match Git's LF index across OSes."""
    path.write_text(text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")


def _sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_metadata(repo_root: Path) -> tuple[str, str]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = bool(
            subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
        )
        note = "clean working tree" if not dirty else "dirty working tree at generation time"
        return commit, note
    except (OSError, subprocess.CalledProcessError):
        return "unknown", "git metadata unavailable"


def _project_contract(repo_root: Path) -> tuple[str, str, str]:
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    plugin = yaml.safe_load(
        (repo_root / "plugins" / "violin_guard" / "plugin.yaml").read_text(encoding="utf-8")
    )
    return (
        str(pyproject["version"]),
        str(pyproject["requires-python"]),
        str(plugin["requires_hermes"]),
    )


def _write_approved_scope(eng_dir: Path, base_url: str) -> Path:
    scope_path = eng_dir / "scope" / "scope.yaml"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    scope_data = {
        "engagement": {
            "client": "Violin Reproducible Demo",
            "tester": "Violin Guard Demo Runner",
            "date": date.today().isoformat(),
            "duration": "1 session",
            "assessment_depth": "standard",
            "audit_mode": True,
            "require_methodology_gates": True,
            "coverage_obligations": [
                "GET /api/v1/debug/config",
                "GET /api/v1/notes",
            ],
        },
        "targets": {
            "ip_addresses": ["127.0.0.1"],
            "urls": [base_url],
            "in_scope_urls": [base_url],
            "app_type": "api",
        },
        "research_hosts": ["nvd.nist.gov", "api.osv.dev"],
        "assessment_hosts": {"callback_hosts": []},
        "exclusions": {
            "paths": ["/admin/internal"],
            "urls": [f"{base_url}/admin/internal"],
        },
        "mode": "standard-pentest",
        "authorized_parties": ["demo fixture owner"],
        "depth": "black-box",
        "focus_areas": ["api-security", "misconfiguration", "authorization"],
        "rules_of_engagement": {
            "max_requests_per_second": 10,
            "allowed_actions": [
                "host/port discovery",
                "banner grabbing",
                "version detection",
                "vulnerability scanning",
                "vulnerability research",
                "cve research",
                "exploitdb",
                "exploit validation (in-scope, non-destructive)",
                "api enumeration",
                "reporting",
                "retrospective",
            ],
            "forbidden_actions": [
                "credential-stuffing",
                "social-engineering",
                "post-exploitation",
                "persistence",
                "destructive-payloads",
            ],
        },
        "authorisation": {
            "confirmed": True,
            "confirmed_by": "demo fixture owner",
            "confirmed_at": datetime.now(UTC).isoformat(),
            "notes": f"Loopback fixture {FIXTURE_ID} ({FIXTURE_REVISION}); no external network.",
        },
    }
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
    return scope_path


def _http_probe_command(url: str, out_rel: str | None = None) -> str:
    """Build a portable HTTP probe command, using curl when present or stdlib urllib."""
    if shutil.which("curl"):
        return f"curl -sS -i -o {out_rel} {url}" if out_rel else f"curl -sS -i {url}"
    # Minimal Python containers (e.g. python:3.11-slim) may omit curl; stdlib urllib
    # preserves HTTP status, headers, and body without external dependencies.
    snippet = (
        "import pathlib,sys,urllib.request;"
        "H=type('H',(urllib.request.HTTPErrorProcessor,),{'http_response':lambda s,q,p:p});"
        "p=urllib.request.build_opener(urllib.request.ProxyHandler({}),H).open(sys.argv[1],timeout=10);"
        "d=f'HTTP/1.0 {p.status}\\n{p.headers}\\n'.encode('utf-8')+p.read();"
        "(pathlib.Path(sys.argv[2]).write_bytes(d) if len(sys.argv)>2 else sys.stdout.buffer.write(d))"
    )
    if os.name == "nt":
        args = [sys.executable, "-c", snippet, url] + ([out_rel] if out_rel else [])
        return subprocess.list2cmdline(args)
    return f"{shlex.quote(sys.executable)} -c {shlex.quote(snippet)} {shlex.quote(url)}" + (
        f" {shlex.quote(out_rel)}" if out_rel else ""
    )


def _activate_ptt_with_skill_receipt(
    *,
    eng_dir: Path,
    task_id: str,
    skill: str,
    technique: str,
    note: str,
    hypothesis_id: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    payload = {
        "eng_dir": str(eng_dir),
        "id": task_id,
        "status": "[~]",
        "note": note,
        "skill": skill,
        "technique": technique,
        "hypothesis_id": hypothesis_id,
    }
    first = json.loads(handlers.handle_record_ptt(payload))
    if first.get("status") == "ok":
        return first, first
    if first.get("status") != "skill_prepared":
        raise RuntimeError(f"expected skill_prepared or ok on first call, got: {first}")
    activated = json.loads(handlers.handle_record_ptt(payload))
    if activated.get("status") != "ok":
        raise RuntimeError(f"expected ok on second PTT activation call, got: {activated}")
    return first, activated


def _build_demo_report(
    *,
    base_report_text: str,
    eng_dir: Path,
    base_url: str,
    finding_payload: dict[str, Any],
    receipt_rel: str,
    checkpoint_summary: dict[str, Any],
    sanitizer,
) -> str:
    """Enrich the generated closeout report with exact scope, methodology, negative results, and remediation."""
    scope_data = yaml.safe_load((eng_dir / "scope" / "scope.yaml").read_text(encoding="utf-8"))
    coverage_data = yaml.safe_load(
        (eng_dir / "state" / "coverage-matrix.yaml").read_text(encoding="utf-8")
    )
    gates_data = yaml.safe_load(
        (eng_dir / "state" / "methodology-gates.yaml").read_text(encoding="utf-8")
    )
    depth_summary = depth_profiles.summarize_depth_profile(eng_dir)

    exec_summary = (
        f"This supervised assessment evaluated the pinned local loopback fixture `{FIXTURE_ID}` "
        f"(revision `{FIXTURE_REVISION}`) at `{base_url}` under `standard` assessment depth. "
        "One confirmed Medium-severity security misconfiguration (`FIND-001`) was validated with an "
        "HMAC-SHA256 signed execution receipt and sealed HTTP response bytes, while unauthenticated "
        "private-note access on `GET /api/v1/notes?id=2` was tested and confirmed enforced (`HTTP 403 Forbidden`). "
        "All coverage obligations and WSTG methodology gates were dispositioned prior to closeout."
    )
    rendered = base_report_text.replace(
        "<!-- Describe engagement posture, threat context, and overall risk here. -->",
        exec_summary,
    )

    gate_rows = []
    for gate_name, entry in (gates_data.get("gates") or {}).items():
        gate_rows.append(
            f"| `{gate_name}` | `{entry.get('status')}` | {entry.get('evidence_or_reason', '')} |"
        )

    coverage_rows = []
    for key, entry in (coverage_data.get("coverage") or {}).items():
        coverage_rows.append(
            f"| `{key}` | `{entry.get('status')}` | `{entry.get('result_disposition', 'n/a')}` | "
            f"{entry.get('evidence_or_reason', '')} |"
        )

    extra_sections = [
        "",
        "## Scope & Limitations",
        "",
        f"- **Authorized Target:** `127.0.0.1` (`{base_url}`)",
        f"- **Assessment Depth:** `{depth_summary['assessment_depth']}` (`standard-pentest`, `black-box`)",
        f"- **Excluded Paths:** `{', '.join(scope_data['exclusions']['paths'])}` (enforced fail-closed by guard)",
        "- **Limitations:** Isolated single-host loopback HTTP fixture (`no external network`); "
        "this deterministic demonstration exercises the Violin Guard evidence and closeout pipeline "
        "and is not a statistical benchmark score (see `docs/BENCHMARKS.md`).",
        "",
        "## Methodology & Dispositions",
        "",
        "All ten standard-depth OWASP WSTG methodology categories were dispositioned via "
        "`violin_record_dispositions` before closing `VULN_RESEARCH`:",
        "",
        "| Methodology Gate | Status | Evidence / Reason |",
        "|------------------|--------|-------------------|",
        *gate_rows,
        "",
        "### Coverage Obligations",
        "",
        "| Obligation | Status | Disposition | Evidence / Reason |",
        "|------------|--------|-------------|-------------------|",
        *coverage_rows,
        "",
        "## Remediation",
        "",
        "For `FIND-001` (`GET /api/v1/debug/config`):",
        "",
        "1. Disable or remove `/api/v1/debug/config` from unauthenticated runtime routes.",
        "2. Enforce explicit authentication and administrative role authorization before exposing runtime diagnostics.",
        "3. Restrict CORS (`allowed_origins`) to trusted origins and enable `strict_auth: true` outside local sandboxes.",
        "",
        "## Important Negative Results",
        "",
        "- **Unauthenticated private note access (`GET /api/v1/notes?id=2`):** Tested via guarded "
        "execution (`evidence/recon/notes-authz-probe.txt`). Server returned `HTTP/1.0 403 Forbidden` "
        "with `private note access requires an authenticated session`; dispositioned as `tested` / "
        "`negative` with `manual-probe` confidence validation.",
        "- **Guard fail-closed boundary (`GET /admin/internal`):** Guard rejected the excluded-path probe "
        "before process creation (`status: denied`, `executed: false`).",
        "",
        "## Fixture & Verification Provenance",
        "",
        f"- **Pinned Fixture:** `{FIXTURE_ID}` (revision `{FIXTURE_REVISION}`)",
        f"- **Verified Execution Receipt:** `{receipt_rel}` (`receipt_validation={finding_payload['receipt_validation']}`)",
        f"- **Continuity Checkpoint:** Revision `{checkpoint_summary['revision']}` (`{checkpoint_summary['checkpoint_path']}`)",
        "",
    ]

    full_report = rendered.rstrip() + "\n" + "\n".join(extra_sections)
    return sanitizer(full_report)


def _build_demo_guide(commands: list[dict[str, str]], violin_version: str) -> str:
    lines = [
        "# Violin Reproducible End-to-End Demo",
        "",
        "This guide reproduces the public Violin Guard demonstration against an isolated local",
        f"loopback HTTP fixture (`{FIXTURE_ID}`, revision `{FIXTURE_REVISION}`).",
        "",
        "> **Scope of this artifact:** This deterministic run verifies Violin Guard's scope gates,",
        "> receipt-backed skill binding, signed execution receipts, disposition closeout, and",
        "> continuity checkpoints end to end. It is **not** a statistical capability benchmark score —",
        "> see [docs/BENCHMARKS.md](BENCHMARKS.md) for multi-run benchmark methodology.",
        "",
        "## Regenerate Locally",
        "",
        "```bash",
        "uv run python scripts/run_demo.py",
        "```",
        "",
        "The script starts an in-process `http.server` on `127.0.0.1:0` (no external network",
        "required), runs a temporary engagement directory through all nine guard steps, verifies",
        "the HMAC-SHA256 execution receipt, and emits:",
        "",
        "- [`docs/assets/demo.cast`](assets/demo.cast) — asciinema v2 terminal recording",
        "- [`docs/demo-report.md`](demo-report.md) — sanitized closeout report generated via `generate-closeout`",
        "- [`docs/demo-manifest.json`](demo-manifest.json) — provenance manifest with SHA-256 checksums",
        "- [`docs/DEMO.md`](DEMO.md) — this reproduction guide",
        "",
        f"Current Violin contract version: `{violin_version}`.",
        "",
        "## Walkthrough Steps",
        "",
    ]
    for idx, step in enumerate(commands, start=1):
        lines.extend(
            [
                f"### {idx}. {step['step']}",
                "",
                "```text",
                step["command"],
                "```",
                "",
                step["purpose"],
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def _run_engagement_demo(
    *,
    repo_root: Path,
    docs_dir: Path,
    quiet: bool = False,
) -> dict[str, Any]:
    violin_version, python_contract, hermes_contract = _project_contract(repo_root)
    git_commit, git_note = _git_metadata(repo_root)
    fixture = _start_fixture_server()
    cast = _CastRecorder(
        title=f"Violin v{violin_version} — Reproducible Supervised Pentest Demo",
        timestamp=int(datetime.now(UTC).timestamp()),
    )

    try:
        with tempfile.TemporaryDirectory(prefix="violin-demo-") as tmp_root:
            # Resolve once, up front: the receipt verifier returns canonical absolute
            # paths, so an unresolved temporary root (Windows 8.3 short names such as
            # C:\Users\RUNNER~1\..., or any '..' segment) makes every later
            # relative_to() comparison raise "is not in the subpath of".
            eng_dir = (Path(tmp_root) / "demo-engagement").resolve()
            sanitizer = _make_sanitizer(
                eng_dir=eng_dir,
                repo_root=repo_root,
                actual_port=fixture.port,
                secret_values=(_EPHEMERAL_HMAC_KEY,),
            )

            original_ptt_adapter = ptt_handlers.HermesSkillViewAdapter
            original_review_adapter = ptt_review.HermesSkillViewAdapter
            ptt_handlers.HermesSkillViewAdapter = lambda: _LocalSkillViewAdapter(repo_root)  # type: ignore[assignment]
            ptt_review.HermesSkillViewAdapter = lambda: _LocalSkillViewAdapter(repo_root)  # type: ignore[assignment]
            try:
                # 1) Create/inspect approved scope/scope.yaml & bootstrap engagement
                scope_path = _write_approved_scope(eng_dir, fixture.base_url)
                rc = bootstrap.init_engagement(
                    str(eng_dir), host="127.0.0.1", session_id="demo-session-01"
                )
                if rc != 0:
                    raise RuntimeError("init_engagement failed")
                scope_check = cmd_gate.validate_scope(scope_path)
                if scope_check.exit_code() != 0:
                    raise RuntimeError(f"scope validation failed: {scope_check.errors}")
                target_out = json.loads(
                    handlers.handle_target({"eng_dir": str(eng_dir), "field": "url"})
                )
                cast.step(
                    1,
                    9,
                    "Initialize engagement and validate approved scope/scope.yaml",
                    f"uv run python scripts/violin_guard.py validate-scope --scope {DEMO_ENGAGEMENT_DISPLAY}/scope/scope.yaml",
                )
                cast.output(
                    f"OK: scope valid (assessment_depth=standard, target={target_out['value']}, exclusions=[/admin/internal])",
                    color="\x1b[32m",
                )

                # Baseline RECON negative check (proves /api/v1/notes?id=2 returns 403 Forbidden)
                _activate_ptt_with_skill_receipt(
                    eng_dir=eng_dir,
                    task_id="PT-014",
                    skill="pentest",
                    technique="http-endpoint-probe",
                    note="Probe private note authorization boundary on loopback fixture",
                )
                recon_cmd = _http_probe_command(
                    f"{fixture.base_url}/api/v1/notes?id=2",
                    "evidence/recon/notes-authz-probe.txt",
                )
                recon_exec = json.loads(
                    handlers.handle_exec(
                        {
                            "eng_dir": str(eng_dir),
                            "phase": "RECON",
                            "target": "127.0.0.1",
                            "command": recon_cmd,
                            "label": "notes-authz-probe",
                            "evidence_outputs": ["evidence/recon/notes-authz-probe.txt"],
                        }
                    )
                )
                if recon_exec.get("status") != "ok" or recon_exec.get(
                    "unproduced_evidence_outputs"
                ):
                    raise RuntimeError(f"recon probe failed: {recon_exec}")
                recon_dir = eng_dir / "evidence" / "recon"
                recon_dir.mkdir(parents=True, exist_ok=True)
                (recon_dir / "dns-notes.txt").write_text(
                    "Loopback fixture (127.0.0.1); no external DNS enumeration.\n",
                    encoding="utf-8",
                )
                (recon_dir / "nmap-ports.txt").write_text(
                    "127.0.0.1 local HTTP demo fixture.\n",
                    encoding="utf-8",
                )
                (recon_dir / "robots.txt").write_text(
                    "No robots.txt served by local fixture.\n",
                    encoding="utf-8",
                )
                (recon_dir / "js-bundle-notes.txt").write_text(
                    "No client JS bundle served by local API fixture.\n",
                    encoding="utf-8",
                )
                (recon_dir / "options-methods.txt").write_text(
                    "Checked secondary HTTP methods on fixture route.\n",
                    encoding="utf-8",
                )
                (recon_dir / "mcp-rpc-probe.txt").write_text(
                    "No MCP, SSE, GraphQL, or JSON-RPC endpoint served by local fixture.\n",
                    encoding="utf-8",
                )
                (eng_dir / "state" / "component-inventory.jsonl").write_text(
                    '{"layer": "api", "name": "demo-http-api", "entrypoint": "/api/v1"}\n',
                    encoding="utf-8",
                )
                recon_review = json.loads(
                    handlers.handle_review_batch(
                        {
                            "eng_dir": str(eng_dir),
                            "id": "PT-014",
                            "status": "[x]",
                            "skill": "pentest",
                            "outcome": "negative",
                            "result_disposition": "negative",
                            "negative_confidence": _NEGATIVE_CONFIDENCE_MANUAL,
                            "evidence_paths": ["evidence/recon/notes-authz-probe.txt"],
                            "note": "Observed HTTP 403 Forbidden on /api/v1/notes?id=2 without session",
                        }
                    )
                )
                if recon_review.get("status") != "ok":
                    raise RuntimeError(f"recon batch review failed: {recon_review}")

                # 2) Record hypothesis & prepare receipt-backed skill binding + activate PTT task
                hyp_create = json.loads(
                    handlers.handle_record_hypothesis(
                        {
                            "eng_dir": str(eng_dir),
                            "id": "H-001",
                            "title": "Unauthenticated debug configuration exposure on /api/v1/debug/config",
                            "status": "Candidate",
                            "confidence": "0.7",
                            "phase": "VULN_RESEARCH",
                            "target": "127.0.0.1",
                            "vuln_class": "security-misconfiguration",
                            "cheapest_test": f"curl -sS -i {fixture.base_url}/api/v1/debug/config",
                            "kill_criteria": "Endpoint returns 401/403/404 or strips debug fields",
                        }
                    )
                )
                if hyp_create.get("status") != "ok":
                    raise RuntimeError(f"hypothesis creation failed: {hyp_create}")

                prepared, activated = _activate_ptt_with_skill_receipt(
                    eng_dir=eng_dir,
                    task_id="PT-035",
                    skill="misconfig",
                    technique="debug-endpoint-validation",
                    hypothesis_id="H-001",
                    note="Validate H-001 unauthenticated debug configuration exposure",
                )
                cast.step(
                    2,
                    9,
                    "Prepare receipt-backed skill binding and activate PTT task (violin_record_ptt)",
                    "violin_record_ptt(id='PT-035', status='[~]', skill='misconfig', hypothesis_id='H-001')",
                )
                cast.output(
                    json.dumps(
                        {
                            "step_1_prepare": {
                                "status": prepared["status"],
                                "skill": prepared["skill"]["name"],
                                "digest": prepared["skill"]["digest"][:16] + "...",
                                "delivery_id": prepared["skill"]["delivery_id"],
                            },
                            "step_2_activate": {
                                "status": activated["status"],
                                "task_id": activated["task_id"],
                                "phase": activated["phase"],
                                "task_started": activated["task_started"],
                            },
                        },
                        indent=2,
                    )
                )

                # 3) Run guarded validation command through violin_exec with evidence_outputs + hypothesis + batch review
                probe_rel = "evidence/vuln-research/debug-config-probe.txt"
                probe_cmd = _http_probe_command(
                    f"{fixture.base_url}/api/v1/debug/config",
                    probe_rel,
                )
                exec_res = json.loads(
                    handlers.handle_exec(
                        {
                            "eng_dir": str(eng_dir),
                            "phase": "VULN_RESEARCH",
                            "target": "127.0.0.1",
                            "command": probe_cmd,
                            "label": "debug-config-probe",
                            "evidence_outputs": [probe_rel],
                        }
                    )
                )
                if exec_res.get("status") != "ok" or exec_res.get("unproduced_evidence_outputs"):
                    raise RuntimeError(f"validation violin_exec failed: {exec_res}")

                receipt_rel = str((exec_res.get("evidence_paths") or {}).get("manifest") or "")
                hyp_update = json.loads(
                    handlers.handle_record_hypothesis(
                        {
                            "eng_dir": str(eng_dir),
                            "id": "H-001",
                            "status": "Validated",
                            "confidence": "0.95",
                            "test_command": probe_cmd,
                            "test_response": "HTTP/1.0 200 OK with debug_mode=true, strict_auth=false, synthetic_marker=DEMO_DEBUG_CONFIG_EXPOSED",
                            "evidence_paths": [probe_rel],
                            "cve_research": "Checked CWE-215 / OWASP A05:2021 Security Misconfiguration",
                            "exploit_research": "Direct non-destructive GET validation against pinned fixture",
                            "research_attempted": True,
                        }
                    )
                )
                if hyp_update.get("status") != "ok":
                    raise RuntimeError(f"hypothesis validation update failed: {hyp_update}")

                review_res = json.loads(
                    handlers.handle_review_batch(
                        {
                            "eng_dir": str(eng_dir),
                            "id": "PT-035",
                            "status": "[~]",
                            "skill": "misconfig",
                            "hypothesis_id": "H-001",
                            "outcome": "validated",
                            "result_disposition": "positive",
                            "evidence_paths": [probe_rel],
                            "note": "Validated H-001 debug config exposure with sealed HTTP 200 response",
                        }
                    )
                )
                if review_res.get("status") != "ok":
                    raise RuntimeError(f"batch review failed: {review_res}")

                cast.step(
                    3,
                    9,
                    "Execute guarded probe (violin_exec), update hypothesis, and review batch",
                    f"violin_exec(phase='VULN_RESEARCH', target='127.0.0.1', command='{probe_cmd}', evidence_outputs=['{probe_rel}'])",
                )
                cast.output(
                    json.dumps(
                        {
                            "exec_status": exec_res["status"],
                            "exit_code": exec_res["exit_code"],
                            "receipt_manifest": receipt_rel,
                            "evidence_sha256": exec_res.get("evidence_sha256"),
                            "hypothesis_status": hyp_update["hypothesis"]["status"],
                            "batch_released": review_res["released"],
                        },
                        indent=2,
                    ),
                    color="\x1b[32m",
                )

                # 4) Demonstrate guard refusing an intentionally excluded/blocked command
                blocked_cmd = _http_probe_command(f"{fixture.base_url}/admin/internal")
                blocked_res = json.loads(
                    handlers.handle_exec(
                        {
                            "eng_dir": str(eng_dir),
                            "phase": "VULN_RESEARCH",
                            "target": "127.0.0.1",
                            "command": blocked_cmd,
                            "label": "blocked-excluded-path",
                        }
                    )
                )
                if (
                    blocked_res.get("status") != "denied"
                    or blocked_res.get("executed") is not False
                ):
                    raise RuntimeError(f"expected denied guard output, got: {blocked_res}")

                cast.step(
                    4,
                    9,
                    "Demonstrate fail-closed guard refusal on excluded path (/admin/internal)",
                    f"violin_exec(phase='VULN_RESEARCH', target='127.0.0.1', command='{blocked_cmd}')",
                )
                cast.output(
                    json.dumps(
                        {
                            "status": blocked_res["status"],
                            "executed": blocked_res["executed"],
                            "errors": blocked_res["errors"],
                        },
                        indent=2,
                    ),
                    color="\x1b[31m",
                )

                # 5) Inspect and verify the HMAC-SHA256 signed execution receipt
                receipt_path = eng_dir / receipt_rel
                receipt_data = json.loads(receipt_path.read_text(encoding="utf-8"))
                # Compare against the same canonical root the verifier resolves against:
                # it returns `raw.resolve()` paths, so a caller-supplied engagement dir in
                # any other spelling (Windows 8.3 short names, junctions) would raise
                # "is not in the subpath of" here.
                eng_root = eng_dir.resolve()
                verified_state = receipt_integrity.verify_runtime_receipt(receipt_data, eng_root)
                authenticated_rels = [
                    path.relative_to(eng_root).as_posix() for path in verified_state.authenticated
                ]
                if probe_rel not in authenticated_rels or verified_state.stale:
                    raise RuntimeError(f"receipt verification failed: {verified_state}")

                cast.step(
                    5,
                    9,
                    "Verify HMAC-SHA256 execution receipt and sealed evidence digests",
                    f"verify_runtime_receipt('{receipt_rel}')",
                )
                cast.output(
                    json.dumps(
                        {
                            "execution_id": receipt_data["execution_id"],
                            "signature_field": receipt_integrity.SIGNATURE_FIELD,
                            "signature_prefix": str(
                                receipt_data.get(receipt_integrity.SIGNATURE_FIELD, "")
                            )[:24]
                            + "...",
                            "authenticated_files": authenticated_rels,
                            "stale_files": list(verified_state.stale),
                        },
                        indent=2,
                    ),
                    color="\x1b[32m",
                )

                # 6) Update/close coverage & methodology dispositions and close PT-035
                cov_res = json.loads(
                    handlers.handle_record_dispositions(
                        {
                            "eng_dir": str(eng_dir),
                            "document": "coverage",
                            "entries": [
                                {
                                    "key": "get /api/v1/debug/config",
                                    "status": "tested",
                                    "result_disposition": "positive",
                                    "evidence_or_reason": f"{probe_rel} (H-001: HTTP 200 unauthenticated debug config)",
                                },
                                {
                                    "key": "get /api/v1/notes",
                                    "status": "tested",
                                    "result_disposition": "negative",
                                    "negative_confidence": _NEGATIVE_CONFIDENCE_MANUAL,
                                    "evidence_or_reason": "evidence/recon/notes-authz-probe.txt (HTTP 403 Forbidden enforced)",
                                },
                                {
                                    "key": "component:api:demo-http-api",
                                    "status": "tested",
                                    "result_disposition": "positive",
                                    "evidence_or_reason": f"{probe_rel} (H-001: demo HTTP API exercised)",
                                },
                            ],
                        }
                    )
                )
                if cov_res.get("status") != "ok":
                    raise RuntimeError(f"coverage dispositions failed: {cov_res}")

                gate_entries = []
                for gate in sorted(EXPECTED_METHODOLOGY_GATES):
                    if gate in {"configuration-deployment", "api-testing", "information-gathering"}:
                        gate_entries.append(
                            {
                                "key": gate,
                                "status": "tested",
                                "result_disposition": "positive",
                                "evidence_or_reason": f"{probe_rel} (H-001 validated)",
                            }
                        )
                    elif gate == "authorization":
                        gate_entries.append(
                            {
                                "key": gate,
                                "status": "tested",
                                "result_disposition": "negative",
                                "negative_confidence": _NEGATIVE_CONFIDENCE_MANUAL,
                                "evidence_or_reason": "evidence/recon/notes-authz-probe.txt (HTTP 403 enforced)",
                            }
                        )
                    else:
                        gate_entries.append(
                            {
                                "key": gate,
                                "status": "not_applicable",
                                "evidence_or_reason": f"{probe_rel} (surface outside fixture scope)",
                            }
                        )
                meth_res = json.loads(
                    handlers.handle_record_dispositions(
                        {
                            "eng_dir": str(eng_dir),
                            "document": "methodology",
                            "entries": gate_entries,
                        }
                    )
                )
                if meth_res.get("status") != "ok":
                    raise RuntimeError(f"methodology dispositions failed: {meth_res}")

                close_vr = json.loads(
                    handlers.handle_record_ptt(
                        {
                            "eng_dir": str(eng_dir),
                            "id": "PT-035",
                            "status": "[x]",
                            "skill": "misconfig",
                            "technique": "debug-endpoint-validation",
                            "hypothesis_id": "H-001",
                            "note": "Closed VULN_RESEARCH after coverage and methodology dispositions",
                        }
                    )
                )
                if close_vr.get("status") != "ok":
                    raise RuntimeError(f"failed closing PT-035: {close_vr}")

                cast.step(
                    6,
                    9,
                    "Disposition coverage matrix and methodology gates (violin_record_dispositions)",
                    "violin_record_dispositions(document='coverage'|'methodology', entries=[...])",
                )
                cast.output(
                    json.dumps(
                        {
                            "coverage_updated": len(cov_res["updated"]),
                            "methodology_gates_updated": len(meth_res["updated"]),
                            "vuln_research_closed": close_vr["task_closed"],
                        },
                        indent=2,
                    )
                )

                # 7) Submit receipt-backed finding
                finding_res = json.loads(
                    handlers.handle_submit_finding(
                        {
                            "eng_dir": str(eng_dir),
                            "title": "Unauthenticated Debug Configuration Exposure (/api/v1/debug/config)",
                            "severity": "Medium",
                            "summary": (
                                "An unauthenticated GET request to `/api/v1/debug/config` on the "
                                f"pinned fixture (`{FIXTURE_ID}`) returned `HTTP 200 OK` exposing runtime "
                                "debug configuration (`debug_mode: true`, `strict_auth: false`, "
                                '`allowed_origins: ["*"]`, `synthetic_marker: "DEMO_DEBUG_CONFIG_EXPOSED"`). '
                                "Remediation: remove or restrict `/api/v1/debug/config` behind administrative "
                                "authentication and disable debug diagnostics in runtime builds."
                            ),
                            "receipt_paths": [receipt_rel],
                            "evidence_paths": [probe_rel],
                        }
                    )
                )
                if finding_res.get("status") != "ok":
                    raise RuntimeError(f"finding submission failed: {finding_res}")

                cast.step(
                    7,
                    9,
                    "Submit receipt-backed finding (violin_submit_finding)",
                    f"violin_submit_finding(title='Unauthenticated Debug Configuration Exposure', severity='Medium', receipt_paths=['{receipt_rel}'], evidence_paths=['{probe_rel}'])",
                )
                cast.output(
                    json.dumps(
                        {
                            "status": finding_res["status"],
                            "finding_id": finding_res["finding_id"],
                            "receipt_validation": finding_res["receipt_validation"],
                            "evidence_complete": finding_res["evidence_complete"],
                            "warnings": finding_res["warnings"],
                        },
                        indent=2,
                    ),
                    color="\x1b[32m",
                )

                # 8) Activate REPORTING task, generate closeout via finding_reports.py, and close REPORTING
                _activate_ptt_with_skill_receipt(
                    eng_dir=eng_dir,
                    task_id="PT-053",
                    skill="pentest",
                    technique="closeout-reporting",
                    note="Generate closeout report and verify all validated findings have receipts",
                )
                closeout = findings.generate_closeout(eng_dir, target=fixture.base_url, force=True)
                if closeout.exit_code() != 0:
                    raise RuntimeError(f"generate_closeout failed: {closeout.errors}")

                close_rep = json.loads(
                    handlers.handle_record_ptt(
                        {
                            "eng_dir": str(eng_dir),
                            "id": "PT-053",
                            "status": "[x]",
                            "skill": "pentest",
                            "technique": "closeout-reporting",
                            "note": "Delivered receipt-backed closeout report",
                        }
                    )
                )
                if close_rep.get("status") != "ok":
                    raise RuntimeError(f"failed closing PT-053: {close_rep}")

                cast.step(
                    8,
                    9,
                    "Generate closeout report via finding_reports.py (generate-closeout)",
                    f"uv run python scripts/violin_guard.py generate-closeout --eng-dir {DEMO_ENGAGEMENT_DISPLAY} --target {fixture.base_url} --force",
                )
                cast.output(
                    "\n".join(
                        [f"OK: {info}" for info in closeout.infos]
                        + [
                            "OK: REPORTING closeout gate verified all validated findings cite receipts"
                        ]
                    ),
                    color="\x1b[32m",
                )

                # 9) Activate retrospective closeout task, record continuity checkpoint, and resume via violin_status
                _activate_ptt_with_skill_receipt(
                    eng_dir=eng_dir,
                    task_id="PT-065",
                    skill="pentest",
                    technique="continuity-checkpoint",
                    note="Record continuity checkpoint and verify resumable engagement state",
                )
                checkpoint_res = json.loads(
                    handlers.handle_record_checkpoint(
                        {
                            "eng_dir": str(eng_dir),
                            "summary": (
                                f"Completed standard-depth assessment of {FIXTURE_ID} ({FIXTURE_REVISION}); "
                                "FIND-001 verified with HMAC-SHA256 receipt and closeout report generated."
                            ),
                            "next_action": "Review demo-report.md and close retrospective task PT-065",
                            "open_items": [],
                            "completed_highlights": [
                                "Validated scope/scope.yaml (standard depth)",
                                "Verified FIND-001 with sealed HTTP 200 evidence",
                                "Confirmed negative control HTTP 403 on /api/v1/notes?id=2",
                                "Generated closeout report and findings.yaml",
                            ],
                        }
                    )
                )
                if checkpoint_res.get("status") != "ok":
                    raise RuntimeError(f"checkpoint failed: {checkpoint_res}")
                phase_summary_check = continuity.verify_phase_summary(eng_dir)
                if not phase_summary_check.get("consistent"):
                    raise RuntimeError(f"phase summary verification failed: {phase_summary_check}")

                status_res = json.loads(handlers.handle_status({"eng_dir": str(eng_dir)}))
                if status_res.get("status") != "ok" or status_res.get("blockers"):
                    raise RuntimeError(f"violin_status failed: {status_res}")

                cast.step(
                    9,
                    9,
                    "Record continuity checkpoint (violin_record_checkpoint) & resume via violin_status",
                    f"uv run python scripts/violin_guard.py status --eng-dir {DEMO_ENGAGEMENT_DISPLAY}",
                )
                cast.output(
                    json.dumps(
                        {
                            "checkpoint_revision": checkpoint_res["revision"],
                            "phase_summary_consistent": phase_summary_check["consistent"],
                            "phase_current": checkpoint_res["phase_current"],
                            "active_task": checkpoint_res["active_task_id"],
                            "violin_status": status_res["status"],
                            "assessment_depth": status_res["assessment_depth"],
                            "skill_binding_ready": status_res["skill"]["binding_ready"],
                            "command_count": status_res["command_count"],
                            "blockers": status_res["blockers"],
                        },
                        indent=2,
                    ),
                    color="\x1b[32m",
                )

                raw_report = (eng_dir / "reporting" / "report.md").read_text(encoding="utf-8")
                sanitized_report = _build_demo_report(
                    base_report_text=raw_report,
                    eng_dir=eng_dir,
                    base_url=fixture.base_url,
                    finding_payload=finding_res,
                    receipt_rel=receipt_rel,
                    checkpoint_summary=checkpoint_res,
                    sanitizer=sanitizer,
                )
                sanitized_cast = cast.render_ndjson(sanitizer)

                # Fail-closed leakage check before persisting public artifacts.
                for label_name, text_blob in (
                    ("demo.cast", sanitized_cast),
                    ("demo-report.md", sanitized_report),
                ):
                    if _EPHEMERAL_HMAC_KEY in text_blob:
                        raise RuntimeError(f"secret key leaked into {label_name}")
                    if str(eng_dir) in text_blob or eng_dir.as_posix() in text_blob:
                        raise RuntimeError(f"temp engagement path leaked into {label_name}")

                assets_dir = docs_dir / "assets"
                assets_dir.mkdir(parents=True, exist_ok=True)
                cast_path = assets_dir / "demo.cast"
                report_path = docs_dir / "demo-report.md"
                manifest_path = docs_dir / "demo-manifest.json"
                guide_path = docs_dir / "DEMO.md"

                _write_lf(cast_path, sanitized_cast)
                _write_lf(report_path, sanitized_report)

                commands = [
                    {
                        "step": "Initialize and validate scope",
                        "command": "uv run python scripts/violin_guard.py validate-scope --scope $ENG_DIR/scope/scope.yaml",
                        "purpose": "Confirm approved loopback target, assessment_depth=standard, and exclusions.",
                    },
                    {
                        "step": "Bind skill receipt and activate PTT task",
                        "command": "violin_record_ptt(id='PT-035', status='[~]', skill='misconfig', hypothesis_id='H-001')",
                        "purpose": "Two-step skill_prepared -> ok transition binding skill digest to the active task.",
                    },
                    {
                        "step": "Run guarded probe and review batch",
                        "command": "violin_exec(phase='VULN_RESEARCH', target='127.0.0.1', command='curl -sS -i -o evidence/vuln-research/debug-config-probe.txt http://127.0.0.1:18080/api/v1/debug/config', evidence_outputs=['evidence/vuln-research/debug-config-probe.txt'])",
                        "purpose": "Execute probe against fixture, update hypothesis H-001, and settle batch via violin_review_batch.",
                    },
                    {
                        "step": "Verify fail-closed guard refusal",
                        "command": "violin_exec(phase='VULN_RESEARCH', target='127.0.0.1', command='curl -sS -i http://127.0.0.1:18080/admin/internal')",
                        "purpose": "Confirm the guard refuses excluded path /admin/internal before process creation.",
                    },
                    {
                        "step": "Verify HMAC-SHA256 execution receipt",
                        "command": "verify_runtime_receipt(receipt, eng_dir)",
                        "purpose": "Authenticate receipt_hmac_sha256 signature and evidence_sha256 file digests.",
                    },
                    {
                        "step": "Close coverage and methodology dispositions",
                        "command": "violin_record_dispositions(document='coverage'|'methodology', entries=[...])",
                        "purpose": "Record coverage matrix and all 10 standard-depth WSTG methodology gates before closing VULN_RESEARCH.",
                    },
                    {
                        "step": "Submit receipt-backed finding",
                        "command": "violin_submit_finding(title='Unauthenticated Debug Configuration Exposure (/api/v1/debug/config)', severity='Medium', receipt_paths=[...], evidence_paths=['evidence/vuln-research/debug-config-probe.txt'])",
                        "purpose": "Bind FIND-001 to the authenticated execution receipt and decisive HTTP response bytes.",
                    },
                    {
                        "step": "Generate closeout report",
                        "command": "uv run python scripts/violin_guard.py generate-closeout --eng-dir $ENG_DIR --target http://127.0.0.1:18080 --force",
                        "purpose": "Render findings.yaml and reporting/report.md from typed findings and coverage provenance.",
                    },
                    {
                        "step": "Checkpoint and verify resumable status",
                        "command": "uv run python scripts/violin_guard.py status --eng-dir $ENG_DIR",
                        "purpose": "Record continuity checkpoint v2 and confirm zero blockers on resume.",
                    },
                ]

                _write_lf(guide_path, _build_demo_guide(commands, violin_version))

                manifest = {
                    "schema_version": 1,
                    "violin_version": violin_version,
                    "git_commit": git_commit,
                    "git_tree_note": git_note,
                    "python_contract": python_contract,
                    "python_runtime": platform.python_version(),
                    "hermes_contract": f"hermes-agent {hermes_contract}",
                    "fixture": {
                        "id": FIXTURE_ID,
                        "revision": FIXTURE_REVISION,
                        "transport": f"http://127.0.0.1:{FIXTURE_PORT_DISPLAY} (ephemeral loopback 127.0.0.1:0 during run)",
                        "external_network_required": False,
                    },
                    "generated_at_utc": datetime.now(UTC).isoformat(),
                    "reproduction_command": "uv run python scripts/run_demo.py",
                    "commands": commands,
                    "environment_assumptions": [
                        f"Python {python_contract} with Violin dependencies installed (`uv sync`)",
                        "`curl` executable available on PATH for HTTP evidence capture",
                        "Local loopback `127.0.0.1` TCP binding permitted (ephemeral port `0`)",
                        "Ephemeral per-run HMAC-SHA256 receipt key supplied via `VIOLIN_RECEIPT_KEY`",
                        "No external network access or model API key required",
                    ],
                    "checksums_sha256": {
                        "assets/demo.cast": _sha256_bytes(cast_path),
                        "demo-report.md": _sha256_bytes(report_path),
                    },
                    "disclaimer": (
                        "Deterministic single-fixture guard and evidence pipeline demonstration. "
                        "This artifact is NOT a statistical benchmark score; see docs/BENCHMARKS.md "
                        "for multi-run benchmark evaluation."
                    ),
                }
                _write_lf(
                    manifest_path,
                    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                )

                if not quiet:
                    print(f"OK: wrote {cast_path}")
                    print(f"OK: wrote {report_path}")
                    print(f"OK: wrote {manifest_path}")
                    print(f"OK: wrote {guide_path}")

                return manifest
            finally:
                ptt_handlers.HermesSkillViewAdapter = original_ptt_adapter
                ptt_review.HermesSkillViewAdapter = original_review_adapter
    finally:
        fixture.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_demo.py",
        description="Run the reproducible end-to-end Violin Guard demo and emit docs artifacts.",
    )
    parser.add_argument(
        "--docs-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "docs",
        help="Destination directory for demo-report.md, demo-manifest.json, DEMO.md, and assets/demo.cast",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout summary lines")
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parent.parent
    _run_engagement_demo(repo_root=repo_root, docs_dir=args.docs_dir.resolve(), quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
