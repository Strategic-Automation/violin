"""Contracts for the reproducible end-to-end demo script, artifacts, and web player."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml

from plugins.violin_guard.core.commands.targets import check_scope_targets

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

_FORBIDDEN_LEAK_PATTERNS = (
    re.compile(r"sk-or-v1-[A-Za-z0-9_-]{8,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
    re.compile(r"VIOLIN_RECEIPT_(?:SIGNING_)?KEY\s*="),
    re.compile(r"benchmark/private"),
    re.compile(r"AppData[/\\]Local[/\\]Temp", re.IGNORECASE),
    re.compile(r"<!--\s*Describe engagement posture"),
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _assert_cast_valid(cast_path: Path) -> None:
    lines = [line for line in cast_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) >= 10, "expected asciinema v2 header plus step output events"
    header = json.loads(lines[0])
    assert isinstance(header, dict)
    assert header["version"] == 2
    assert isinstance(header["width"], int) and header["width"] > 0
    assert isinstance(header["height"], int) and header["height"] > 0
    assert isinstance(header["timestamp"], int) and header["timestamp"] > 0

    prev_time = -1.0
    combined = []
    for raw_line in lines[1:]:
        event = json.loads(raw_line)
        assert isinstance(event, list) and len(event) == 3
        timestamp_offset, event_type, text = event
        assert isinstance(timestamp_offset, (int, float))
        assert timestamp_offset >= prev_time
        prev_time = float(timestamp_offset)
        assert event_type == "o"
        assert isinstance(text, str)
        combined.append(text)

    transcript = "".join(combined)
    for step_idx in range(1, 10):
        assert f"[{step_idx}/9]" in transcript, f"missing step [{step_idx}/9] in demo.cast"


def _assert_clean_text(text: str, *, label: str) -> None:
    for pattern in _FORBIDDEN_LEAK_PATTERNS:
        assert not pattern.search(text), f"{label} matched forbidden pattern {pattern.pattern!r}"


def _assert_report_sections(report_text: str) -> None:
    required_snippets = (
        "# Security Assessment Report",
        "## Executive Summary",
        "## Coverage & Obligation Provenance",
        "## Severity Summary",
        "## FIND-001:",
        "### Evidence",
        "## Scope & Limitations",
        "## Methodology & Dispositions",
        "## Remediation",
        "## Important Negative Results",
        "## Fixture & Verification Provenance",
        "`standard`",
        "violin-demo-fixture/1.0.0",
        "receipt_validation=verified",
    )
    for snippet in required_snippets:
        assert snippet in report_text, f"demo-report.md missing required content: {snippet!r}"


def test_run_demo_cli_help_exits_cleanly() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_demo.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--docs-dir" in proc.stdout


def test_run_demo_generates_valid_sanitized_artifacts_in_temp_dir(tmp_path: Path) -> None:
    out_dir = tmp_path / "demo-docs"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "run_demo.py"),
            "--docs-dir",
            str(out_dir),
            "--quiet",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, (
        f"run_demo.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )

    cast_path = out_dir / "assets" / "demo.cast"
    report_path = out_dir / "demo-report.md"
    manifest_path = out_dir / "demo-manifest.json"
    guide_path = out_dir / "DEMO.md"
    for path in (cast_path, report_path, manifest_path, guide_path):
        assert path.is_file(), f"missing generated artifact: {path}"

    _assert_cast_valid(cast_path)
    cast_text = cast_path.read_text(encoding="utf-8")
    report_text = report_path.read_text(encoding="utf-8")
    _assert_clean_text(cast_text, label="generated demo.cast")
    _assert_clean_text(report_text, label="generated demo-report.md")
    assert str(tmp_path) not in cast_text
    assert str(tmp_path) not in report_text
    _assert_report_sections(report_text)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pyproject_version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]["version"]
    assert manifest["violin_version"] == pyproject_version
    assert manifest["fixture"]["id"] == "violin-demo-fixture/1.0.0"
    assert manifest["fixture"]["external_network_required"] is False
    assert len(manifest["commands"]) == 9
    assert manifest["environment_assumptions"]
    assert "not a statistical benchmark score" in manifest["disclaimer"].lower()
    assert manifest["checksums_sha256"]["assets/demo.cast"] == _sha256(cast_path)
    assert manifest["checksums_sha256"]["demo-report.md"] == _sha256(report_path)


def test_committed_demo_artifacts_match_manifest_checksums() -> None:
    cast_path = DOCS / "assets" / "demo.cast"
    report_path = DOCS / "demo-report.md"
    manifest_path = DOCS / "demo-manifest.json"
    guide_path = DOCS / "DEMO.md"
    for path in (cast_path, report_path, manifest_path, guide_path):
        assert path.is_file(), f"missing committed demo artifact: {path}"

    _assert_cast_valid(cast_path)
    report_text = report_path.read_text(encoding="utf-8")
    cast_text = cast_path.read_text(encoding="utf-8")
    _assert_clean_text(cast_text, label="committed docs/assets/demo.cast")
    _assert_clean_text(report_text, label="committed docs/demo-report.md")
    _assert_report_sections(report_text)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["checksums_sha256"]["assets/demo.cast"] == _sha256(cast_path)
    assert manifest["checksums_sha256"]["demo-report.md"] == _sha256(report_path)
    assert "uv run python scripts/run_demo.py" in guide_path.read_text(encoding="utf-8")
    assert "BENCHMARKS.md" in guide_path.read_text(encoding="utf-8")


def test_demo_website_wiring_and_links() -> None:
    demo_html = (DOCS / "demo.html").read_text(encoding="utf-8")
    for token in (
        'id="demo-play-btn"',
        'id="demo-restart-btn"',
        'id="demo-speed-select"',
        'id="demo-scrub"',
        'src="assets/demo.js"',
        'href="demo-report.md"',
        'href="demo-manifest.json"',
        'href="DEMO.md"',
        'href="assets/demo.cast"',
        'href="BENCHMARKS.md"',
    ):
        assert token in demo_html, f"docs/demo.html missing {token!r}"
    assert "asciinema-player" not in demo_html, "demo.html must not depend on CDN asciinema-player"

    for page_name in ("review.html", "guide.html"):
        text = (DOCS / page_name).read_text(encoding="utf-8")
        for target in ("demo.html", "demo-manifest.json", "demo-report.md"):
            assert target in text, f"docs/{page_name} must link to {target}"

    llms_txt = (DOCS / "llms.txt").read_text(encoding="utf-8")
    assert "demo.html" in llms_txt
    assert "demo-manifest.json" in llms_txt

    sitemap = (DOCS / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://strategic-automation.github.io/violin/demo.html" in sitemap

    vite_cfg = (DOCS / "vite.config.js").read_text(encoding="utf-8")
    assert '"demo"' in vite_cfg
    assert "assets/demo.cast" in vite_cfg
    assert "demo-report.md" in vite_cfg
    assert "demo-manifest.json" in vite_cfg


def test_explicitly_scoped_loopback_target_allowed_while_unlisted_loopback_blocked(
    tmp_path: Path,
) -> None:
    scoped = tmp_path / "scoped.yaml"
    scoped.write_text(
        yaml.safe_dump(
            {
                "targets": {"ip_addresses": ["127.0.0.1"], "urls": ["http://127.0.0.1:18080"]},
                "assessment_hosts": {"callback_hosts": ["10.10.14.5"]},
            }
        ),
        encoding="utf-8",
    )
    allowed = check_scope_targets(
        scoped,
        "curl -sS -i http://127.0.0.1:18080/health",
        primary_target="127.0.0.1",
    )
    assert not allowed.errors

    unlisted = tmp_path / "unlisted.yaml"
    unlisted.write_text(
        yaml.safe_dump({"targets": {"ip_addresses": ["10.10.10.10"]}}),
        encoding="utf-8",
    )
    blocked = check_scope_targets(
        unlisted,
        "curl -sS -i http://127.0.0.1:18080/health",
        primary_target="127.0.0.1",
    )
    assert any("secondary-only" in err for err in blocked.errors)


def test_http_probe_command_falls_back_without_curl(monkeypatch, tmp_path: Path) -> None:
    from scripts import run_demo

    monkeypatch.setattr(run_demo.shutil, "which", lambda _name: None)
    fixture = run_demo._start_fixture_server()
    try:
        out_rel = "probe.txt"
        cmd = run_demo._http_probe_command(f"{fixture.base_url}/api/v1/debug/config", out_rel)
        assert "curl" not in cmd
        proc = subprocess.run(
            cmd,
            shell=True,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr
        body = (tmp_path / out_rel).read_text(encoding="utf-8")
        assert "HTTP/1.0 200" in body
        assert "DEMO_DEBUG_CONFIG_EXPOSED" in body
    finally:
        fixture.server.shutdown()
        fixture.server.server_close()
