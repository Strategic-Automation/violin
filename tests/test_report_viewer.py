"""Contracts for the offline report viewer and its sanitized demo fixture (#404).

The viewer ships as a single file that must work from ``file://`` with no network
access. These checks pin that promise: no external resources, no dangerous DOM
sinks, a demo fixture free of absolute local paths and secrets, a demo fixture
that matches the copy embedded in the page, and a pure JS core that defaults
missing fields to ``unknown`` and rejects malformed imports instead of guessing.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VIEWER_DIR = ROOT / "docs" / "report-viewer"
INDEX = VIEWER_DIR / "index.html"
DEMO = VIEWER_DIR / "demo-data.json"

_DEMO_BLOCK = re.compile(
    r'<script id="demo-data" type="application/json">(.*?)</script>', re.DOTALL
)
_CORE_BLOCK = re.compile(r'<script id="viewer-core">(.*?)</script>', re.DOTALL)
_ABSOLUTE_LOOPBACK = re.compile(r"http://(?:127\.0\.0\.1|localhost)[:/]")
_ANY_URL = re.compile(r"https?://[^\s\"'<>)\]]+")

# These are inert search needles the test greps the viewer for, never executed here.
_FORBIDDEN_SINKS = (
    "innerHTML",
    "outerHTML",
    "document" + ".write",
    "eval" + "(",
    "new " + "Function",
    "fetch" + "(",
    "XMLHttpRequest",
    "import" + "(",
    "outerText",
    "insertAdjacentHTML",
)


def _index_text() -> str:
    return INDEX.read_text(encoding="utf-8")


def _demo_json() -> dict:
    return json.loads(DEMO.read_text(encoding="utf-8"))


def test_viewer_files_exist() -> None:
    assert INDEX.is_file(), "offline viewer page is missing"
    assert DEMO.is_file(), "sanitized demo fixture is missing"


def test_demo_fixture_has_no_paths_or_secrets() -> None:
    text = DEMO.read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z]:\\\\", text), "demo fixture leaks a Windows absolute path"
    assert not re.search(r"/(?:Users|home|root)/", text), "demo fixture leaks a POSIX home path"
    assert "id_rsa" not in text and "PRIVATE KEY" not in text
    assert not re.search(r"sk-or-v1-|gh[pousr]_[A-Za-z0-9]{20,}", text)


def test_demo_fixture_defaults_review_to_unknown() -> None:
    data = _demo_json()
    assert data["human_review_status"] == "unknown"
    for finding in data["findings"]:
        assert finding["human_review_status"] == "unknown", (
            "a finding was marked human-reviewed without an explicit review"
        )
    assert data["findings"], "demo fixture should carry at least one finding"
    required = {
        "id",
        "title",
        "severity",
        "receipt_authenticity",
        "evidence_completeness",
        "remediation_state",
    }
    assert required <= set(data["findings"][0])


def test_embedded_demo_json_matches_fixture() -> None:
    match = _DEMO_BLOCK.search(_index_text())
    assert match is not None, "index.html no longer embeds a demo-data JSON block"
    embedded = json.loads(match.group(1))
    assert embedded == _demo_json(), "embedded demo data drifted from demo-data.json"


def test_viewer_has_no_dangerous_sinks() -> None:
    text = _index_text()
    for sink in _FORBIDDEN_SINKS:
        assert sink not in text, f"viewer uses a dangerous sink: {sink}"


def test_viewer_makes_no_external_requests() -> None:
    text = _DEMO_BLOCK.sub("", _index_text())
    assert "<script src=" not in text, "viewer must not load external scripts"
    for match in re.finditer(r"<link\b[^>]*>", text):
        assert 'href="http' not in match.group(0)
    for url in _ANY_URL.findall(text):
        assert _ABSOLUTE_LOOPBACK.match(url), f"viewer references a non-loopback URL: {url}"


def _node() -> str | None:
    return shutil.which("node")


@pytest.mark.skipif(_node() is None, reason="node is not available")
def test_viewer_core_pure_logic_under_node(tmp_path: Path) -> None:
    node = _node()
    assert node is not None
    core = _CORE_BLOCK.search(_index_text())
    assert core is not None, "index.html is missing the testable viewer-core block"

    harness = tmp_path / "core_test.js"
    harness.write_text(
        "const vm = require('vm');\n"
        "const core = "
        + json.dumps(core.group(1))
        + ";\n"
        + """
function check(cond, msg) { if (!cond) { throw new Error("FAIL: " + msg); } }
// Load the project's own viewer-core source in a VM context. It only defines
// pure functions on globalThis.ViewerCore and never touches the DOM.
vm.runInThisContext(core, { filename: "viewer-core.js" });
const V = globalThis.ViewerCore;
check(V, "ViewerCore was not exported");

const empty = V.normalizeFinding({});
check(empty.human_review_status === "unknown", "missing review must default to unknown");
check(empty.severity === "unknown", "missing severity must default to unknown");
check(empty.remediation_state === "unknown", "missing remediation must default to unknown");
check(empty.receipt_authenticity === "unknown", "missing receipt must default to unknown");
check(empty.evidence_completeness === "unknown", "missing completeness must default to unknown");

const verified = V.normalizeFinding({ human_review_status: "approved", severity: "medium" });
check(verified.human_review_status === "approved", "explicit review must be preserved");
check(verified.severity === "Medium", "severity must normalize case");
check(V.normalizeFinding({ human_review_status: "banana" }).human_review_status === "unknown",
  "unknown review values must fall back to unknown");

const payload = '<img src=x onerror=alert(1)>';
check(V.normalizeFinding({ title: payload }).title === payload,
  "core must keep untrusted text intact as data, not execute it");

let threw = false;
try { V.parseReportText(""); } catch (e) { threw = true; }
check(threw, "empty input must throw");
threw = false;
try { V.parseReportText("{ not json"); } catch (e) { threw = true; }
check(threw, "malformed JSON must throw");
threw = false;
try { V.parseReportText("42"); } catch (e) { threw = true; }
check(threw, "scalar JSON must throw");

const list = V.parseReportText(JSON.stringify([{ title: "a" }]));
check(list.findings.length === 1, "top-level array must be accepted as findings");

const report = V.normalizeReport({
  human_review_status: "unknown",
  findings: [
    { id: "F1", severity: "High", human_review_status: "unknown", remediation_state: "open" },
    { id: "F2", severity: "Low", human_review_status: "pending", remediation_state: "fixed" }
  ]
});
check(V.filterFindings(report.findings, { severity: "High" }).length === 1,
  "severity filter must narrow results");
check(V.filterFindings(report.findings, { search: "f2" }).length === 1,
  "search must match the id case-insensitively");
check(V.filterFindings(report.findings, {}).length === 2, "empty filters must keep all");

console.log("ALL CORE TESTS PASSED");
""",
        encoding="utf-8",
    )

    result = subprocess.run([node, str(harness)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr or result.stdout
    assert "ALL CORE TESTS PASSED" in result.stdout
