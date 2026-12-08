"""Contract tests for .github/workflows/issue-hygiene.yml regex validation (#369)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "issue-hygiene.yml"


def _extract_issue_hygiene_patterns() -> tuple[str, str]:
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    script = workflow["jobs"]["validate"]["steps"][0]["with"]["script"]

    title_match = re.search(r"if\s*\(\s*(/.*?/[a-z]*)\.test\(title\)", script)
    body_match = re.search(r"\|\|\s*(/.*?/[a-z]*)\.test\(body\)", script)
    assert title_match, "could not locate title regex in issue-hygiene.yml"
    assert body_match, "could not locate body regex in issue-hygiene.yml"
    return title_match.group(1), body_match.group(1)


def _eval_js_regexes(
    title_regex: str, body_regex: str, titles: list[str], bodies: list[str]
) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is unavailable to execute JavaScript workflow regexes")

    js_code = (
        f"const titleRe = {title_regex};\n"
        f"const bodyRe = {body_regex};\n"
        f"const titles = {json.dumps(titles)};\n"
        f"const bodies = {json.dumps(bodies)};\n"
        "console.log(JSON.stringify({\n"
        "  titles: titles.map(t => titleRe.test(t)),\n"
        "  bodies: bodies.map(b => bodyRe.test(b)),\n"
        "}));\n"
    )
    completed = subprocess.run(
        [node, "-e", js_code],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(completed.stdout)


def test_issue_hygiene_workflow_rejects_prefixes_and_metadata_blocks() -> None:
    title_regex, body_regex = _extract_issue_hygiene_patterns()
    assert "\\\\" not in title_regex, "title regex must not be double-escaped"
    assert "\\\\" not in body_regex, "body regex must not be double-escaped"

    invalid_titles = [
        "P0: Critical auth failure",
        "P1-01: Add foo",
        "p2-3: Minor tweak",
        "[Bug] Crash on empty scope",
        "[Feature] Add batch tool",
        "[Task] Clean up docs",
        "chore(guard): refactor hook",
        "fix!: break legacy fallback",
    ]
    valid_titles = [
        "Add route-aware callback diagnostics to target tools",
        "Fix double-escaped regexes in the issue-hygiene workflow",
        "Unblock Hermes plugin-catalog submission for violin_guard",
    ]
    invalid_bodies = [
        "- **Priority:** P1\n",
        "**Backlog order:** 4\n",
        "- **Status:** open\n",
    ]
    valid_bodies = [
        "## Summary\n\nFix regex.\n\n## Acceptance criteria\n\n- [ ] Works.\n",
    ]

    res = _eval_js_regexes(
        title_regex,
        body_regex,
        invalid_titles + valid_titles,
        invalid_bodies + valid_bodies,
    )
    assert res["titles"][: len(invalid_titles)] == [True] * len(invalid_titles)
    assert res["titles"][len(invalid_titles) :] == [False] * len(valid_titles)
    assert res["bodies"][: len(invalid_bodies)] == [True] * len(invalid_bodies)
    assert res["bodies"][len(invalid_bodies) :] == [False] * len(valid_bodies)
