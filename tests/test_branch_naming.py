import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PR_VERIFY = ROOT / ".github" / "workflows" / "pr-verify.yml"


def _branch_name_job() -> dict:
    with PR_VERIFY.open(encoding="utf-8") as handle:
        workflow = yaml.safe_load(handle)
    return workflow["jobs"]["branch-name"]


def _branch_name_pattern() -> re.Pattern[str]:
    step = _branch_name_job()["steps"][0]
    match = re.search(r"grep -qE '([^']+)'", step["run"])
    assert match is not None, "branch-name step must validate HEAD_REF with grep -qE"
    return re.compile(match.group(1))


def test_branch_name_job_skips_release_and_dependabot_pull_requests() -> None:
    job = _branch_name_job()
    condition = job["if"]

    assert "github.event.pull_request.base.ref != 'master'" in condition
    assert "github.event.pull_request.user.login != 'dependabot[bot]'" in condition
    assert job["steps"][0]["env"]["HEAD_REF"] == "${{ github.event.pull_request.head.ref }}"


@pytest.mark.parametrize(
    "branch",
    [
        "feat/deep-coverage-classes",
        "feature/async-workers",
        "fix/state-file-writes",
        "bug/token-attribution",
        "hotfix/scope-bypass",
        "refactor/scope-loader",
        "perf/exec-burst",
        "test/branch-naming",
        "docs/readme-trim",
        "chore/standardize-branch-naming",
        "ci/branch-gate",
        "style/format-markdown",
        "revert/token-telemetry",
        "build/wheel-metadata",
        "release/v4.3.0-prep",
        "fix/issue_399",
    ],
)
def test_branch_name_pattern_accepts_standard_branches(branch: str) -> None:
    assert _branch_name_pattern().fullmatch(branch) is not None


@pytest.mark.parametrize(
    "branch",
    [
        "codex/release-v4-3-0-prep",
        "codex/hermes-dep-alignment",
        "codex/violin-430-candidate",
        "fix/",
        "fix/Bad-Case",
        "fix/foo--bar",
        "fix/foo.",
        "fix/nested/topic",
        "random-branch",
        "dev",
        "master",
    ],
)
def test_branch_name_pattern_rejects_nonstandard_and_codex_branches(branch: str) -> None:
    assert _branch_name_pattern().fullmatch(branch) is None


def test_guidance_forbids_codex_prefix_and_documents_standard_types() -> None:
    for filename in ("AGENTS.md", "CONTRIBUTING.md"):
        content = (ROOT / filename).read_text(encoding="utf-8")
        assert "codex/<topic>" not in content
        for prefix in ("feat", "feature", "fix", "bug", "release"):
            assert f"`{prefix}`" in content
