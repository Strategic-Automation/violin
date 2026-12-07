"""The PR labeler must stay usable without granting tokens to untrusted PRs."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_labeler_uses_the_public_repository_safe_trigger() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/labeler.yml").read_text(encoding="utf-8"))
    assert workflow.get("on", workflow.get(True)) == {
        "pull_request": {"types": ["opened", "synchronize", "reopened"]},
    }


def test_labeler_writes_only_for_trusted_same_repository_prs() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/labeler.yml").read_text(encoding="utf-8"))
    assert workflow["permissions"] == {}
    job = workflow["jobs"]["label"]
    assert job["permissions"] == {"contents": "read", "pull-requests": "write"}
    assert [part.strip() for part in job["if"].split("&&")] == [
        "github.event.pull_request.head.repo.full_name == github.repository",
        "github.actor != 'dependabot[bot]'",
        "github.event.pull_request.user.login != 'dependabot[bot]'",
    ]
    (step,) = job["steps"]
    assert set(step) == {"uses", "with"}
    assert re.fullmatch(r"actions/labeler@[a-f0-9]{40}", step["uses"])
    assert step["with"] == {"configuration-path": ".github/labeler.yml", "sync-labels": True}
