"""Regression tests for Slice A9 sentinel/runtime splits and shell-var expansion."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

import pytest

from benchmark import proof, runtime
from plugins.violin_guard.core.commands import http_cli

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_expand_shell_vars_handles_export_and_env_prefix() -> None:
    exported = 'export B=https://example.test; curl "$B/api/test"'
    assert (
        proof._expand_shell_vars(exported)
        == 'export B=https://example.test; curl "https://example.test/api/test"'
    )
    obs = proof._command_requests(exported)
    assert len(obs) == 1
    assert obs[0].method == "GET"
    assert str(obs[0].url) == "https://example.test/api/test"

    prefixed = 'B=https://example.test curl -X POST "$B/api/items"'
    obs_prefixed = proof._command_requests(prefixed)
    assert len(obs_prefixed) == 1
    assert obs_prefixed[0].method == "POST"
    assert str(obs_prefixed[0].url) == "https://example.test/api/items"
    assert http_cli.infer_http_method(prefixed) == "POST"


def test_sentinels_module_does_not_import_proof_at_runtime() -> None:
    code = (
        "import sys; import benchmark.sentinels; "
        "assert 'benchmark.proof' not in sys.modules, list(sys.modules)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_runtime_module_imports_standalone_without_run_or_photoview() -> None:
    code = (
        "import sys; import benchmark.runtime; "
        "assert 'benchmark.run' not in sys.modules; "
        "assert 'benchmark.photoview' not in sys.modules"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_profile_provider_context_locks_and_restores_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile_dir = tmp_path / "profiles" / "violin"
    profile_dir.mkdir(parents=True)
    env_file = profile_dir / ".env"
    env_file.write_text("EXISTING=1\n", encoding="utf-8")

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "", ""),
    )
    args = argparse.Namespace(provider="openai", model="gpt-test")
    env = {"HERMES_HOME": str(tmp_path), "OPENAI_API_KEY": "sk-transient"}

    with pytest.raises(RuntimeError, match="boom"), runtime.profile_provider_context(args, env):
        assert env_file.read_text(encoding="utf-8") == "OPENAI_API_KEY=sk-transient\n"
        assert (profile_dir / ".env.lock").exists()
        raise RuntimeError("boom")

    assert env_file.read_text(encoding="utf-8") == "EXISTING=1\n"
