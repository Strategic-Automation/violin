"""Contract tests for scripts/smoke-test.sh helper definitions and fallback path (#370)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SMOKE_SCRIPT = REPO_ROOT / "scripts" / "smoke-test.sh"


def test_smoke_test_defines_every_helper_it_invokes() -> None:
    text = SMOKE_SCRIPT.read_text(encoding="utf-8")
    defined = set(re.findall(r"^([a-z_]+)\s*\(\s*\)\s*\{", text, re.MULTILINE))
    for helper in ("pass", "fail", "warn", "header", "summary"):
        assert helper in defined, f"helper {helper}() must be defined in scripts/smoke-test.sh"
    assert "warn " in text


def test_smoke_test_warn_runs_under_set_euo_pipefail() -> None:
    bash = shutil.which("bash")
    if bash is None or "system32" in bash.lower():
        # Git Bash if available, otherwise skip WSL shim without distro
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            bash = str(git_bash)
        else:
            pytest.skip("POSIX bash is unavailable on this host")

    # Source only the helper definitions from smoke-test.sh and verify warn succeeds
    # under set -euo pipefail.
    script = SMOKE_SCRIPT.read_text(encoding="utf-8")
    helper_block = "\n".join(
        line
        for line in script.splitlines()
        if re.match(
            r"^(PASS=|FAIL=|FAILURES=|pass\(\)|fail\(\)|warn\(\)|header\(\)|summary\(\))", line
        )
    )
    cmd = f"set -euo pipefail\n{helper_block}\nwarn 'Skipping pytest guard regressions'\n"
    completed = subprocess.run([bash, "-c", cmd], capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    assert "Skipping pytest guard regressions" in completed.stdout
