"""The administrative CLI must not import packages from a different Python ABI."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_cli_starts_with_foreign_python_site_packages_on_pythonpath(tmp_path):
    foreign = (
        tmp_path / f"python{sys.version_info.major}.{sys.version_info.minor + 1}" / "site-packages"
    )
    package = foreign / "pydantic_core"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("from ._foreign_abi import ArgsKwargs\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(foreign)}

    control = subprocess.run(
        [sys.executable, "-c", "import pydantic_core"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert control.returncode != 0 and "pydantic_core._foreign_abi" in control.stderr

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "violin_guard.py"), "--help"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "check-release" in result.stdout
