"""Foreign-ABI PYTHONPATH entries must not shadow the project environment.

A Hermes agent terminal exports PYTHONPATH pointing at Hermes's own managed
interpreter. Python prepends PYTHONPATH ahead of the active virtualenv, so the
project's 3.11 interpreter could import another interpreter's compiled
extensions (for example pydantic_core built for cpython-314) and fail. The CLI
entry points strip those entries before importing runtime dependencies.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "violin_guard.py"


def _foreign_site_packages(tmp_path: Path) -> Path:
    """Create a fake foreign-ABI site-packages tree with a broken pydantic_core."""

    foreign = tmp_path / "python3.14" / "site-packages"
    stub = foreign / "pydantic_core"
    stub.mkdir(parents=True)
    # Mirrors the reported failure: the package exists but its compiled
    # extension belongs to a different interpreter ABI and cannot be imported.
    (stub / "__init__.py").write_text(
        "from ._pydantic_core import ArgsKwargs  # compiled for a foreign ABI\n",
        encoding="utf-8",
    )
    return foreign


def _run_with_pythonpath(
    script_args: list[str], extra_path: Path
) -> subprocess.CompletedProcess[str]:
    polluted = os.pathsep.join([str(extra_path), *filter(None, [os.environ.get("PYTHONPATH", "")])])
    env = {**os.environ, "PYTHONPATH": polluted}
    return subprocess.run(
        [sys.executable, str(SCRIPT), *script_args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_cli_ignores_foreign_abi_site_packages_on_pythonpath(tmp_path: Path) -> None:
    foreign = _foreign_site_packages(tmp_path)

    # Sanity: the stub really does shadow pydantic_core if nothing strips it.
    broken = subprocess.run(
        [sys.executable, "-c", "import pydantic_core"],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(foreign)},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert broken.returncode != 0, "fixture did not shadow pydantic_core as intended"

    result = _run_with_pythonpath(["--help"], foreign)

    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout
