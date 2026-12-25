"""Actionable dependency errors for the standalone diagnostic CLIs."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NoReturn

# Import names for the runtime dependencies declared in pyproject.toml.
_DEPENDENCY_MODULES = {
    "bashlex",
    "cryptography",
    "filelock",
    "markdown_it",
    "netaddr",
    "psutil",
    "pydantic",
    "yaml",
    "yarl",
}


def _format_command(arguments: list[str], *, powershell: bool) -> str:
    if powershell:
        # PowerShell single-quoted strings are literal; apostrophes are doubled.
        return "& " + " ".join("'" + arg.replace("'", "''") + "'" for arg in arguments)
    return shlex.join(arguments)


def _resolve_project_runner(profile_root: Path) -> list[str]:
    """Return a copyable runner prefix for invoking a CLI script in the project environment."""
    if shutil.which("uv") is not None:
        return ["uv", "run", "--project", str(profile_root), "python"]

    win32 = sys.platform == "win32"
    uv_name = "uv.exe" if win32 else "uv"
    uv_candidates = [Path.home() / ".local" / "bin" / uv_name]
    if not win32:
        uv_candidates.extend([Path("/root/.local/bin/uv"), Path("/usr/local/bin/uv")])
    for candidate in uv_candidates:
        if candidate.is_file():
            return [str(candidate), "run", "--project", str(profile_root), "python"]

    venv_python = profile_root / ".venv" / ("Scripts/python.exe" if win32 else "bin/python")
    if venv_python.is_file():
        return [str(venv_python)]

    return ["uv", "run", "--project", str(profile_root), "python"]


def _dependency_exit(profile_root: Path, headline: str) -> NoReturn:
    powershell = sys.platform == "win32"
    command = _format_command(
        [
            *_resolve_project_runner(profile_root),
            str(Path(sys.argv[0]).resolve()),
            *sys.argv[1:],
        ],
        powershell=powershell,
    )
    shell_hint = " in PowerShell" if powershell else ""
    raise SystemExit(
        f"{headline}\n"
        f"Current interpreter: {sys.executable}\n"
        f"Run{shell_hint} with the project environment instead:\n  {command}"
    )


@contextmanager
def project_imports(profile_root: Path) -> Iterator[None]:
    """Explain dependency failures without hiding internal project import errors."""
    try:
        yield
    except ImportError as exc:
        if not exc.name or exc.name.split(".")[0] not in _DEPENDENCY_MODULES:
            raise
        _dependency_exit(profile_root, f"Cannot import a Violin dependency: {exc}")


def ensure_venv(profile_root: Path) -> None:
    """Report the owning project's environment command when dependencies are absent."""
    try:
        import pydantic  # noqa: F401

        return
    except ImportError as exc:
        _dependency_exit(
            profile_root,
            f"Cannot import Violin runtime dependency {exc.name!r}.",
        )


def isolate_cli_pythonpath() -> None:
    """Remove inherited package directories explicitly labeled for another Python version."""
    inherited = os.environ.get("PYTHONPATH")
    if not inherited:
        return

    entries = inherited.split(os.pathsep)
    foreign = set()
    for entry in entries:
        path = Path(entry)
        if path.name.casefold() not in {"site-packages", "dist-packages"}:
            continue
        version = re.fullmatch(r"python(\d+)\.(\d+)", path.parent.name, re.IGNORECASE)
        if version and tuple(map(int, version.groups())) != sys.version_info[:2]:
            foreign.add(path.absolute())
    if not foreign:
        return

    sys.path[:] = [entry for entry in sys.path if Path(entry).absolute() not in foreign]
    kept = os.pathsep.join(entry for entry in entries if Path(entry).absolute() not in foreign)
    if kept:
        os.environ["PYTHONPATH"] = kept
    else:
        os.environ.pop("PYTHONPATH", None)


@contextmanager
def cli_imports() -> Iterator[None]:
    """Prepare the checkout and venv, retaining actionable import diagnostics."""
    profile_root = Path(__file__).resolve().parent.parent
    if str(profile_root) not in sys.path:
        sys.path.insert(0, str(profile_root))
    with project_imports(profile_root):
        ensure_venv(profile_root)
        yield
