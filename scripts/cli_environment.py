"""Actionable dependency errors for the standalone diagnostic CLIs."""

from __future__ import annotations

import os
import shlex
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NoReturn

# Import names for the runtime dependencies declared in pyproject.toml.
_DEPENDENCY_MODULES = {
    "bashlex",
    "cryptography",
    "duckduckgo_search",
    "filelock",
    "markdown_it",
    "netaddr",
    "psutil",
    "pydantic",
    "tirith",
    "yaml",
    "yarl",
}


def _format_command(arguments: list[str], *, powershell: bool) -> str:
    if powershell:
        # PowerShell single-quoted strings are literal; apostrophes are doubled.
        return "& " + " ".join("'" + arg.replace("'", "''") + "'" for arg in arguments)
    return shlex.join(arguments)


def _dependency_exit(profile_root: Path, headline: str) -> NoReturn:
    powershell = sys.platform == "win32"
    command = _format_command(
        [
            "uv",
            "run",
            "--project",
            str(profile_root),
            "python",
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


def _interpreter_package_directories() -> set[Path]:
    """Return the running interpreter's own site-packages/dist-packages paths."""
    directories: set[Path] = set()
    try:
        import site

        for value in getattr(site, "getsitepackages", lambda: [])():
            directories.add(Path(value).resolve())
        user_site = getattr(site, "getusersitepackages", lambda: "")()
        if user_site:
            directories.add(Path(user_site).resolve())
    except (ImportError, AttributeError):  # pragma: no cover - site may be disabled
        pass
    except OSError:  # pragma: no cover - unresolvable base paths
        pass
    try:
        import sysconfig

        for key in ("purelib", "platlib"):
            value = sysconfig.get_paths().get(key)
            if value:
                directories.add(Path(value).resolve())
    except (ImportError, KeyError, OSError):  # pragma: no cover - unusual builds
        pass
    return directories


def _is_foreign_package_directory(entry: str, own: set[Path]) -> bool:
    """Report whether a path entry belongs to another interpreter's packages."""
    if not entry:
        return False
    path = Path(entry)
    if path.name not in {"site-packages", "dist-packages"}:
        return False
    try:
        return path.resolve() not in own
    except OSError:  # pragma: no cover - unresolvable entries are kept in place
        return False


def sanitize_foreign_paths() -> None:
    """Drop foreign-ABI site-packages from sys.path and PYTHONPATH.

    A Hermes agent terminal exports ``PYTHONPATH`` pointing at Hermes's own
    managed environment. Python prepends ``PYTHONPATH`` ahead of the active
    virtualenv, so Violin's interpreter could import another interpreter's
    compiled extensions (for example ``pydantic_core`` built for cpython-314)
    and fail. Strip the foreign entries here, before importing runtime
    dependencies and before spawning child Python, pytest, or ruff processes
    that inherit the process environment.
    """
    own = _interpreter_package_directories()
    sys.path[:] = [entry for entry in sys.path if not _is_foreign_package_directory(entry, own)]

    inherited = os.environ.get("PYTHONPATH")
    if not inherited:
        return
    os.environ["PYTHONPATH"] = os.pathsep.join(
        entry
        for entry in inherited.split(os.pathsep)
        if not _is_foreign_package_directory(entry, own)
    )


@contextmanager
def cli_imports() -> Iterator[None]:
    """Prepare the checkout and venv, retaining actionable import diagnostics."""
    profile_root = Path(__file__).resolve().parent.parent
    if str(profile_root) not in sys.path:
        sys.path.insert(0, str(profile_root))
    sanitize_foreign_paths()
    with project_imports(profile_root):
        ensure_venv(profile_root)
        yield
