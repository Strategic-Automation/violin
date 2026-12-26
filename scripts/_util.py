"""Shared stdlib-only helpers for the standalone Violin scripts.

Deliberately free of plugin imports: these scripts must run from a plain checkout
without ``plugins.violin_guard`` on the path. The forbidden-path policy below is
the canonical union of what the report exporter and the release packager each
enforced separately, so a path one script refuses the other refuses too.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path

_FORBIDDEN_DIR_PARTS = frozenset(
    {
        ".aws",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".ssh",
        ".venv",
        "__pycache__",
        "backups",
        "checkpoints",
        "engagements",
        "node_modules",
        "private",
        "profiles",
        "sandboxes",
        "tests",
    }
)
_FORBIDDEN_BASENAMES = frozenset(
    {
        ".ds_store",
        ".env",
        "thumbs.db",
        "auth.json",
        "auth.lock",
        "credentials",
        "credentials.json",
        "env",
        "gateway.pid",
        "gateway_state.json",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_rsa",
        "processes.json",
        "state.db",
        "state.db-shm",
        "state.db-wal",
    }
)
_FORBIDDEN_SUFFIXES = (
    ".golden.json",
    ".jks",
    ".keystore",
    ".key",
    ".p12",
    ".pem",
    ".pfx",
    ".pyc",
    ".pyo",
)


def forbidden_reason(rel: str) -> str | None:
    """Why ``rel`` must never be shared or shipped, or None. Fails closed on secret-ish paths."""
    parts = rel.replace("\\", "/").split("/")
    for part in parts:
        if part.casefold() in _FORBIDDEN_DIR_PARTS:
            return f"forbidden path segment '{part}'"
    base = parts[-1]
    folded = base.casefold()
    if folded in _FORBIDDEN_BASENAMES:
        return f"forbidden file '{base}'"
    if folded.startswith(".env"):
        return "forbidden environment file"
    if "golden" in folded:
        return "forbidden private golden file"
    if folded.endswith(_FORBIDDEN_SUFFIXES):
        return f"forbidden file type '{base}'"
    if folded.endswith(".lock") and base != "uv.lock":
        return "forbidden lock file"
    return None


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Return the lowercase hex SHA-256 digest of ``path`` streamed in chunks."""
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


_TRAVERSAL_RE = re.compile(r"(^|[\\/])\.\.([\\/]|$)")


def is_unsafe_archive_member(name: str) -> bool:
    """Return True if an archive member path is absolute, traverses, or uses unsafe chars."""
    if not name or name in {".", ".."}:
        return True
    if name != name.strip() or "\x00" in name or "\\" in name:
        return True
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return True
    return bool(_TRAVERSAL_RE.search(name))


def git_output(arguments: Sequence[str], *, cwd: Path | None = None) -> bytes | None:
    """Return git's raw stdout, or None when git is missing or the command fails.

    Bytes, never text: ``git archive`` emits a binary tar stream that text decoding
    would corrupt.
    """
    try:
        completed = subprocess.run(["git", *arguments], cwd=cwd, check=False, capture_output=True)
    except OSError:
        return None
    return completed.stdout if completed.returncode == 0 else None
