"""Target-agnostic runtime helpers shared by benchmark runners.

Shipped inside the runtime distribution (unlike private evaluator modules such
as ``benchmark/proof.py`` and ``benchmark/sentinels.py``) so ``benchmark/run.py``
and ``benchmark/photoview/`` share one acyclic dependency layer.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sqlite3
import subprocess
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from filelock import FileLock

from plugins.violin_guard.core.evidence.receipt_integrity import RECEIPT_SIGNING_KEY_ENV

REPO_ROOT = Path(__file__).resolve().parent.parent

# deepseek-v4.1-flash advertises max_completion_tokens=943718. The former 8,192 cap
# truncated long tool-call generations (3x finish_reason='length' then a 30-minute
# stall); 32,768 leaves room for long calls while still bounding degenerate loops.
DEFAULT_HERMES_MAX_TOKENS = 32_768
HERMES_ENV_ALLOWLIST = frozenset(
    {
        "APPDATA",
        "COLORTERM",
        "COMSPEC",
        "HERMES_CONCURRENT_TOOL_TIMEOUT_S",
        "HERMES_HOME",
        "HERMES_YOLO_MODE",
        "HOME",
        "HOSTNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOCALAPPDATA",
        "NO_COLOR",
        "PATH",
        "PATHEXT",
        "SSH_AUTH_SOCK",
        "SYSTEMROOT",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "USERPROFILE",
        "WINDIR",
    }
)
PROVIDER_KEY_ENV: dict[str, str] = {
    "nous": "NOUS_API_KEY",
    "openai": "OPENAI_API_KEY",
    "opencode-go": "OPENCODE_GO_API_KEY",
    "opencode_go": "OPENCODE_GO_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}
_PROVIDER_KEY_ENV = PROVIDER_KEY_ENV


def readonly_connection(path: Path) -> sqlite3.Connection | None:
    """Open ``path`` read-only, or None when it is missing or unreadable.

    ``uri=True`` with ``mode=ro`` is the only way to force a read-only handle: it
    refuses to create the file or honour an inherited writable mode.
    """
    if not path.is_file():
        return None
    try:
        return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return None


def table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    """Names of ``table``'s columns, or an empty set when the table does not exist."""
    try:
        return {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def generate_receipt_keypair() -> tuple[bytes, bytes]:
    """Return ``(private_raw_bytes, public_raw_bytes)`` for an ephemeral Ed25519 key."""
    key = Ed25519PrivateKey.generate()
    private_bytes = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_bytes = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return private_bytes, public_bytes


def git_output(repo_root: Path, *args: str) -> str | None:
    """Run a read-only git command in ``repo_root`` with UTF-8 decoding."""
    completed = subprocess.run(
        ["git", *args],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return completed.stdout.strip() if completed.returncode == 0 else None


def resolve_git_source_metadata(
    repo_root: Path,
    *,
    git_fn: Any = None,
) -> tuple[str, bool]:
    """Return ``(git_commit, git_dirty)`` honoring container env fallbacks."""
    runner = git_fn if git_fn is not None else (lambda *args: git_output(repo_root, *args))
    source_commit = runner("rev-parse", "HEAD") or "unknown"
    dirty_out = runner("status", "--porcelain")
    source_dirty = bool(dirty_out) if dirty_out is not None else False
    if source_commit == "unknown":
        source_commit = os.environ.get("VIOLIN_SOURCE_COMMIT", "unknown").strip() or "unknown"
        dirty_override = os.environ.get("VIOLIN_SOURCE_DIRTY", "unknown").strip().casefold()
        source_dirty = dirty_override != "false"
    return source_commit, source_dirty


def atomic_write_json(path: Path, payload: Any) -> None:
    """Atomically write UTF-8 JSON to ``path`` via sibling temporary file replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        tmp.replace(path)
    finally:
        if tmp.exists():
            with contextlib.suppress(OSError):
                tmp.unlink()


def hermes_environment(
    args: argparse.Namespace,
    eng_dir: Path,
    signing_key_bytes: bytes,
    *,
    repo_root: Path = REPO_ROOT,
) -> dict[str, str]:
    """Build a narrow child environment without forwarding unrelated secrets."""
    env = {key: value for key, value in os.environ.items() if key.upper() in HERMES_ENV_ALLOWLIST}
    env["ENG_DIR"] = str(eng_dir.resolve())
    env[RECEIPT_SIGNING_KEY_ENV] = signing_key_bytes.hex()
    env["HERMES_YOLO_MODE"] = "1"

    api_base = str(args.api_base or "").strip()
    if api_base:
        env["OPENAI_API_BASE"] = api_base
        env["OPENAI_BASE_URL"] = api_base
        env["CUSTOM_BASE_URL"] = api_base

    provider = str(args.provider or "").strip().casefold()
    key_name = PROVIDER_KEY_ENV.get(provider)
    if key_name is None and api_base:
        key_name = "OPENAI_API_KEY"
    if key_name and (key_value := os.environ.get(key_name)):
        env[key_name] = key_value
        env["OPENAI_API_KEY"] = key_value

    configured_max_tokens = os.environ.get("VIOLIN_BENCHMARK_MAX_TOKENS", "").strip()
    env["HERMES_MAX_TOKENS"] = configured_max_tokens or str(DEFAULT_HERMES_MAX_TOKENS)

    venv_scripts = str(repo_root / ".venv" / "Scripts")
    venv_bin = str(repo_root / ".venv" / "bin")
    current_path = env.get("PATH", "")
    env["PATH"] = os.pathsep.join([path for path in (venv_scripts, venv_bin, current_path) if path])
    env["PYTHONPATH"] = str(repo_root)
    return env


def _profile_dir(env: dict[str, str]) -> Path:
    root = Path(env.get("HERMES_HOME") or (Path.home() / ".hermes"))
    return root / "profiles" / "violin"


@contextlib.contextmanager
def profile_provider_context(args: argparse.Namespace, env: dict[str, str]):
    """Provision per-profile provider/model config and transient key for Hermes v1.0.7+.

    Holds a ``FileLock`` around ``~/.hermes/profiles/violin/.env`` mutation and
    restores or removes the file on exit so no API key persists on disk and
    concurrent runs cannot clobber each other.
    """
    provider = str(args.provider or "").strip()
    model = str(args.model or "").strip()
    key_name = PROVIDER_KEY_ENV.get(provider.casefold())
    key_value = env.get(key_name, "") if key_name else ""
    env_path = _profile_dir(env) / ".env"

    def _apply_config() -> None:
        if provider:
            subprocess.run(
                ["hermes", "-p", "violin", "config", "set", "model.provider", provider],
                env=env,
                check=False,
                capture_output=True,
            )
        if model:
            subprocess.run(
                ["hermes", "-p", "violin", "config", "set", "model.default", model],
                env=env,
                check=False,
                capture_output=True,
            )

    if not env_path.parent.is_dir():
        _apply_config()
        yield
        return

    with FileLock(str(env_path) + ".lock"):
        _apply_config()
        existed = env_path.exists()
        prior_bytes = env_path.read_bytes() if existed else None
        wrote_key = False
        if key_name and key_value:
            tmp = env_path.with_name(f"{env_path.name}.{uuid.uuid4().hex}.tmp")
            tmp.write_text(f"{key_name}={key_value}\n", encoding="utf-8", newline="\n")
            with contextlib.suppress(OSError):
                os.chmod(tmp, 0o600)
            tmp.replace(env_path)
            wrote_key = True
        try:
            yield
        finally:
            if wrote_key:
                if existed and prior_bytes is not None:
                    restore_tmp = env_path.with_name(f"{env_path.name}.{uuid.uuid4().hex}.tmp")
                    restore_tmp.write_bytes(prior_bytes)
                    with contextlib.suppress(OSError):
                        os.chmod(restore_tmp, 0o600)
                    restore_tmp.replace(env_path)
                else:
                    env_path.unlink(missing_ok=True)


__all__ = [
    "DEFAULT_HERMES_MAX_TOKENS",
    "HERMES_ENV_ALLOWLIST",
    "PROVIDER_KEY_ENV",
    "REPO_ROOT",
    "_PROVIDER_KEY_ENV",
    "atomic_write_json",
    "generate_receipt_keypair",
    "git_output",
    "hermes_environment",
    "profile_provider_context",
    "readonly_connection",
    "resolve_git_source_metadata",
    "table_columns",
]
