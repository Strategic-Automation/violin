"""Engagement path resolution and locked JSON storage."""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from filelock import FileLock

_STATE_DIR = "state"
_SESSION_FILE = "session.json"

CHILD_WRITE_TOOLS = frozenset(
    {
        "write_file",
        "patch",
        "edit_file",
        "str_replace",
        "multi_edit",
        "write",
    }
)
TASK_ID_RE = re.compile(r"PT-[\w-]+")


def repo_root() -> Path:
    """Return the Violin repository / plugin profile root."""
    return Path(__file__).resolve().parents[4]


class ConfinedPathError(ValueError):
    """Raised when a relative engagement path violates confinement rules.

    ``reason`` is one of ``"absolute"``, ``"escape"``, ``"symlink"``,
    ``"missing"``, ``"not_file"``, or ``"empty"`` so callers can map errors
    onto domain-specific messages without parsing prose.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _has_windows_drive_prefix(normalized_path: str) -> bool:
    return (
        len(normalized_path) >= 2
        and normalized_path[1] == ":"
        and normalized_path[0].isalpha()
        and (len(normalized_path) == 2 or normalized_path[2] == "/")
    )


def _has_ads(normalized_path: str) -> bool:
    """Return True if a normalized path carries an NTFS alternate data stream or drive-relative ':'."""
    if _has_windows_drive_prefix(normalized_path):
        return ":" in normalized_path[2:]
    return ":" in normalized_path


def has_disallowed_path_syntax(normalized_path: str) -> bool:
    """Reject UNC/device-namespace prefixes (``//``, ``//?/``, ``//./``), ADS, and drive-relative paths."""
    return normalized_path.startswith("//") or _has_ads(normalized_path)


def is_link_or_junction(path: Path) -> bool:
    """Return True if ``path`` is a symlink or a Windows junction/reparse point (incl. Py 3.11)."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and bool(is_junction()):
        return True
    if os.name == "nt":
        try:
            attrs = os.lstat(path).st_file_attributes
        except (FileNotFoundError, NotADirectoryError, AttributeError):
            return False
        except OSError:
            return True
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if reparse_flag and (attrs & reparse_flag):
            return True
    return False


def _is_cross_platform_absolute(raw_text: str) -> bool:
    normalized = raw_text.replace("\\", "/")
    return (
        Path(raw_text).is_absolute()
        or Path(normalized).is_absolute()
        or normalized.startswith("/")
        or (len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha())
    )


def resolve_confined_path(
    root: str | Path,
    raw_path: str | Path,
    *,
    subdir: str | None = None,
    reject_symlinks: bool = True,
    require_regular_file: bool = False,
    require_nonempty: bool = False,
) -> Path:
    """Resolve ``raw_path`` inside ``root`` (and optional ``subdir``) fail-closed.

    Rejects cross-platform absolute paths (leading ``/``/``\\`` or drive
    letters), disallowed path syntax (NTFS ADS, UNC/device prefixes), path
    traversal escapes, and symlinks/junctions on the target or any intermediate
    directory relative to ``root`` (never the process CWD).
    """
    raw_text = str(raw_path or "").strip()
    if not raw_text:
        raise ConfinedPathError("empty", "path must not be empty")
    normalized = raw_text.replace("\\", "/")
    if _is_cross_platform_absolute(raw_text):
        raise ConfinedPathError("absolute", f"path must be engagement-relative: {raw_text}")
    if has_disallowed_path_syntax(normalized):
        raise ConfinedPathError(
            "invalid", f"path uses disallowed syntax (ADS or UNC/device prefix): {raw_text}"
        )

    eng_root = Path(root).resolve()
    confined_root = (eng_root / subdir).resolve() if subdir else eng_root
    relative = Path(normalized)
    raw_target = eng_root / relative

    if reject_symlinks:
        current = raw_target
        while current != eng_root and current != current.parent:
            if is_link_or_junction(current):
                raise ConfinedPathError("symlink", f"path must not traverse symlinks: {raw_text}")
            current = current.parent

    resolved = raw_target.resolve()
    if not resolved.is_relative_to(eng_root) or not resolved.is_relative_to(confined_root):
        raise ConfinedPathError("escape", f"path escapes {confined_root}: {raw_text}")

    if require_regular_file:
        if not resolved.exists():
            raise ConfinedPathError("missing", f"path does not exist: {raw_text}")
        if not resolved.is_file():
            raise ConfinedPathError("not_file", f"path must be a regular file: {raw_text}")
        if require_nonempty and resolved.stat().st_size == 0:
            raise ConfinedPathError("empty", f"file must not be empty: {raw_text}")
    elif require_nonempty and resolved.is_file() and resolved.stat().st_size == 0:
        raise ConfinedPathError("empty", f"file must not be empty: {raw_text}")

    return resolved


def _eng_root() -> Path:
    """Return Violin's stable profile/repository root for relative paths."""
    override = os.environ.get("VIOLIN_ENG_ROOT", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    container_root = Path("/violin")
    if container_root.exists() and (container_root / "engagements").exists():
        return container_root.resolve()
    return repo_root()


def resolve_eng_dir(eng_dir: str | Path) -> Path:
    """Resolve an engagement directory path (absolute or relative to profile root)."""
    env_root = (
        Path(os.environ.get("ENG_DIR", "").strip()).expanduser().resolve()
        if os.environ.get("ENG_DIR", "").strip()
        else None
    )

    if not str(eng_dir).strip() or str(eng_dir).strip() == ".":
        if env_root is not None:
            return env_root
        cwd = Path.cwd().resolve()
        if (cwd / "scope" / "scope.yaml").exists() or (cwd / "hypotheses.md").exists():
            return cwd
        return _eng_root()

    path = Path(eng_dir).expanduser()
    if not path.is_absolute():
        profile_candidate = (_eng_root() / path).resolve()
        cwd_candidate = (Path.cwd() / path).resolve()
        if not profile_candidate.exists() and cwd_candidate.exists():
            return cwd_candidate
        resolved = profile_candidate
    else:
        resolved = path.resolve()

    return resolved


def require_existing_eng_dir(eng_dir: str | Path) -> Path:
    """Validate a non-blank engagement path and ensure its directory exists."""
    if not str(eng_dir or "").strip():
        raise ValueError("eng_dir is required")
    resolved = resolve_eng_dir(eng_dir)
    if not resolved.is_dir():
        raise ValueError(f"engagement directory does not exist: {resolved}")
    return resolved


def resolve_session_id(eng_dir: str | Path, session_id: str | None = None) -> str:
    """Return an explicit session id or the engagement's recorded session.

    Tool calls should not fail merely because the runtime omitted a value it
    already supplied to the lifecycle hook.  Older engagements are supported
    by inferring the id when they contain exactly one skill-load marker.
    """
    if session_id and session_id.strip():
        return session_id.strip()
    root = resolve_eng_dir(eng_dir)
    recorded = str(read_json(root / _STATE_DIR / _SESSION_FILE).get("session_id") or "").strip()
    if recorded:
        return recorded
    markers = (
        list((root / _STATE_DIR).glob(".skill-loaded-*")) if (root / _STATE_DIR).exists() else []
    )
    return markers[0].name.removeprefix(".skill-loaded-") if len(markers) == 1 else ""


def record_session_id(eng_dir: str | Path, session_id: str | None) -> None:
    if session_id and session_id.strip():
        path = _state_dir(eng_dir) / _SESSION_FILE
        with lock_file(path):
            atomic_json(path, {"session_id": session_id.strip()})


def ensure_dir(path: Path) -> Path:
    """Ensure directory exists fail-safe against symlinks and cross-platform FileExistsError [Errno 17]."""
    try:
        path.mkdir(parents=True, exist_ok=True)
    except FileExistsError:
        if not path.exists():
            raise
    return path


def _state_dir(eng_dir: str | Path) -> Path:
    state_path = resolve_eng_dir(eng_dir) / _STATE_DIR
    ensure_dir(state_path)
    return state_path


@contextmanager
def lock_file(path: Path):
    """Acquire an exclusive advisory lock on ``path`` for the duration of a ``with`` block."""
    lock_path = path.with_suffix(path.suffix + ".lock")
    ensure_dir(lock_path.parent)
    with FileLock(str(lock_path), timeout=20):
        yield


@contextmanager
def workflow_lock(eng_dir: str | Path):
    """Serialize multi-file workflow transitions for one engagement.

    Callers acquire this lock before any narrower JSON or receipt file lock.
    """
    lock_path = _state_dir(eng_dir) / "workflow.lock"
    with FileLock(str(lock_path), timeout=20):
        yield


def read_text_retry(path: Path) -> str:
    """Read UTF-8 text, retrying transient Windows PermissionError sharing violations."""
    try:
        return path.read_text(encoding="utf-8")
    except PermissionError:
        for attempt in range(3):
            time.sleep(0.02 * (attempt + 1))
            try:
                return path.read_text(encoding="utf-8")
            except PermissionError:
                pass
        raise


def read_json(path: Path) -> dict[str, Any]:
    """Read a JSON object document, returning an empty dict only when the file is missing.

    Raises OSError, json.JSONDecodeError, or ValueError on corrupt/non-object/locked
    reads when the file exists, preventing mutate_json from overwriting existing
    state with empty dictionaries.
    """
    if not path.exists():
        return {}
    # Corrupt JSON (JSONDecodeError) fails immediately instead of sleeping.
    data = json.loads(read_text_retry(path))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: expected JSON object")
    return data


def load_validated_json(path: Path, model_cls: type[Any], default_factory: Any) -> dict[str, Any]:
    """Load ``path`` validated against a Pydantic model, rejecting directories."""
    if path.is_dir():
        raise ValueError(f"{path.name} is a directory, expected a JSON file")
    raw = read_json(path)
    if not raw:
        return default_factory()
    return model_cls.model_validate(raw).model_dump()


def save_validated_json(path: Path, model_cls: type[Any], data: dict[str, Any]) -> None:
    """Validate ``data`` with ``model_cls`` and atomically persist it as JSON."""
    atomic_json(path, model_cls.model_validate(data).model_dump())


def next_prefixed_id(
    records: list[dict[str, Any]], pattern: Any, prefix: str, width: int = 3
) -> str:
    """Return the next sequential ``<prefix><zero-padded int>`` id across ``records``."""
    highest = 0
    for entry in records:
        match = pattern.fullmatch(str(entry.get("id") or "").strip())
        if match:
            highest = max(highest, int(match.group(1)))
    return f"{prefix}{highest + 1:0{width}d}"


def _atomic_write(path: Path, content: str) -> None:
    """Write text atomically by replacing a temporary swap file with retry on Windows."""
    ensure_dir(path.parent)
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    with tmp.open("w", encoding="utf-8", newline="") as temporary_file:
        temporary_file.write(content)
    try:
        for attempt in range(5):
            try:
                tmp.replace(path)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02 * (attempt + 1))
    finally:
        if tmp.exists():
            with contextlib.suppress(OSError):
                tmp.unlink()


def atomic_json(path: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically by replacing a temporary swap file."""
    _atomic_write(path, json.dumps(data, indent=2, sort_keys=True))


def atomic_text(path: Path, content: str) -> None:
    """Write one UTF-8 text document with an atomic replace."""
    _atomic_write(path, content)


def mutate_json(path: Path, mutation) -> Any:
    """Apply ``mutation`` to one state document under a single file lock."""
    with lock_file(path):
        data = read_json(path)
        result = mutation(data)
        atomic_json(path, data)
        return result
