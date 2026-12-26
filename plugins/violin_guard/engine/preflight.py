"""Bounded read-only preflight diagnostics and shared TTL/Docker inspection helpers."""

from __future__ import annotations

import copy
import ctypes
import importlib.metadata
import importlib.util
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PREFLIGHT_CACHE_TTL: float = 30.0
PROBE_TIMEOUT_SECONDS: int = 2

CORE_TOOLS: tuple[str, ...] = (
    "uv",
    "nmap",
    "ffuf",
    "nuclei",
    "httpx",
    "sqlmap",
    "curl",
    "python3",
)

_TOOL_VERSION_FLAGS: dict[str, tuple[str, ...]] = {
    "uv": ("--version",),
    "nmap": ("--version",),
    "ffuf": ("-V",),
    "nuclei": ("-version",),
    "httpx": ("-version",),
    "sqlmap": ("--version",),
    "curl": ("--version",),
    "python3": ("--version",),
}

KEY_PYTHON_PACKAGES: tuple[tuple[str, str], ...] = (
    ("pydantic", "pydantic"),
    ("yaml", "PyYAML"),
    ("cryptography", "cryptography"),
    ("bashlex", "bashlex"),
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class _TTLCache:
    """Thread-safe monotonic TTL cache with optional weakref-key pruning."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[Any, tuple[float, Any]] = {}

    def _prune_locked(self, now: float, ttl: float) -> None:
        stale = [
            key
            for key, (stamp, _) in self._entries.items()
            if (now - stamp) >= ttl
            or (
                isinstance(key, tuple)
                and key
                and isinstance(key[0], weakref.ReferenceType)
                and key[0]() is None
            )
        ]
        for key in stale:
            self._entries.pop(key, None)

    def get(self, key: Any, *, now: float, ttl: float) -> tuple[bool, Any]:
        with self._lock:
            self._prune_locked(now, ttl)
            entry = self._entries.get(key)
            if entry is not None and (now - entry[0]) < ttl:
                return True, entry[1]
            return False, None

    def set(self, key: Any, value: Any, *, now: float, ttl: float) -> None:
        with self._lock:
            self._prune_locked(now, ttl)
            self._entries[key] = (now, value)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _run_docker_inspect(
    docker_exe: str,
    container: str,
    *,
    include_mounts: bool,
    timeout: int,
    run_command: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Run one bounded ``docker inspect`` call and return normalized fields."""
    fmt = (
        "{{.State.Running}}|{{json .Mounts}}"
        if include_mounts
        else "{{.State.Running}}|{{.State.Status}}"
    )
    try:
        proc = run_command(
            [docker_exe, "inspect", "--format", fmt, container],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "running": False,
            "status_text": "",
            "raw_tail": "",
            "timed_out": True,
            "error": f"Docker container {container!r} probe timed out",
        }
    except OSError as exc:
        return {
            "ok": False,
            "running": False,
            "status_text": "",
            "raw_tail": "",
            "timed_out": False,
            "error": str(exc)[:200],
        }

    if proc.returncode != 0:
        detail = (
            proc.stderr or proc.stdout or f"Docker container {container!r} is unavailable"
        ).strip()
        return {
            "ok": False,
            "running": False,
            "status_text": "",
            "raw_tail": "",
            "timed_out": False,
            "error": detail[:200],
        }

    running_raw, _, tail = proc.stdout.strip().partition("|")
    is_running = running_raw.strip().lower() == "true"
    tail_clean = tail.strip()
    return {
        "ok": True,
        "running": is_running,
        "status_text": tail_clean or "unknown",
        "raw_tail": tail_clean,
        "timed_out": False,
        "error": "",
    }


def _read_only_env() -> Mapping[str, str]:
    return os.environ


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _default_geteuid() -> int | None:
    getter = getattr(os, "geteuid", None)
    return getter() if callable(getter) else None


def _default_windows_is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _default_dist_version(dist_name: str) -> str | None:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _default_read_head(path: Path, size: int = 256) -> bytes:
    with path.open("rb") as handle:
        return handle.read(size)


def _native_kali_or_parrot(os_release: Path = Path("/etc/os-release")) -> bool:
    if platform.system().lower() != "linux" or not os_release.is_file():
        return False
    text = os_release.read_text(encoding="utf-8", errors="replace").lower()
    return "id=kali" in text or "id=parrot" in text or "kali linux" in text or "parrot os" in text


@dataclass(frozen=True)
class PreflightProbes:
    """Injectable probe callables for bounded, read-only preflight diagnostics."""

    platform_system: Callable[[], str] = platform.system
    geteuid: Callable[[], int | None] = _default_geteuid
    is_admin: Callable[[], bool] | None = None
    run_command: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run
    which: Callable[[str], str | None] | None = None
    env: Callable[[], Mapping[str, str]] = _read_only_env
    home: Callable[[], Path] = Path.home
    repo_root: Callable[[], Path] = _default_repo_root
    sys_executable: Callable[[], str] = lambda: sys.executable
    sys_prefix: Callable[[], str] = lambda: sys.prefix
    sys_base_prefix: Callable[[], str] = lambda: sys.base_prefix
    find_spec: Callable[[str], Any] = importlib.util.find_spec
    dist_version: Callable[[str], str | None] = _default_dist_version
    native_probe: Callable[[], bool] = lambda: _native_kali_or_parrot()
    docker_probe: Callable[[str], dict[str, Any]] | None = None
    path_exists: Callable[[Path], bool] = Path.exists
    is_file: Callable[[Path], bool] = Path.is_file
    is_executable: Callable[[Path], bool] = lambda path: os.access(path, os.X_OK)
    read_head: Callable[[Path, int], bytes] = _default_read_head
    wordlist_candidates: Mapping[str, Sequence[str | Path]] | None = None
    monotonic: Callable[[], float] = time.monotonic


_PREFLIGHT_CACHE = _TTLCache()
_DEFAULT_PROBES = PreflightProbes()
_VALID_PROBE_FIELDS = frozenset(field.name for field in fields(PreflightProbes))


def _coerce_probes(probes: PreflightProbes | Mapping[str, Any] | None) -> PreflightProbes:
    if probes is None:
        return _DEFAULT_PROBES
    if isinstance(probes, PreflightProbes):
        return probes
    if isinstance(probes, Mapping):
        unknown = sorted(set(probes) - _VALID_PROBE_FIELDS)
        if unknown:
            raise ValueError(f"unknown preflight probe(s): {', '.join(unknown)}")
        return PreflightProbes(**dict(probes))
    raise TypeError("probes must be PreflightProbes, Mapping, or None")


def _resolve_which_fn(
    probe_set: PreflightProbes, env: Mapping[str, str]
) -> Callable[[str], str | None]:
    if probe_set.which is not None:
        return probe_set.which
    if probe_set.env is _read_only_env:
        return shutil.which
    path_value = env.get("PATH", "")
    return lambda command: shutil.which(command, path=path_value)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _probe_privilege(
    probe_set: PreflightProbes, host_platform: str, which: Callable[[str], str | None]
) -> dict[str, Any]:
    is_posix = host_platform.lower() != "windows"
    if not is_posix:
        is_admin = bool(
            probe_set.is_admin() if callable(probe_set.is_admin) else _default_windows_is_admin()
        )
        return {
            "platform": host_platform.lower(),
            "effective_uid": None,
            "is_root_or_admin": is_admin,
            "sudo": {
                "supported": False,
                "available": False,
                "executable": None,
                "passwordless": False,
                "status": "not_applicable",
                "timed_out": False,
                "detail": "sudo check skipped on non-POSIX platform",
            },
        }

    uid = probe_set.geteuid()
    is_root = uid == 0
    sudo_exe = which("sudo")
    if not sudo_exe:
        sudo_info = {
            "supported": True,
            "available": False,
            "executable": None,
            "passwordless": False,
            "status": "unavailable",
            "timed_out": False,
            "detail": "sudo executable not found",
        }
    else:
        try:
            proc = probe_set.run_command(
                [sudo_exe, "-n", "true"],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=PROBE_TIMEOUT_SECONDS,
                check=False,
            )
            if proc.returncode == 0:
                sudo_info = {
                    "supported": True,
                    "available": True,
                    "executable": sudo_exe,
                    "passwordless": True,
                    "status": "passwordless",
                    "timed_out": False,
                    "detail": "non-interactive sudo succeeded",
                }
            else:
                detail = (
                    proc.stderr or proc.stdout or "sudo requires a password or is not permitted"
                ).strip()
                sudo_info = {
                    "supported": True,
                    "available": True,
                    "executable": sudo_exe,
                    "passwordless": False,
                    "status": "password_required",
                    "timed_out": False,
                    "detail": detail[:200],
                }
        except subprocess.TimeoutExpired:
            sudo_info = {
                "supported": True,
                "available": True,
                "executable": sudo_exe,
                "passwordless": False,
                "status": "timeout",
                "timed_out": True,
                "detail": f"sudo -n true timed out after {PROBE_TIMEOUT_SECONDS}s",
            }
        except OSError as exc:
            sudo_info = {
                "supported": True,
                "available": True,
                "executable": sudo_exe,
                "passwordless": False,
                "status": "error",
                "timed_out": False,
                "detail": str(exc)[:200],
            }

    return {
        "platform": host_platform.lower(),
        "effective_uid": uid,
        "is_root_or_admin": is_root,
        "sudo": sudo_info,
    }


def _tool_search_dirs(
    probe_set: PreflightProbes,
    env: Mapping[str, str],
    home: Path,
    repo_root: Path,
    sys_exe: str,
) -> list[tuple[Path, str]]:
    dirs: list[tuple[Path, str]] = []
    for entry in env.get("PATH", "").split(os.pathsep):
        cleaned = entry.strip()
        if cleaned:
            dirs.append((Path(cleaned), "path"))

    dirs.append((home / ".local" / "bin", "local_bin"))

    pipx_bin = env.get("PIPX_BIN_DIR", "").strip()
    if pipx_bin:
        dirs.append((Path(pipx_bin), "pipx"))
    for pipx_base in (
        home / ".local" / "pipx" / "venvs",
        home / ".local" / "share" / "pipx" / "venvs",
        home / "pipx" / "venvs",
    ):
        if probe_set.path_exists(pipx_base) and pipx_base.is_dir():
            for child in sorted(pipx_base.iterdir(), key=lambda p: p.name):
                if child.is_dir():
                    dirs.append((child / "bin", "pipx"))
                    dirs.append((child / "Scripts", "pipx"))

    if sys_exe:
        dirs.append((Path(sys_exe).parent, "active_venv"))
    venv_env = env.get("VIRTUAL_ENV", "").strip()
    if venv_env:
        dirs.append((Path(venv_env) / "bin", "venv"))
        dirs.append((Path(venv_env) / "Scripts", "venv"))
    dirs.append((repo_root / ".venv" / "bin", "project_venv"))
    dirs.append((repo_root / ".venv" / "Scripts", "project_venv"))
    return dirs


def _inspect_shebang(
    probe_set: PreflightProbes, executable_path: Path
) -> tuple[str | None, str | None]:
    try:
        head = probe_set.read_head(executable_path, 256)
    except OSError:
        return None, None
    if not head.startswith(b"#!"):
        return None, None
    first_line = head.splitlines()[0].decode("utf-8", errors="replace")
    shebang = first_line[2:].strip()
    if not shebang:
        return None, None
    parts = shebang.split()
    interpreter = parts[1] if len(parts) >= 2 and Path(parts[0]).name == "env" else parts[0]
    return shebang, interpreter


def _inspect_tool_version(
    probe_set: PreflightProbes,
    tool: str,
    executable: str,
) -> dict[str, Any]:
    flags = _TOOL_VERSION_FLAGS.get(tool, ("--version",))
    try:
        proc = probe_set.run_command(
            [executable, *flags],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "version": None,
            "version_timed_out": True,
            "version_error": f"version probe timed out after {PROBE_TIMEOUT_SECONDS}s",
        }
    except OSError as exc:
        return {
            "version": None,
            "version_timed_out": False,
            "version_error": str(exc)[:160],
        }

    combined = _ANSI_RE.sub("", (proc.stdout or "") + "\n" + (proc.stderr or ""))
    lines = [line.strip() for line in combined.splitlines() if line.strip()]
    if proc.returncode == 0 and lines:
        return {"version": lines[0][:160], "version_timed_out": False, "version_error": None}
    error_detail = lines[0][:160] if lines else f"exit code {proc.returncode}"
    return {"version": None, "version_timed_out": False, "version_error": error_detail}


def _record_tool_candidate(
    candidates: list[dict[str, str]],
    seen_keys: set[tuple[str, str]],
    cand_path: Path,
    source_label: str,
    *,
    is_windows: bool,
) -> None:
    key = (
        os.path.normcase(str(cand_path.parent.resolve())),
        cand_path.name.lower() if is_windows else cand_path.name,
    )
    if key in seen_keys:
        return
    seen_keys.add(key)
    candidates.append({"path": str(cand_path), "source": source_label})


def _probe_tools_and_paths(
    probe_set: PreflightProbes,
    host_platform: str,
    env: Mapping[str, str],
    home: Path,
    repo_root: Path,
    sys_exe: str,
    which: Callable[[str], str | None],
) -> tuple[dict[str, Any], dict[str, Any]]:
    is_windows = host_platform.lower() == "windows"
    search_dirs = _tool_search_dirs(probe_set, env, home, repo_root, sys_exe)
    tools: dict[str, Any] = {}

    for tool in CORE_TOOLS:
        active_path = which(tool)
        names = (f"{tool}.exe", f"{tool}.cmd", f"{tool}.bat", tool) if is_windows else (tool,)
        candidates: list[dict[str, str]] = []
        seen_keys: set[tuple[str, str]] = set()

        if active_path:
            _record_tool_candidate(
                candidates, seen_keys, Path(active_path), "which", is_windows=is_windows
            )

        for directory, source_label in search_dirs:
            for name in names:
                cand = directory / name
                if probe_set.is_file(cand) and (is_windows or probe_set.is_executable(cand)):
                    _record_tool_candidate(
                        candidates, seen_keys, cand, source_label, is_windows=is_windows
                    )

        shebang = None
        interpreter = None
        version_info = {"version": None, "version_timed_out": False, "version_error": None}
        if active_path:
            shebang, interpreter = _inspect_shebang(probe_set, Path(active_path))
            version_info = _inspect_tool_version(probe_set, tool, active_path)

        conflict = len(candidates) > 1
        not_on_path = active_path is None and len(candidates) > 0
        conflict_reason = (
            f"multiple installs found ({len(candidates)} locations); active={active_path}"
            if conflict and active_path
            else f"multiple unlinked installs found ({len(candidates)} locations)"
            if conflict
            else f"found outside PATH at {candidates[0]['path']}"
            if not_on_path
            else None
        )

        tools[tool] = {
            "available": active_path is not None,
            "path": active_path,
            "candidates": candidates,
            "conflict": conflict,
            "not_on_path": not_on_path,
            "conflict_reason": conflict_reason,
            "shebang": shebang,
            "interpreter": interpreter,
            **version_info,
        }

    venv_python_candidates = (
        repo_root / ".venv" / "Scripts" / "python.exe",
        repo_root / ".venv" / "bin" / "python",
        repo_root / ".venv" / "bin" / "python3",
    )
    project_venv_python = next(
        (str(cand) for cand in venv_python_candidates if probe_set.is_file(cand)),
        None,
    )
    cli_env_helper = repo_root / "scripts" / "cli_environment.py"
    uv_available = bool(tools["uv"]["available"])
    uv_fallback = {
        "uv_missing": not uv_available,
        "project_venv_python": project_venv_python,
        "project_venv_available": project_venv_python is not None,
        "cli_environment_helper": str(cli_env_helper),
        "cli_environment_helper_exists": probe_set.is_file(cli_env_helper),
        "recommended_python": project_venv_python or sys_exe,
        "recommended_command": (
            f"uv run --project {repo_root} python scripts/violin_guard.py"
            if uv_available
            else (
                f"{project_venv_python} scripts/violin_guard.py"
                if project_venv_python
                else f"{sys_exe} scripts/violin_guard.py"
            )
        ),
        "remediation": (
            None
            if uv_available
            else (
                f"uv is not on PATH; use project .venv Python directly ({project_venv_python}) "
                "or see scripts/cli_environment.py."
                if project_venv_python
                else f"uv is not on PATH and project .venv Python was not found under {repo_root / '.venv'}; "
                f"use {sys_exe} or install uv / create .venv (see scripts/cli_environment.py)."
            )
        ),
    }
    return tools, uv_fallback


def _probe_python_provenance(
    probe_set: PreflightProbes,
    sys_exe: str,
    sys_prefix: str,
    sys_base_prefix: str,
) -> dict[str, Any]:
    in_virtualenv = Path(sys_prefix).resolve() != Path(sys_base_prefix).resolve()
    packages: dict[str, Any] = {}
    shadowed_packages: list[str] = []
    missing_packages: list[str] = []

    for mod_name, dist_name in KEY_PYTHON_PACKAGES:
        spec = probe_set.find_spec(mod_name)
        version = probe_set.dist_version(dist_name)
        if spec is None:
            missing_packages.append(mod_name)
            packages[mod_name] = {
                "distribution": dist_name,
                "installed": False,
                "version": version,
                "origin": None,
                "in_active_env": False,
                "shadowed": False,
                "shadow_reason": None,
            }
            continue

        origin = getattr(spec, "origin", None)
        if not origin or origin == "namespace":
            locs = list(getattr(spec, "submodule_search_locations", None) or [])
            origin = str(locs[0]) if locs else origin

        is_fs_origin = bool(origin and origin not in {"built-in", "frozen", "namespace"})
        in_active_env = _is_within(Path(origin), Path(sys_prefix)) if is_fs_origin else True

        shadowed = False
        shadow_reason = None
        if is_fs_origin and not in_active_env:
            shadowed = True
            shadow_reason = f"import origin {origin!r} is outside active environment {sys_prefix!r}"
        elif version is None:
            shadowed = True
            shadow_reason = f"module {mod_name!r} resolved at {origin!r} without distribution metadata for {dist_name!r}"

        if shadowed:
            shadowed_packages.append(mod_name)

        packages[mod_name] = {
            "distribution": dist_name,
            "installed": True,
            "version": version,
            "origin": origin,
            "in_active_env": in_active_env,
            "shadowed": shadowed,
            "shadow_reason": shadow_reason,
        }

    return {
        "executable": sys_exe,
        "version": platform.python_version(),
        "prefix": sys_prefix,
        "base_prefix": sys_base_prefix,
        "in_virtualenv": in_virtualenv,
        "packages": packages,
        "shadowed_packages": shadowed_packages,
        "missing_packages": missing_packages,
    }


def _select_existing_candidate(
    probe_set: PreflightProbes,
    candidates: Sequence[Path],
) -> tuple[str | None, list[str]]:
    candidate_strs = [str(item) for item in candidates]
    for candidate in candidates:
        if probe_set.path_exists(candidate):
            return str(candidate), candidate_strs
    return None, candidate_strs


def _probe_wordlists(
    probe_set: PreflightProbes,
    env: Mapping[str, str],
    home: Path,
) -> dict[str, Any]:
    seclists_env = env.get("SECLISTS", "").strip()
    overrides = probe_set.wordlist_candidates or {}

    def _candidates(key: str, defaults: list[Path]) -> list[Path]:
        if key in overrides:
            return [Path(item) for item in overrides[key]]
        return defaults

    web_defaults: list[Path] = []
    if seclists_env:
        web_defaults.append(Path(seclists_env) / "Discovery" / "Web-Content" / "common.txt")
    web_defaults.extend(
        [
            home / "SecLists" / "Discovery" / "Web-Content" / "common.txt",
            Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
            Path("/usr/share/wordlists/dirb/common.txt"),
            Path("/usr/share/wordlists/common.txt"),
        ]
    )

    seclist_defaults: list[Path] = []
    if seclists_env:
        seclist_defaults.append(Path(seclists_env))
    seclist_defaults.extend([home / "SecLists", Path("/usr/share/seclists")])

    dirb_defaults = [
        Path("/usr/share/wordlists/dirb/common.txt"),
        Path("/usr/share/wordlists/dirb"),
    ]
    wordlists_defaults = [
        Path("/usr/share/wordlists/rockyou.txt"),
        Path("/usr/share/wordlists/rockyou.txt.gz"),
        Path("/usr/share/wordlists"),
    ]

    selected_web, checked_web = _select_existing_candidate(
        probe_set, _candidates("web_content", web_defaults)
    )
    selected_seclists, checked_seclists = _select_existing_candidate(
        probe_set, _candidates("seclists", seclist_defaults)
    )
    selected_dirb, checked_dirb = _select_existing_candidate(
        probe_set, _candidates("dirb", dirb_defaults)
    )
    selected_wordlists, checked_wordlists = _select_existing_candidate(
        probe_set, _candidates("wordlists", wordlists_defaults)
    )

    return {
        "selected": selected_web,
        "candidates": checked_web,
        "remediation": (
            None
            if selected_web
            else (
                "No documented web wordlist found. Install on Debian/Kali "
                "(`sudo apt install -y seclists dirb wordlists`) or clone SecLists "
                "(`git clone https://github.com/danielmiessler/SecLists.git ~/SecLists && "
                "export SECLISTS=~/SecLists`), or build a target-derived wordlist."
            )
        ),
        "collections": {
            "seclists": {
                "selected": selected_seclists,
                "candidates": checked_seclists,
                "remediation": (
                    None
                    if selected_seclists
                    else (
                        "Install `seclists` (`sudo apt install -y seclists`) or clone "
                        "`https://github.com/danielmiessler/SecLists.git ~/SecLists` and `export SECLISTS=~/SecLists`."
                    )
                ),
            },
            "dirb": {
                "selected": selected_dirb,
                "candidates": checked_dirb,
                "remediation": (
                    None
                    if selected_dirb
                    else "Install `dirb` (`sudo apt install -y dirb`) for `/usr/share/wordlists/dirb/`."
                ),
            },
            "wordlists": {
                "selected": selected_wordlists,
                "candidates": checked_wordlists,
                "compressed": bool(selected_wordlists and selected_wordlists.endswith(".gz")),
                "remediation": (
                    None
                    if selected_wordlists
                    else (
                        "Install `wordlists` (`sudo apt install -y wordlists`) and "
                        "`gunzip /usr/share/wordlists/rockyou.txt.gz` if needed."
                    )
                ),
            },
        },
    }


def _probe_docker_readiness(
    container: str,
    *,
    which: Callable[[str], str | None],
    run_command: Callable[..., subprocess.CompletedProcess[str]],
) -> dict[str, Any]:
    docker_exe = which("docker")
    if not docker_exe:
        return {
            "executable": None,
            "executable_available": False,
            "container": container,
            "container_running": False,
            "ready": False,
            "timed_out": False,
            "detail": "docker executable not found",
        }
    info = _run_docker_inspect(
        docker_exe,
        container,
        include_mounts=False,
        timeout=PROBE_TIMEOUT_SECONDS,
        run_command=run_command,
    )
    if not info["ok"]:
        return {
            "executable": docker_exe,
            "executable_available": True,
            "container": container,
            "container_running": False,
            "ready": False,
            "timed_out": info["timed_out"],
            "detail": info["error"],
        }
    is_running = bool(info["running"])
    status_label = info["status_text"] or "unknown"
    return {
        "executable": docker_exe,
        "executable_available": True,
        "container": container,
        "container_running": is_running,
        "ready": is_running,
        "timed_out": False,
        "detail": (
            f"Docker container {container!r} is running"
            if is_running
            else f"Docker container {container!r} is not running (status={status_label})"
        ),
    }


def _probe_backends(
    probe_set: PreflightProbes,
    host_platform: str,
    env: Mapping[str, str],
    which: Callable[[str], str | None],
) -> dict[str, Any]:
    native_kali = bool(probe_set.native_probe())
    native = {
        "platform": host_platform.lower(),
        "kali_or_parrot": native_kali,
        "ready": native_kali,
        "detail": (
            "Native Kali/Parrot Linux detected"
            if native_kali
            else f"Host platform {host_platform.lower()!r} is not native Kali/Parrot Linux"
        ),
    }
    container = str(env.get("VIOLIN_KALI_CONTAINER") or "kali-pentest").strip() or "kali-pentest"
    if callable(probe_set.docker_probe):
        docker = dict(probe_set.docker_probe(container))
    else:
        docker = _probe_docker_readiness(
            container,
            which=which,
            run_command=probe_set.run_command,
        )
    return {"native": native, "docker": docker}


def _run_preflight_probes(probe_set: PreflightProbes, *, cache_ttl: float) -> dict[str, Any]:
    host_platform = probe_set.platform_system()
    env = probe_set.env()
    home = Path(probe_set.home())
    repo_root = Path(probe_set.repo_root())
    sys_exe = probe_set.sys_executable()
    sys_prefix = probe_set.sys_prefix()
    sys_base_prefix = probe_set.sys_base_prefix()
    which = _resolve_which_fn(probe_set, env)

    tools, uv_fallback = _probe_tools_and_paths(
        probe_set, host_platform, env, home, repo_root, sys_exe, which
    )
    return {
        "collected_at": datetime.now(UTC).isoformat(),
        "cached": False,
        "cache_ttl_seconds": cache_ttl,
        "privilege": _probe_privilege(probe_set, host_platform, which),
        "tools": tools,
        "uv_fallback": uv_fallback,
        "python": _probe_python_provenance(probe_set, sys_exe, sys_prefix, sys_base_prefix),
        "wordlists": _probe_wordlists(probe_set, env, home),
        "backends": _probe_backends(probe_set, host_platform, env, which),
    }


def _preflight_cache_key(probes: PreflightProbes | Mapping[str, Any] | None) -> object:
    if probes is None:
        return "default"
    if isinstance(probes, PreflightProbes):
        return (
            "custom",
            tuple(getattr(probes, field.name) for field in fields(PreflightProbes)),
        )
    return ("mapping", tuple(sorted(probes.items())))


def collect_preflight_diagnostics(
    *,
    probes: PreflightProbes | Mapping[str, Any] | None = None,
    use_cache: bool = True,
    cache_ttl: float = PREFLIGHT_CACHE_TTL,
) -> dict[str, Any]:
    """Collect bounded, read-only environment and tooling preflight diagnostics.

    Results are cached for ``cache_ttl`` seconds (default 30s) when ``use_cache``
    is true. Pass ``probes`` (a ``PreflightProbes`` instance or mapping of
    probe overrides) to inject deterministic probes in tests.
    """
    probe_set = _coerce_probes(probes)
    try:
        cache_key = _preflight_cache_key(probes)
        hash(cache_key)
    except TypeError:
        cache_key = None
    now = probe_set.monotonic()
    if use_cache and cache_key is not None:
        hit, cached_value = _PREFLIGHT_CACHE.get(cache_key, now=now, ttl=cache_ttl)
        if hit:
            cached_payload = copy.deepcopy(cached_value)
            cached_payload["cached"] = True
            return cached_payload

    payload = _run_preflight_probes(probe_set, cache_ttl=cache_ttl)
    if cache_key is not None:
        _PREFLIGHT_CACHE.set(cache_key, copy.deepcopy(payload), now=now, ttl=cache_ttl)
    return payload
