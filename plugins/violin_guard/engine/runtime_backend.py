"""Runtime selection and bounded read-only preflight diagnostics."""

from __future__ import annotations

import copy
import ctypes
import importlib.metadata
import importlib.util
import json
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
from dataclasses import asdict, dataclass, fields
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


def _read_only_env() -> Mapping[str, str]:
    return os.environ


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _default_platform_system() -> str:
    return platform.system()


def _default_geteuid() -> int | None:
    getter = getattr(os, "geteuid", None)
    return getter() if callable(getter) else None


def _default_windows_is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _default_run_command(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(*args, **kwargs)


def _default_which(command: str) -> str | None:
    return shutil.which(command)


def _default_sys_executable() -> str:
    return sys.executable


def _default_sys_prefix() -> str:
    return sys.prefix


def _default_sys_base_prefix() -> str:
    return sys.base_prefix


def _default_find_spec(module_name: str) -> Any:
    return importlib.util.find_spec(module_name)


def _default_dist_version(dist_name: str) -> str | None:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _default_native_probe() -> bool:
    return _native_kali_or_parrot()


def _default_path_exists(path: Path) -> bool:
    return path.exists()


def _default_is_file(path: Path) -> bool:
    return path.is_file()


def _default_is_executable(path: Path) -> bool:
    return os.access(path, os.X_OK)


def _default_read_head(path: Path, size: int = 256) -> bytes:
    with path.open("rb") as handle:
        return handle.read(size)


def _default_monotonic() -> float:
    return time.monotonic()


@dataclass(frozen=True)
class PreflightProbes:
    """Injectable probe callables for bounded, read-only preflight diagnostics."""

    platform_system: Callable[[], str] = _default_platform_system
    geteuid: Callable[[], int | None] = _default_geteuid
    is_admin: Callable[[], bool] | None = None
    run_command: Callable[..., subprocess.CompletedProcess[str]] = _default_run_command
    which: Callable[[str], str | None] | None = None
    env: Callable[[], Mapping[str, str]] = _read_only_env
    home: Callable[[], Path] = Path.home
    repo_root: Callable[[], Path] = _default_repo_root
    sys_executable: Callable[[], str] = _default_sys_executable
    sys_prefix: Callable[[], str] = _default_sys_prefix
    sys_base_prefix: Callable[[], str] = _default_sys_base_prefix
    find_spec: Callable[[str], Any] = _default_find_spec
    dist_version: Callable[[str], str | None] = _default_dist_version
    native_probe: Callable[[], bool] = _default_native_probe
    docker_probe: Callable[[str], dict[str, Any]] | None = None
    path_exists: Callable[[Path], bool] = _default_path_exists
    is_file: Callable[[Path], bool] = _default_is_file
    is_executable: Callable[[Path], bool] = _default_is_executable
    read_head: Callable[[Path, int], bytes] = _default_read_head
    wordlist_candidates: Mapping[str, Sequence[str | Path]] | None = None
    monotonic: Callable[[], float] = _default_monotonic


@dataclass(frozen=True)
class BackendResolution:
    requested: str
    resolved: str
    platform: str
    container: str = ""
    mount: str = ""
    fallback_reason: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _native_kali_or_parrot(os_release: Path = Path("/etc/os-release")) -> bool:
    if platform.system().lower() != "linux" or not os_release.is_file():
        return False
    text = os_release.read_text(encoding="utf-8", errors="replace").lower()
    return "id=kali" in text or "id=parrot" in text or "kali linux" in text or "parrot os" in text


def _docker_container_ready(
    container: str, engagement: Path, run: Callable = subprocess.run
) -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker executable not found"
    try:
        result = run(
            ["docker", "inspect", "--format", "{{.State.Running}}|{{json .Mounts}}", container],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, f"Docker container {container!r} probe timed out"
    if result.returncode != 0:
        return False, f"Docker container {container!r} is unavailable"
    running, _, mounts = result.stdout.strip().partition("|")
    expected = f"/engagements/{engagement.name}"
    if running.strip().lower() != "true":
        return False, f"Docker container {container!r} is not running"
    try:
        parsed_mounts = json.loads(mounts)
    except json.JSONDecodeError:
        return False, f"Docker container {container!r} returned unreadable mounts metadata"
    if not isinstance(parsed_mounts, list) or not any(
        isinstance(mount, dict) and mount.get("Destination") == expected for mount in parsed_mounts
    ):
        return False, f"Docker container {container!r} does not mount {expected}"
    return True, expected


def resolve_backend(
    requested: str,
    engagement: Path,
    *,
    container: str = "kali-pentest",
    docker_probe: Callable | None = None,
    native_probe: Callable | None = None,
    cache_ttl: float = 5.0,
) -> BackendResolution:
    """Resolve a backend without installing packages or starting containers.

    The docker/native probes are memoized for a short ``cache_ttl`` because they
    spawn subprocesses on every call; stale results are bounded by the TTL so a
    container starting/stopping mid-session is still picked up after the window.
    """
    active_docker_probe = docker_probe or _docker_container_ready
    active_native_probe = native_probe or _native_kali_or_parrot
    choice = str(requested or "auto").strip().lower()
    if choice not in {"auto", "local", "docker"}:
        raise ValueError("backend must be auto, local, or docker")
    host = platform.system().lower()
    if choice == "local":
        return BackendResolution(choice, "local", host)
    if choice == "docker":
        ready, detail = _cached_docker_probe(active_docker_probe, container, engagement, cache_ttl)
        if not ready:
            raise ValueError(f"Docker backend unavailable: {detail}")
        return BackendResolution(choice, "docker", host, container, detail)
    if active_native_probe():
        return BackendResolution(choice, "local", host)
    ready, detail = _cached_docker_probe(active_docker_probe, container, engagement, cache_ttl)
    if ready:
        return BackendResolution(choice, "docker", host, container, detail)
    return BackendResolution(choice, "local", host, fallback_reason=detail)


def _probe_cache_key(probe: Callable) -> object:
    if probe is _docker_container_ready:
        return "default"
    try:
        return weakref.ref(probe)
    except TypeError:
        return probe


def _cached_docker_probe(
    probe: Callable,
    container: str,
    engagement: Path,
    ttl: float,
) -> tuple[bool, str]:
    """Run the docker probe at most once per ``ttl`` per (probe, container, eng)."""
    now = time.monotonic()
    probe_key = _probe_cache_key(probe)
    key = (probe_key, container, str(engagement.resolve()))
    with _BACKEND_CACHE_LOCK:
        stale_keys = [
            existing_key
            for existing_key, (stamp, _) in _BACKEND_CACHE.items()
            if (now - stamp) >= ttl
            or (isinstance(existing_key[0], weakref.ReferenceType) and existing_key[0]() is None)
        ]
        for stale_key in stale_keys:
            _BACKEND_CACHE.pop(stale_key, None)
        entry = _BACKEND_CACHE.get(key)
        if entry is not None and (now - entry[0]) < ttl:
            return entry[1]
    result = probe(container, engagement)
    with _BACKEND_CACHE_LOCK:
        _BACKEND_CACHE[key] = (now, result)
    return result


_BACKEND_CACHE_LOCK = threading.Lock()
_BACKEND_CACHE: dict[tuple[object, str, str], tuple[float, tuple[bool, str]]] = {}
_PREFLIGHT_CACHE_LOCK = threading.Lock()
_PREFLIGHT_CACHE: dict[object, tuple[float, dict[str, Any]]] = {}
_DEFAULT_PROBES = PreflightProbes()
_VALID_PROBE_FIELDS = frozenset(field.name for field in fields(PreflightProbes))


def clear_preflight_cache() -> None:
    """Clear cached preflight diagnostics (primarily for deterministic tests)."""
    with _PREFLIGHT_CACHE_LOCK:
        _PREFLIGHT_CACHE.clear()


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
        return _default_which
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
    try:
        proc = run_command(
            [docker_exe, "inspect", "--format", "{{.State.Running}}|{{.State.Status}}", container],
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
            "executable": docker_exe,
            "executable_available": True,
            "container": container,
            "container_running": False,
            "ready": False,
            "timed_out": True,
            "detail": f"Docker container {container!r} probe timed out",
        }
    except OSError as exc:
        return {
            "executable": docker_exe,
            "executable_available": True,
            "container": container,
            "container_running": False,
            "ready": False,
            "timed_out": False,
            "detail": str(exc)[:200],
        }

    if proc.returncode != 0:
        detail = (
            proc.stderr or proc.stdout or f"Docker container {container!r} is unavailable"
        ).strip()
        return {
            "executable": docker_exe,
            "executable_available": True,
            "container": container,
            "container_running": False,
            "ready": False,
            "timed_out": False,
            "detail": detail[:200],
        }

    running, _, status_text = proc.stdout.strip().partition("|")
    is_running = running.strip().lower() == "true"
    status_label = status_text.strip() or "unknown"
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


def _adapt_preflight_docker_probe(
    docker_probe: Callable[[str], Mapping[str, Any]],
) -> Callable[[str, Path], tuple[bool, str]]:
    def _probe(container: str, _engagement: Path) -> tuple[bool, str]:
        result = docker_probe(container)
        return bool(result.get("ready")), str(result.get("detail") or "")

    return _probe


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
        with _PREFLIGHT_CACHE_LOCK:
            stale = [
                existing_key
                for existing_key, (stamp, _) in _PREFLIGHT_CACHE.items()
                if (now - stamp) >= cache_ttl
            ]
            for existing_key in stale:
                _PREFLIGHT_CACHE.pop(existing_key, None)
            entry = _PREFLIGHT_CACHE.get(cache_key)
            if entry is not None and (now - entry[0]) < cache_ttl:
                cached_payload = copy.deepcopy(entry[1])
                cached_payload["cached"] = True
                return cached_payload

    payload = _run_preflight_probes(probe_set, cache_ttl=cache_ttl)
    if cache_key is not None:
        with _PREFLIGHT_CACHE_LOCK:
            stale = [
                existing_key
                for existing_key, (stamp, _) in _PREFLIGHT_CACHE.items()
                if (now - stamp) >= cache_ttl
            ]
            for existing_key in stale:
                _PREFLIGHT_CACHE.pop(existing_key, None)
            _PREFLIGHT_CACHE[cache_key] = (now, copy.deepcopy(payload))
    return payload


def runtime_readiness(
    engagement: Path,
    *,
    probes: PreflightProbes | Mapping[str, Any] | None = None,
    use_cache: bool = True,
) -> dict[str, object]:
    """Return separate native/docker readiness, auto-backend resolution, and preflight diagnostics."""
    probe_set = _coerce_probes(probes)
    env = probe_set.env()
    which = _resolve_which_fn(probe_set, env)
    backend_docker_probe = (
        _adapt_preflight_docker_probe(probe_set.docker_probe)
        if probe_set.docker_probe is not None
        else None
    )
    resolution = resolve_backend(
        "auto",
        engagement,
        docker_probe=backend_docker_probe,
        native_probe=probe_set.native_probe,
    )
    return {
        "native_kali_or_parrot": bool(probe_set.native_probe()),
        "docker_executable": bool(which("docker")),
        "auto": resolution.to_dict(),
        "preflight": collect_preflight_diagnostics(probes=probes, use_cache=use_cache),
    }
