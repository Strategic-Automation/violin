"""Runtime backend resolution and readiness facade (delegating preflight to ``preflight``)."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import time
import weakref
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .preflight import (
    _PREFLIGHT_CACHE,
    CORE_TOOLS,
    KEY_PYTHON_PACKAGES,
    PREFLIGHT_CACHE_TTL,
    PROBE_TIMEOUT_SECONDS,
    PreflightProbes,
    _coerce_probes,
    _native_kali_or_parrot,
    _resolve_which_fn,
    _run_docker_inspect,
    _TTLCache,
    collect_preflight_diagnostics,
)

__all__ = [
    "CORE_TOOLS",
    "KEY_PYTHON_PACKAGES",
    "PREFLIGHT_CACHE_TTL",
    "PROBE_TIMEOUT_SECONDS",
    "BackendResolution",
    "PreflightProbes",
    "clear_preflight_cache",
    "collect_preflight_diagnostics",
    "resolve_backend",
    "runtime_readiness",
]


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


def _docker_container_ready(
    container: str, engagement: Path, run: Callable = subprocess.run
) -> tuple[bool, str]:
    docker_exe = shutil.which("docker")
    if docker_exe is None:
        return False, "docker executable not found"
    info = _run_docker_inspect(
        docker_exe,
        container,
        include_mounts=True,
        timeout=10,
        run_command=run,
    )
    if not info["ok"]:
        return False, info["error"]
    expected = f"/engagements/{engagement.name}"
    if not info["running"]:
        return False, f"Docker container {container!r} is not running"
    try:
        parsed_mounts = json.loads(info["raw_tail"])
    except json.JSONDecodeError:
        return False, f"Docker container {container!r} returned unreadable mounts metadata"
    if not isinstance(parsed_mounts, list) or not any(
        isinstance(mount, dict) and mount.get("Destination") == expected for mount in parsed_mounts
    ):
        return False, f"Docker container {container!r} does not mount {expected}"
    return True, expected


_BACKEND_CACHE = _TTLCache()


def clear_preflight_cache() -> None:
    """Clear cached preflight diagnostics and backend probes."""
    _PREFLIGHT_CACHE.clear()
    _BACKEND_CACHE.clear()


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
    hit, cached = _BACKEND_CACHE.get(key, now=now, ttl=ttl)
    if hit:
        return cached
    result = probe(container, engagement)
    _BACKEND_CACHE.set(key, result, now=now, ttl=ttl)
    return result


def resolve_backend(
    requested: str,
    engagement: Path,
    *,
    container: str | None = None,
    docker_probe: Callable | None = None,
    native_probe: Callable | None = None,
    cache_ttl: float = 5.0,
) -> BackendResolution:
    """Resolve a backend without installing packages or starting containers.

    The docker/native probes are memoized for a short ``cache_ttl`` because they
    spawn subprocesses on every call; stale results are bounded by the TTL so a
    container starting/stopping mid-session is still picked up after the window.
    """
    active_container = (
        container
        if container is not None
        else (os.environ.get("VIOLIN_KALI_CONTAINER") or "kali-pentest")
    )
    active_docker_probe = docker_probe or _docker_container_ready
    active_native_probe = native_probe or _native_kali_or_parrot
    choice = str(requested or "auto").strip().lower()
    if choice not in {"auto", "local", "docker"}:
        raise ValueError("backend must be auto, local, or docker")
    host = platform.system().lower()
    if choice == "local":
        return BackendResolution(choice, "local", host)
    if choice == "docker":
        ready, detail = _cached_docker_probe(
            active_docker_probe, active_container, engagement, cache_ttl
        )
        if not ready:
            raise ValueError(f"Docker backend unavailable: {detail}")
        return BackendResolution(choice, "docker", host, active_container, detail)
    if active_native_probe():
        return BackendResolution(choice, "local", host)
    ready, detail = _cached_docker_probe(
        active_docker_probe, active_container, engagement, cache_ttl
    )
    if ready:
        return BackendResolution(choice, "docker", host, active_container, detail)
    return BackendResolution(choice, "local", host, fallback_reason=detail)


def _adapt_preflight_docker_probe(
    docker_probe: Callable[[str], Mapping[str, Any]],
) -> Callable[[str, Path], tuple[bool, str]]:
    def _probe(container: str, _engagement: Path) -> tuple[bool, str]:
        result = docker_probe(container)
        return bool(result.get("ready")), str(result.get("detail") or "")

    return _probe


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
    # Run preflight once and reuse its native probe result while preserving
    # engagement-mount verification for "auto" Docker resolution.
    preflight_result = collect_preflight_diagnostics(probes=probes, use_cache=use_cache)
    native_ready = bool(preflight_result["backends"]["native"]["kali_or_parrot"])
    backend_docker_probe = (
        _adapt_preflight_docker_probe(probe_set.docker_probe)
        if probe_set.docker_probe is not None
        else None
    )
    resolution = resolve_backend(
        "auto",
        engagement,
        docker_probe=backend_docker_probe,
        native_probe=lambda: native_ready,
    )
    return {
        "native_kali_or_parrot": native_ready,
        "docker_executable": bool(which("docker")),
        "auto": resolution.to_dict(),
        "preflight": preflight_result,
    }
