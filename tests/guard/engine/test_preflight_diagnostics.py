"""Unit tests for bounded, read-only runtime preflight diagnostics."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.violin_guard.engine import runtime_backend
from plugins.violin_guard.engine.runtime_backend import (
    CORE_TOOLS,
    PREFLIGHT_CACHE_TTL,
    PreflightProbes,
    clear_preflight_cache,
    collect_preflight_diagnostics,
    runtime_readiness,
)


def _ok_proc(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess(
        args=["probe"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def _base_probes(
    tmp_path: Path,
    *,
    platform_name: str = "Linux",
    uid: int | None = 1000,
    which_map: dict[str, str | None] | None = None,
    env_map: dict[str, str] | None = None,
    run_command=None,
    find_spec=None,
    dist_version=None,
    native: bool = False,
    docker_probe=None,
    wordlist_candidates=None,
    monotonic=None,
) -> PreflightProbes:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    venv_dir = repo / ".venv"
    venv_dir.mkdir(parents=True, exist_ok=True)
    prefix = str(venv_dir)
    resolved_which = dict(which_map or {})
    resolved_env = dict(env_map or {"PATH": str(tmp_path / "bin")})

    def _which(tool: str) -> str | None:
        return resolved_which.get(tool)

    def _default_run(cmd, **kwargs):
        if Path(cmd[0]).name == "sudo":
            return _ok_proc(returncode=1, stderr="sudo: a password is required")
        return _ok_proc(stdout=f"{Path(cmd[0]).name} 1.0.0\n")

    def _default_spec(name: str):
        return SimpleNamespace(
            origin=str(venv_dir / "lib" / "python3.11" / "site-packages" / name / "__init__.py"),
            submodule_search_locations=None,
        )

    return PreflightProbes(
        platform_system=lambda: platform_name,
        geteuid=lambda: uid,
        is_admin=lambda: False,
        run_command=run_command or _default_run,
        which=_which,
        env=lambda: resolved_env,
        home=lambda: home,
        repo_root=lambda: repo,
        sys_executable=lambda: str(venv_dir / "bin" / "python"),
        sys_prefix=lambda: prefix,
        sys_base_prefix=lambda: "/usr",
        find_spec=find_spec or _default_spec,
        dist_version=dist_version or (lambda _name: "1.0.0"),
        native_probe=lambda: native,
        docker_probe=docker_probe
        or (
            lambda container: {
                "executable": None,
                "executable_available": False,
                "container": container,
                "container_running": False,
                "ready": False,
                "timed_out": False,
                "detail": "docker executable not found",
            }
        ),
        wordlist_candidates=wordlist_candidates,
        monotonic=monotonic or (lambda: 100.0),
    )


def test_missing_tools_and_uv_missing_project_venv_fallback(tmp_path: Path) -> None:
    clear_preflight_cache()
    repo = tmp_path / "repo"
    venv_python = repo / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True, exist_ok=True)
    venv_python.write_text("#!/bin/sh\n", encoding="utf-8")
    helper = repo / "scripts" / "cli_environment.py"
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text("# helper\n", encoding="utf-8")

    # Place curl on PATH and nuclei only under ~/.local/bin (not on PATH).
    path_bin = tmp_path / "bin"
    path_bin.mkdir(parents=True, exist_ok=True)
    curl_bin = path_bin / "curl"
    curl_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    local_bin = tmp_path / "home" / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    nuclei_bin = local_bin / "nuclei"
    nuclei_bin.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

    probes = _base_probes(
        tmp_path,
        which_map={"curl": str(curl_bin)},
        env_map={"PATH": str(path_bin)},
    )
    probes = PreflightProbes(
        **{
            **probes.__dict__,
            "is_executable": lambda _p: True,
        }
    )

    env_before = dict(os.environ)
    diag = collect_preflight_diagnostics(probes=probes, use_cache=False)

    assert dict(os.environ) == env_before
    assert set(diag["tools"]) == set(CORE_TOOLS)
    assert diag["tools"]["nmap"]["available"] is False
    assert diag["tools"]["nmap"]["candidates"] == []
    assert diag["tools"]["curl"]["available"] is True
    assert diag["tools"]["curl"]["version"] == "curl 1.0.0"
    assert diag["tools"]["nuclei"]["available"] is False
    assert diag["tools"]["nuclei"]["not_on_path"] is True
    assert diag["tools"]["nuclei"]["candidates"][0]["source"] == "local_bin"

    uv_fallback = diag["uv_fallback"]
    assert diag["tools"]["uv"]["available"] is False
    assert uv_fallback["uv_missing"] is True
    assert uv_fallback["project_venv_available"] is True
    assert uv_fallback["project_venv_python"] == str(venv_python)
    assert uv_fallback["cli_environment_helper"] == str(helper)
    assert uv_fallback["cli_environment_helper_exists"] is True
    assert str(venv_python) in uv_fallback["recommended_command"]
    assert "scripts/cli_environment.py" in uv_fallback["remediation"]


def test_conflicting_tool_installs_and_shebang_inspection(tmp_path: Path) -> None:
    clear_preflight_cache()
    path_bin = tmp_path / "bin"
    path_bin.mkdir(parents=True, exist_ok=True)
    httpx_path = path_bin / "httpx"
    httpx_path.write_text("#!/usr/bin/env python3\nprint('py httpx')\n", encoding="utf-8")

    pipx_bin = tmp_path / "home" / ".local" / "pipx" / "venvs" / "httpx-cli" / "bin"
    pipx_bin.mkdir(parents=True, exist_ok=True)
    httpx_pipx = pipx_bin / "httpx"
    httpx_pipx.write_text("#!/bin/sh\n", encoding="utf-8")

    probes = _base_probes(
        tmp_path,
        which_map={"httpx": str(httpx_path), "uv": "/usr/bin/uv"},
        env_map={"PATH": str(path_bin)},
    )
    probes = PreflightProbes(**{**probes.__dict__, "is_executable": lambda _p: True})

    diag = collect_preflight_diagnostics(probes=probes, use_cache=False)
    httpx_info = diag["tools"]["httpx"]
    assert httpx_info["available"] is True
    assert httpx_info["conflict"] is True
    assert len(httpx_info["candidates"]) == 2
    assert {item["source"] for item in httpx_info["candidates"]} == {"which", "pipx"}
    assert httpx_info["shebang"] == "/usr/bin/env python3"
    assert httpx_info["interpreter"] == "python3"
    assert diag["uv_fallback"]["uv_missing"] is False
    assert diag["uv_fallback"]["remediation"] is None


def test_shadowed_and_missing_python_packages(tmp_path: Path) -> None:
    clear_preflight_cache()
    venv_site = tmp_path / "repo" / ".venv" / "lib" / "python3.11" / "site-packages"
    outside_origin = str(tmp_path / "foreign" / "yaml" / "__init__.py")

    def _find_spec(name: str):
        if name == "bashlex":
            return None
        if name == "yaml":
            return SimpleNamespace(origin=outside_origin, submodule_search_locations=None)
        return SimpleNamespace(
            origin=str(venv_site / name / "__init__.py"),
            submodule_search_locations=None,
        )

    def _dist_version(dist_name: str) -> str | None:
        if dist_name == "cryptography":
            return None
        if dist_name == "bashlex":
            return None
        return "2.0.0"

    probes = _base_probes(tmp_path, find_spec=_find_spec, dist_version=_dist_version)
    diag = collect_preflight_diagnostics(probes=probes, use_cache=False)

    py = diag["python"]
    assert py["in_virtualenv"] is True
    assert py["packages"]["pydantic"]["shadowed"] is False
    assert py["packages"]["pydantic"]["in_active_env"] is True
    assert py["packages"]["yaml"]["shadowed"] is True
    assert py["packages"]["yaml"]["in_active_env"] is False
    assert "outside active environment" in py["packages"]["yaml"]["shadow_reason"]
    assert py["packages"]["cryptography"]["shadowed"] is True
    assert "without distribution metadata" in py["packages"]["cryptography"]["shadow_reason"]
    assert py["packages"]["bashlex"]["installed"] is False
    assert py["shadowed_packages"] == ["yaml", "cryptography"]
    assert py["missing_packages"] == ["bashlex"]


@pytest.mark.parametrize(
    ("platform_name", "uid", "sudo_path", "sudo_rc", "expected_status", "expected_pwless"),
    [
        ("Linux", 0, "/usr/bin/sudo", 0, "passwordless", True),
        ("Linux", 1000, "/usr/bin/sudo", 0, "passwordless", True),
        ("Linux", 1000, "/usr/bin/sudo", 1, "password_required", False),
        ("Linux", 1000, None, 1, "unavailable", False),
        ("Windows", None, "/usr/bin/sudo", 0, "not_applicable", False),
    ],
)
def test_privilege_and_noninteractive_sudo_states(
    tmp_path: Path,
    platform_name: str,
    uid: int | None,
    sudo_path: str | None,
    sudo_rc: int,
    expected_status: str,
    expected_pwless: bool,
) -> None:
    clear_preflight_cache()
    commands_seen: list[tuple[list[str], dict]] = []

    def _run(cmd, **kwargs):
        commands_seen.append((list(cmd), dict(kwargs)))
        return _ok_proc(
            returncode=sudo_rc,
            stderr="sudo: a password is required\n" if sudo_rc else "",
        )

    probes = _base_probes(
        tmp_path,
        platform_name=platform_name,
        uid=uid,
        which_map={"sudo": sudo_path},
        run_command=_run,
    )
    diag = collect_preflight_diagnostics(probes=probes, use_cache=False)

    priv = diag["privilege"]
    assert priv["effective_uid"] == uid
    assert priv["is_root_or_admin"] is (uid == 0)
    assert priv["sudo"]["status"] == expected_status
    assert priv["sudo"]["passwordless"] is expected_pwless
    if platform_name == "Linux" and sudo_path:
        sudo_cmd, sudo_kwargs = commands_seen[0]
        assert sudo_cmd == [sudo_path, "-n", "true"]
        assert sudo_kwargs["timeout"] == 2
        assert sudo_kwargs["stdin"] is subprocess.DEVNULL
    elif platform_name == "Windows":
        assert commands_seen == []


def test_probe_timeouts_for_sudo_version_and_docker_are_bounded(tmp_path: Path) -> None:
    clear_preflight_cache()

    def _timeout_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    probes = _base_probes(
        tmp_path,
        which_map={"sudo": "/usr/bin/sudo", "nmap": "/usr/bin/nmap", "docker": "/usr/bin/docker"},
        run_command=_timeout_run,
    )
    # Use real _probe_docker_readiness by leaving docker_probe=None.
    probes = PreflightProbes(**{**probes.__dict__, "docker_probe": None})

    diag = collect_preflight_diagnostics(probes=probes, use_cache=False)
    assert diag["privilege"]["sudo"]["status"] == "timeout"
    assert diag["privilege"]["sudo"]["timed_out"] is True
    assert diag["privilege"]["sudo"]["passwordless"] is False

    assert diag["tools"]["nmap"]["available"] is True
    assert diag["tools"]["nmap"]["version"] is None
    assert diag["tools"]["nmap"]["version_timed_out"] is True

    assert diag["backends"]["docker"]["ready"] is False
    assert diag["backends"]["docker"]["timed_out"] is True
    assert "timed out" in diag["backends"]["docker"]["detail"]


def test_wordlist_resolution_and_remediation(tmp_path: Path) -> None:
    clear_preflight_cache()
    seclists_common = tmp_path / "seclists" / "Discovery" / "Web-Content" / "common.txt"
    dirb_common = tmp_path / "dirb" / "common.txt"
    rockyou_gz = tmp_path / "wordlists" / "rockyou.txt.gz"
    dirb_common.parent.mkdir(parents=True, exist_ok=True)
    dirb_common.write_text("admin\n", encoding="utf-8")
    rockyou_gz.parent.mkdir(parents=True, exist_ok=True)
    rockyou_gz.write_bytes(b"gz")

    candidates = {
        "web_content": [seclists_common, dirb_common],
        "seclists": [tmp_path / "seclists"],
        "dirb": [dirb_common, tmp_path / "dirb"],
        "wordlists": [tmp_path / "wordlists" / "rockyou.txt", rockyou_gz],
    }

    # First check: dirb fallback selected when SecLists is absent.
    probes = _base_probes(tmp_path, wordlist_candidates=candidates)
    diag = collect_preflight_diagnostics(probes=probes, use_cache=False)
    wl = diag["wordlists"]
    assert wl["selected"] == str(dirb_common)
    assert wl["remediation"] is None
    assert wl["collections"]["seclists"]["selected"] is None
    assert "seclists" in wl["collections"]["seclists"]["remediation"]
    assert wl["collections"]["dirb"]["selected"] == str(dirb_common)
    assert wl["collections"]["wordlists"]["selected"] == str(rockyou_gz)
    assert wl["collections"]["wordlists"]["compressed"] is True

    # Second check: none exist -> exact remediation surfaced.
    empty_candidates = {
        "web_content": [tmp_path / "missing-1.txt", tmp_path / "missing-2.txt"],
        "seclists": [tmp_path / "missing-seclists"],
        "dirb": [tmp_path / "missing-dirb"],
        "wordlists": [tmp_path / "missing-rockyou.txt"],
    }
    probes_empty = _base_probes(tmp_path, wordlist_candidates=empty_candidates)
    diag_empty = collect_preflight_diagnostics(probes=probes_empty, use_cache=False)
    wl_empty = diag_empty["wordlists"]
    assert wl_empty["selected"] is None
    assert "seclists" in wl_empty["remediation"]
    assert "SECLISTS" in wl_empty["remediation"]
    assert wl_empty["collections"]["dirb"]["remediation"] is not None
    assert wl_empty["collections"]["wordlists"]["remediation"] is not None


def test_preflight_cache_ttl_and_bypass(tmp_path: Path) -> None:
    clear_preflight_cache()
    clock = [100.0]
    calls = 0

    def _counting_native() -> bool:
        nonlocal calls
        calls += 1
        return False

    probes = _base_probes(tmp_path, native=False, monotonic=lambda: clock[0])
    probes = PreflightProbes(**{**probes.__dict__, "native_probe": _counting_native})

    first = collect_preflight_diagnostics(probes=probes, use_cache=True)
    assert first["cached"] is False
    assert calls == 1

    # Within TTL -> cache hit, probe does not re-run.
    clock[0] += PREFLIGHT_CACHE_TTL - 1.0
    second = collect_preflight_diagnostics(probes=probes, use_cache=True)
    assert second["cached"] is True
    assert calls == 1

    # Explicit bypass -> probe re-runs.
    bypass = collect_preflight_diagnostics(probes=probes, use_cache=False)
    assert bypass["cached"] is False
    assert calls == 2

    # Past TTL -> cache miss, probe re-runs.
    clock[0] += PREFLIGHT_CACHE_TTL + 0.1
    expired = collect_preflight_diagnostics(probes=probes, use_cache=True)
    assert expired["cached"] is False
    assert calls == 3


def test_native_vs_docker_readiness_reported_separately(tmp_path: Path, monkeypatch) -> None:
    clear_preflight_cache()
    runtime_backend._BACKEND_CACHE.clear()
    eng = tmp_path / "eng"
    eng.mkdir()

    def _docker_running(container: str) -> dict:
        return {
            "executable": "/usr/bin/docker",
            "executable_available": True,
            "container": container,
            "container_running": True,
            "ready": True,
            "timed_out": False,
            "detail": f"Docker container {container!r} is running",
        }

    # Case 1: non-Kali host, Docker ready -> native stays False while docker is True.
    probes_docker_only = _base_probes(
        tmp_path,
        platform_name="Linux",
        native=False,
        which_map={"docker": "/usr/bin/docker"},
        docker_probe=_docker_running,
    )
    monkeypatch.setattr(
        runtime_backend, "_docker_container_ready", lambda c, _e: (True, "/engagements/eng")
    )
    readiness = runtime_readiness(eng, probes=probes_docker_only, use_cache=False)
    assert readiness["native_kali_or_parrot"] is False
    assert readiness["docker_executable"] is True
    assert readiness["auto"]["resolved"] == "docker"
    backends = readiness["preflight"]["backends"]
    assert backends["native"]["kali_or_parrot"] is False
    assert backends["native"]["ready"] is False
    assert backends["docker"]["ready"] is True
    assert backends["docker"]["container_running"] is True

    # Case 2: native Kali host, Docker missing -> native True while docker stays False.
    probes_native_only = _base_probes(
        tmp_path,
        platform_name="Linux",
        native=True,
        which_map={},
    )
    readiness_native = runtime_readiness(eng, probes=probes_native_only, use_cache=False)
    assert readiness_native["native_kali_or_parrot"] is True
    assert readiness_native["docker_executable"] is False
    assert readiness_native["auto"]["resolved"] == "local"
    backends_native = readiness_native["preflight"]["backends"]
    assert backends_native["native"]["kali_or_parrot"] is True
    assert backends_native["native"]["ready"] is True
    assert backends_native["docker"]["ready"] is False
    assert backends_native["docker"]["executable_available"] is False


def test_unknown_probe_key_rejected() -> None:
    with pytest.raises(ValueError, match="unknown preflight probe"):
        collect_preflight_diagnostics(probes={"nonexistent_probe": lambda: None}, use_cache=False)


def test_status_handler_exposes_runtime_preflight_diagnostics(tmp_path: Path, monkeypatch) -> None:
    import json

    from plugins.violin_guard import handlers as service
    from plugins.violin_guard.core.engagement import bootstrap

    eng = tmp_path / "eng"
    assert bootstrap.init_engagement(str(eng), host="10.10.10.10") == 0

    probes = _base_probes(tmp_path, native=False)
    monkeypatch.setattr(
        runtime_backend,
        "runtime_readiness",
        lambda path: runtime_readiness(path, probes=probes, use_cache=False),
    )

    payload = json.loads(service.handle_status({"eng_dir": str(eng)}))
    runtime_summary = payload["runtime"]
    assert "preflight" not in runtime_summary
    assert runtime_summary["backend"] == "local"
    assert runtime_summary["native_kali_or_parrot"] is False
    assert "fallback_reason" in runtime_summary

    full_readiness = runtime_readiness(eng, probes=probes, use_cache=False)
    preflight = full_readiness["preflight"]
    assert set(preflight["tools"]) == set(CORE_TOOLS)
    assert preflight["uv_fallback"]["uv_missing"] is True
    assert preflight["backends"]["native"]["ready"] is False
    assert preflight["backends"]["docker"]["ready"] is False
