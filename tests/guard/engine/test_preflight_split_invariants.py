"""Regression tests for preflight extraction, single-probe runtime_readiness, and docker inspect helper."""

from __future__ import annotations

import subprocess
from pathlib import Path

from plugins.violin_guard.engine import preflight, runtime_backend


def test_runtime_readiness_calls_native_probe_once(tmp_path: Path) -> None:
    native_calls = 0

    def counting_native() -> bool:
        nonlocal native_calls
        native_calls += 1
        return True

    probes = runtime_backend.PreflightProbes(
        native_probe=counting_native,
        docker_probe=lambda container: {
            "executable": "docker",
            "executable_available": True,
            "container": container,
            "container_running": False,
            "ready": False,
            "timed_out": False,
            "detail": "stopped",
        },
        which=lambda name: "docker" if name == "docker" else None,
        run_command=lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "", ""),
    )
    runtime_backend.clear_preflight_cache()
    result = runtime_backend.runtime_readiness(tmp_path, probes=probes, use_cache=False)
    assert result["native_kali_or_parrot"] is True
    assert result["auto"]["resolved"] == "local"
    assert native_calls == 1


def test_run_docker_inspect_tolerates_two_field_and_mount_outputs() -> None:
    two_field = preflight._run_docker_inspect(
        "docker",
        "kali-pentest",
        include_mounts=False,
        timeout=2,
        run_command=lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, "true|running\n", ""
        ),
    )
    assert two_field["running"] is True
    assert two_field["status_text"] == "running"
    assert two_field["raw_tail"] == "running"

    with_mounts = preflight._run_docker_inspect(
        "docker",
        "kali-pentest",
        include_mounts=True,
        timeout=10,
        run_command=lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, 'true|[{"Destination": "/engagements/demo"}]\n', ""
        ),
    )
    assert with_mounts["running"] is True
    assert with_mounts["raw_tail"] == '[{"Destination": "/engagements/demo"}]'
