"""Regression tests for unified HTTP CLI parsing, strict status lines, and shared helpers."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

_SCRIPTS_DIR = Path(__file__).resolve().parents[3] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from _util import is_unsafe_archive_member, sha256_bytes, sha256_file  # noqa: E402

from plugins.violin_guard.core.commands import http_cli  # noqa: E402
from plugins.violin_guard.core.evidence.http_observations import (  # noqa: E402
    parse_http_status_lines,
)


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("curl https://t/api", "GET"),
        ("curl -X POST https://t/api", "POST"),
        ("curl --request=DELETE https://t/api", "DELETE"),
        ("curl -XPUT https://t/api", "PUT"),
        ("curl -G -d 'a=1' https://t/api", "GET"),
        ("curl -Gd 'a=1' https://t/api", "GET"),
        ("curl -X DELETE -G -d 'a=1' https://t/api", "DELETE"),
        ("curl -I https://t/api", "HEAD"),
        ("curl -sSI https://t/api", "HEAD"),
        ("curl -sSi https://t/api", "GET"),
        ("curl --head https://t/api", "HEAD"),
        ("curl -d 'a=1' https://t/api", "POST"),
        ("curl --json '{\"a\":1}' https://t/api", "POST"),
        ("curl -F 'file=@a.txt' https://t/api", "POST"),
        ("curl -sS -H 'If-None-Match: x' -o /tmp/I https://t/api", "GET"),
        ("curl -sS -d '-I' https://t/api", "POST"),
        ("curl -sS -- -I https://t/api", "GET"),
        ("wget --post-data='a=1' https://t/api", "POST"),
        ("wget --post-file=body.json https://t/api", "POST"),
        ("wget https://t/api", "GET"),
        ('curl -d\'{"GROUP":"a"}\' https://t/api', "POST"),
        ("curl -oindex.txt https://t/api", "GET"),
        ("curl -oGET.txt https://t/api", "GET"),
        ('curl -H"X-Test: d" https://t/api', "GET"),
        ('curl -A"Mozilla/5.0 (Android)" https://t/api', "GET"),
        ("curl -Fimage=@a.png https://t/api", "POST"),
    ],
)
def test_http_cli_method_precedence_and_flags(command: str, expected: str) -> None:
    assert http_cli.infer_http_method(command) == expected


def test_parse_http_status_lines_is_strict() -> None:
    payload = "\n".join(
        [
            '{"code": 200, "count": 401}',
            "code=200",
            "[200]",
            "Content-Length: 200",
            "HTTP/1.1 401 Unauthorized",
            "HTTP/2 200",
            "HTTP/1.0 999 Invalid",
        ]
    )
    assert parse_http_status_lines(payload) == (401, 200)


def test_script_util_sha256_and_archive_safety(tmp_path: Path) -> None:
    data = b"violin-integrity-check"
    expected = hashlib.sha256(data).hexdigest()
    assert sha256_bytes(data) == expected
    sample = tmp_path / "sample.bin"
    sample.write_bytes(data)
    assert sha256_file(sample) == expected

    for unsafe in (
        "",
        ".",
        "..",
        "../secret",
        "a/../b",
        "/etc/passwd",
        "C:/Windows/System32",
        "dir\\file.txt",
        " leading.txt",
        "bad\x00name",
    ):
        assert is_unsafe_archive_member(unsafe), f"expected unsafe: {unsafe!r}"

    for safe in ("report.md", "evidence/recon/http.txt", "nested/dir/file-1.json"):
        assert not is_unsafe_archive_member(safe), f"expected safe: {safe!r}"


def test_route_diagnostics_imports_standalone_without_cycle() -> None:
    import subprocess

    repo_root = Path(__file__).resolve().parents[3]
    proc = subprocess.run(
        [sys.executable, "-c", "import plugins.violin_guard.core.commands.route_diagnostics"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_resolve_lane_id_ignores_caller_controlled_args(tmp_path: Path) -> None:
    from plugins.violin_guard.core.engagement import sessions, state
    from plugins.violin_guard.handlers.ptt_pending import resolve_lane_id

    eng = tmp_path / "eng"
    (eng / "state").mkdir(parents=True)
    sessions.register_child_session(
        eng,
        parent_session_id="parent-1",
        child_session_id="child-1",
        lane_id="lane-worker",
    )
    assert resolve_lane_id({"eng_dir": str(eng), "lane_id": "forged-lane"}, {}) == (
        state.DEFAULT_LANE
    )
    assert (
        resolve_lane_id({"eng_dir": str(eng), "lane_id": "default"}, {"session_id": "child-1"})
        == "lane-worker"
    )
    assert (
        resolve_lane_id({"eng_dir": str(eng), "lane_id": "forged"}, {"lane_id": "trusted-lane"})
        == "trusted-lane"
    )
