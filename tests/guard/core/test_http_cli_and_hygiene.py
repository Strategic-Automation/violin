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
