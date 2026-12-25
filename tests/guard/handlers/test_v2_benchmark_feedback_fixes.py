"""Regression tests for v2 benchmark feedback fixes."""

from __future__ import annotations

from plugins.violin_guard.engine.code_execution_audit import execution_class


def test_urllib_parse_stays_local_analysis() -> None:
    assert execution_class("from urllib.parse import urlparse\nprint(urlparse('/a'))\n") == (
        "local_analysis"
    )
    assert execution_class("import urllib.request\n") == "target_touching"
    assert execution_class("import socket\n") == "target_touching"
