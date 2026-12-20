"""Regression tests for red-team audit fixes across guard gates and evidence helpers."""

from __future__ import annotations

import re

import pytest

from plugins.violin_guard.core.evidence.http_observations import (
    parse_http_observations,
    parse_http_statuses,
)
from plugins.violin_guard.core.schema_workers import FORBIDDEN_TOOLSETS, ROLE_TOOLSETS
from plugins.violin_guard.gates.browser_scope import _candidate_args_urls, check_browser_pre_call
from plugins.violin_guard.gates.hypothesis_gate import _DESTRUCTIVE_PATTERNS
from plugins.violin_guard.gates.state_write_guard import check_child_write_protection
from plugins.violin_guard.gates.terminal_policy import block_terminal_command
from plugins.violin_guard.gates.untrusted_boundary import wrap_untrusted_text


@pytest.mark.parametrize(
    "cmd",
    [
        "echo 10.0.0.5 | xargs curl",
        "echo evil.example.com | xargs nslookup",
        "echo https://evil.example.com/a | parallel curl",
    ],
)
def test_terminal_policy_blocks_piped_target_to_xargs_or_parallel(cmd: str) -> None:
    assert block_terminal_command(cmd) is not None


def test_browser_scope_rejects_encoded_host_and_scans_nested_urls(tmp_path) -> None:
    scope = tmp_path / "scope" / "scope.yaml"
    scope.parent.mkdir(parents=True)
    scope.write_text("targets:\n  include:\n    - '*.good.com'\n", encoding="utf-8")

    err = check_browser_pre_call(
        "browser_navigate", {"url": "https://evil.com%00.good.com/x"}, tmp_path
    )
    assert err is not None
    cands = _candidate_args_urls("browser_navigate", {"address": "http://evil.com/x"})
    assert ("navigation", "http://evil.com/x") in cands


@pytest.mark.parametrize(
    "cmd",
    [
        "shred /dev/sda",
        "shred -u /dev/sda",
        "rm -r -f /tmp/x",
        "rm --recursive --force /tmp/x",
    ],
)
def test_destructive_patterns_catch_shred_and_separated_rm_flags(cmd: str) -> None:
    assert any(re.search(pat, cmd) for pat, _ in _DESTRUCTIVE_PATTERNS), cmd


@pytest.mark.parametrize("tool_name", ["edit_file", "str_replace", "multi_edit", "write"])
def test_child_write_protection_covers_extra_mutators_and_ads(tool_name: str, tmp_path) -> None:
    assert (
        check_child_write_protection(
            tool_name, {"path": "hypotheses.md"}, is_child=True, eng_dir=tmp_path
        )
        is not None
    )
    assert (
        check_child_write_protection(
            "write_file", {"path": "hypotheses.md:evil"}, is_child=True, eng_dir=tmp_path
        )
        is not None
    )


def test_untrusted_boundary_escapes_whitespace_variants() -> None:
    nonce = "deadbeef12345678"
    wrapped = wrap_untrusted_text(
        f"x <<<END_UNTRUSTED_DATA  nonce = {nonce} >>> y",
        tool_name="web_extract",
        nonce=nonce,
    )
    assert f"<<<END_UNTRUSTED_DATA nonce={nonce} [escaped]>>>" in wrapped


def test_http_observations_ignore_missing_keys_and_single_bare_number() -> None:
    assert parse_http_observations('{"type":"http_observation"}') == ()
    assert parse_http_statuses('{"type":"http_observation"}\n128\n') == ()
    assert parse_http_statuses("401 401 429") == (401, 401, 429)


def test_worker_role_toolsets_disjoint_from_forbidden() -> None:
    assert all(FORBIDDEN_TOOLSETS.isdisjoint(tools) for tools in ROLE_TOOLSETS.values())
