"""HTTP proof-capture helpers shared by command gates and the execution engine.

A target probe's saved evidence is only interpretable later (for scoring,
reporting, or replay) if it records a response status. Plain ``curl -s``
prints only the body and discards the status/headers. This module uses the
AST segment metadata produced by ``bash_ast.parse_bash_segments`` to inject
``-i`` for curl, ``-w`` when curl writes the response body to a separate file
or status to stderr, or ``-S`` for wget when an HTTP probe lacks status capture.
"""

from __future__ import annotations

import re
import shlex

from ...core.commands.bash_ast import parse_bash_segments
from ...core.commands.http_cli import has_capture_flag

_HTTP_URL_RE = re.compile(r"https?://\S+", re.I)

_CLIENT_TOKEN_RE = {
    "curl": re.compile(r"(?<![\w.-])(?:[^\s;&|()]+[\\/])?curl(?:\.exe)?(?=\s|$)", re.I),
    "wget": re.compile(r"(?<![\w.-])(?:[^\s;&|()]+[\\/])?wget(?:\.exe)?(?=\s|$)", re.I),
}
_INJECTED_CAPTURE_FLAG = {"curl": "-i", "wget": "-S"}
_STRUCTURED_SUFFIXES = (".json", ".jsonl")


def _extract_curl_output_targets(tokens: list[str]) -> list[str]:
    """Extract output file targets from curl flags including combined short flags like -sSo."""
    targets: list[str] = []
    idx = 0
    while idx < len(tokens) and tokens[idx] != "--":
        tok = tokens[idx]
        if tok.startswith("--output="):
            targets.append(tok.split("=", 1)[1])
        elif tok == "--output" and idx + 1 < len(tokens):
            targets.append(tokens[idx + 1])
            idx += 1
        elif tok.startswith("-") and not tok.startswith("--") and "o" in tok[1:]:
            inline = tok[tok.index("o", 1) + 1 :]
            if inline:
                targets.append(inline)
            elif idx + 1 < len(tokens):
                targets.append(tokens[idx + 1])
                idx += 1
        idx += 1
    return targets


def _segment_targets_http(raw_text: str, url_vars: set[str]) -> bool:
    """Return True when ``raw_text`` contains an HTTP URL literal or references a URL-bearing var."""
    if _HTTP_URL_RE.search(raw_text):
        return True
    return any(
        re.search(rf"\$(?:{{{re.escape(name)}}}|{re.escape(name)}\b)", raw_text)
        for name in url_vars
    )


def normalize_http_proof_flags(command: str) -> str:
    """Inject the client-specific flag into an HTTP probe missing status capture."""
    segments = parse_bash_segments(command)
    url_vars = {
        name
        for segment in segments
        for name, value in segment.assignments
        if _HTTP_URL_RE.search(value)
    }
    insertions: list[tuple[int, str]] = []
    for segment in segments:
        client = segment.executable.casefold().removesuffix(".exe")
        if client not in _CLIENT_TOKEN_RE or not _segment_targets_http(segment.raw_text, url_vars):
            continue
        if has_capture_flag(segment.raw_text, client):
            continue
        if segment.span is None:
            continue
        client_match = _CLIENT_TOKEN_RE[client].search(segment.raw_text)
        if client_match is None:
            continue
        stdout_is_captured = segment.pipes_into_next or segment.in_substitution
        if stdout_is_captured and segment.stderr_redirected:
            continue
        capture_flag = _INJECTED_CAPTURE_FLAG[client]
        if client == "curl" and stdout_is_captured:
            capture_flag = "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'"
        elif client == "curl":
            try:
                tokens = shlex.split(segment.raw_text, posix=True)
            except ValueError:
                tokens = segment.raw_text.split()
            out_targets = _extract_curl_output_targets(tokens)
            if any(
                r.strip("'\"").lower().endswith(_STRUCTURED_SUFFIXES) for r in segment.redirects
            ):
                capture_flag = "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'"
            elif any(t.strip("'\"").lower().endswith(_STRUCTURED_SUFFIXES) for t in out_targets):
                capture_flag = "-w 'HTTP/%{http_version} %{http_code}\\n'"
        insertion = (segment.span[0] + client_match.end(), f" {capture_flag}")
        if insertion not in insertions:
            insertions.append(insertion)

    rewritten = command
    for position, value in reversed(insertions):
        rewritten = rewritten[:position] + value + rewritten[position:]
    return rewritten


__all__ = [
    "has_capture_flag",
    "normalize_http_proof_flags",
]
