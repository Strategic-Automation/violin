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

_HTTP_URL_RE = re.compile(r"https?://\S+", re.I)

_CLIENT_TOKEN_RE = {
    "curl": re.compile(r"(?<![\w.-])(?:[^\s;&|()]+[\\/])?curl(?:\.exe)?(?=\s|$)", re.I),
    "wget": re.compile(r"(?<![\w.-])(?:[^\s;&|()]+[\\/])?wget(?:\.exe)?(?=\s|$)", re.I),
}
_CAPTURE_LONG_FLAGS = {
    "curl": frozenset({"--include", "--verbose", "--head", "--dump-header", "--write-out"}),
    "wget": frozenset({"--server-response"}),
}

_CAPTURE_SHORT_FLAGS = {"curl": "ivIDw", "wget": "S"}
_INJECTED_CAPTURE_FLAG = {"curl": "-i", "wget": "-S"}


def has_capture_flag(command: str, client: str) -> bool:
    """Return whether one curl/wget command already records response status."""
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.split()
    long_flags = _CAPTURE_LONG_FLAGS[client]
    short_flags = set(_CAPTURE_SHORT_FLAGS[client])
    for token in tokens:
        if token in long_flags or any(token.startswith(f"{flag}=") for flag in long_flags):
            return True
        if re.fullmatch(r"-[A-Za-z]+", token) and any(
            character in short_flags for character in token[1:]
        ):
            return True
    return False


def normalize_http_proof_flags(command: str) -> str:
    """Inject the client-specific flag into an HTTP probe missing status capture."""
    segments = parse_bash_segments(command)
    insertions: list[tuple[int, str]] = []
    for segment in segments:
        client = segment.executable.casefold().removesuffix(".exe")
        if client not in _CLIENT_TOKEN_RE or not _HTTP_URL_RE.search(segment.raw_text):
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
            out_targets: list[str] = []
            for idx, token in enumerate(tokens):
                if token == "--output" and idx + 1 < len(tokens):
                    out_targets.append(tokens[idx + 1])
                elif token.startswith("--output="):
                    out_targets.append(token.split("=", 1)[1])
                elif token.startswith("-o") and not token.startswith("--"):
                    out_targets.append(
                        token[2:] or (tokens[idx + 1] if idx + 1 < len(tokens) else "")
                    )
            if any(
                tok.lower().endswith(".json") and (prev in {">", ">>"} or tok.startswith(">"))
                for prev, tok in zip(["", *tokens], tokens, strict=False)
            ):
                # Never corrupt redirected JSON artifacts (e.g. openapi.json) with HTTP headers.
                capture_flag = "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'"
            elif out_targets and any(t.lower().endswith(".json") for t in out_targets):
                capture_flag = "-w 'HTTP %{http_code}\\n'"
            elif out_targets:
                # Non-JSON proof files need literal HTTP response headers alongside the body.
                capture_flag = "-i"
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
