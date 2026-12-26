"""Generic curl/wget HTTP CLI flag, method, and URL parsing helpers.

Pure stdlib + ``bash_ast`` utilities shared across guard inventory/proof-capture
code and host-side evidence correlation. Contains zero target-specific rules or
evaluator knowledge.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence

from ..evidence.http_observations import HTTP_METHODS
from .bash_ast import parse_bash_segments

# Options whose next argv token is a value, not a flag (prevents misreading -H/-o values).
CURL_VALUE_OPTIONS = frozenset(
    {
        "-H",
        "--header",
        "-o",
        "--output",
        "-u",
        "--user",
        "-b",
        "--cookie",
        "-c",
        "--cookie-jar",
        "-e",
        "--referer",
        "-A",
        "--user-agent",
        "-D",
        "--dump-header",
        "-w",
        "--write-out",
        "-x",
        "--proxy",
        "--resolve",
        "--connect-to",
        "-T",
        "--upload-file",
        "--cacert",
        "--cert",
        "--key",
        "-m",
        "--max-time",
        "--connect-timeout",
    }
)

CURL_DATA_OPTIONS = frozenset(
    {
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-ascii",
        "--data-urlencode",
        "--json",
        "-F",
        "--form",
        "--form-string",
    }
)

_CURL_SHORT_VALUE_PREFIXES = tuple(opt for opt in CURL_VALUE_OPTIONS if len(opt) == 2)
_CURL_SHORT_DATA_PREFIXES = ("-d", "-F")

WGET_DATA_PREFIXES = ("--post-data", "--post-file")

_CAPTURE_LONG_FLAGS = {
    "curl": frozenset({"--include", "--verbose", "--head", "--dump-header", "--write-out"}),
    "wget": frozenset({"--server-response"}),
}
_CAPTURE_SHORT_FLAGS = {"curl": "ivIDw", "wget": "S"}


def infer_http_method_from_words(words: Sequence[str]) -> str:
    """Infer the uppercase HTTP method a single curl/wget argv sends.

    Precedence: explicit ``-X/--request`` > ``-G/--get`` > data flags > ``-I/--head`` > ``GET``.
    """
    explicit: str | None = None
    force_get = False
    has_data = False
    is_head = False
    idx = 1  # skip executable
    while idx < len(words):
        tok = words[idx]
        if tok == "--":
            break
        if tok in {"-X", "--request"} and idx + 1 < len(words):
            explicit = words[idx + 1].strip("'\"").upper()
            idx += 2
            continue
        if tok.startswith("--request="):
            explicit = tok.split("=", 1)[1].strip("'\"").upper()
            idx += 1
            continue
        if tok.startswith("-X") and len(tok) > 2:
            explicit = tok[2:].strip("'\"").upper()
            idx += 1
            continue
        if tok in CURL_VALUE_OPTIONS:
            idx += 2
            continue
        if tok in CURL_DATA_OPTIONS:
            has_data = True
            idx += 2
            continue
        if len(tok) > 2 and tok.startswith(_CURL_SHORT_VALUE_PREFIXES):
            idx += 1
            continue
        if len(tok) > 2 and tok.startswith(_CURL_SHORT_DATA_PREFIXES):
            has_data = True
            idx += 1
            continue
        if tok in {"-G", "--get"}:
            force_get = True
        elif any(
            tok.startswith(f"{opt}=") for opt in CURL_DATA_OPTIONS if opt.startswith("--")
        ) or any(tok.startswith(prefix) for prefix in WGET_DATA_PREFIXES):
            has_data = True
        elif tok == "--head":
            is_head = True
        elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            flags = tok[1:]
            # Combined short flags: -sSI is HEAD, -sSi is GET (include headers), -Gd is GET.
            if "G" in flags:
                force_get = True
            if "I" in flags:
                is_head = True
            if "d" in flags or "F" in flags:
                has_data = True
        idx += 1
    if explicit:
        return explicit
    if force_get:
        return "GET"
    if has_data:
        return "POST"
    if is_head:
        return "HEAD"
    return "GET"


def infer_http_method(raw_command: str) -> str:
    """Infer the uppercase HTTP method a single curl/wget command string sends."""
    segments = [
        segment
        for segment in parse_bash_segments(raw_command)
        if str(getattr(segment, "executable", "")).lower().removesuffix(".exe") in {"curl", "wget"}
    ]
    if segments:
        return infer_http_method_from_words(segments[0].words)
    return infer_http_method_from_words(raw_command.split())


def extract_http_urls_from_words(words: Sequence[str]) -> tuple[str, ...]:
    """Return literal ``http://`` / ``https://`` URL tokens from argv words."""
    return tuple(token for token in words if token.startswith(("http://", "https://")))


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


__all__ = [
    "CURL_DATA_OPTIONS",
    "CURL_VALUE_OPTIONS",
    "HTTP_METHODS",
    "WGET_DATA_PREFIXES",
    "extract_http_urls_from_words",
    "has_capture_flag",
    "infer_http_method",
    "infer_http_method_from_words",
]
