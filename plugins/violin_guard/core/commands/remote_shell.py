"""Command-position-aware detection of download-to-shell pipelines.

The profile's ``approvals.deny`` list is plain fnmatch over normalized command
text, so a broad glob such as ``*curl*|*sh*`` cannot tell a real
downloaded-content-to-shell pipeline from a benign read-only probe that merely
contains the substring ``sh`` after a pipe (``... | grep -i shop`` or a
``/usr/share`` wordlist path).  This module replaces that overbroad floor with a
command-position-aware check built on the bashlex AST: it only fires when a
``curl``/``wget`` command is actually *piped* into a shell executable.

Benign tool discovery (``command -v curl | head -n 1; ls /usr/share/wordlists``)
and benign pipes (``curl https://example.invalid/x | grep -i shop``) are
admitted. Direct, alternate-shell, quoted, escaped and wrapped
(``sudo``/``env``/``exec``/``nohup``/``setsid``/``time``/``command`` or a full
path such as ``/bin/bash``) curl/wget-to-shell pipelines are still detected.
"""

from __future__ import annotations

import re

from .bash_ast import CommandSegment, parse_bash_segments

__all__ = ["detect_remote_shell_pipeline"]

# Downloaders whose output is executed when piped into a shell.
_SOURCE_COMMANDS = frozenset({"curl", "wget"})

# Every shell (or scripting host) that executes the bytes it reads on stdin.
# ``cmd``/``powershell``/``pwsh`` come from the Windows surface; ``iex`` /
# ``invoke-expression`` are the PowerShell download cradle evaluators.
_SHELL_COMMANDS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "ksh93",
        "csh",
        "tcsh",
        "fish",
        "powershell",
        "pwsh",
        "cmd",
        "iex",
        "invoke-expression",
    }
)

# Transparency wrappers that may precede the real command. The wrapper's own
# flags/assignments are skipped so ``sudo -E bash`` and ``env FOO=bar sh`` still
# resolve to their shell.
_WRAPPER_COMMANDS = frozenset(
    {"command", "env", "exec", "nice", "nohup", "setsid", "sudo", "time", "timeout"}
)

_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PIPE_RE = re.compile(r"(?<!\|)\|(?!\|)")


_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:\\")
_ESCAPED_CHAR_RE = re.compile(r"\\(.)")


def _canonical_name(token: str) -> str:
    """Return a bare, lower-case command name from one shell word.

    Handles quotes (``"curl"``), a full path (``/usr/bin/curl`` or
    ``C:\\Windows\\System32\\curl.exe``), a Windows executable suffix
    (``curl.exe``), and shell backslash escaping (``c\\url``, ``s\\h``).
    """
    cleaned = token.strip().strip("'\"")
    if _WINDOWS_PATH_RE.match(cleaned):
        base = cleaned.rsplit("\\", 1)[-1]
    else:
        cleaned = _ESCAPED_CHAR_RE.sub(r"\1", cleaned)
        base = cleaned.rsplit("/", 1)[-1]
    if base.lower().endswith(".exe"):
        base = base[:-4]
    return base.lower()


def _resolve_effective_command(words: list[str]) -> str:
    """Resolve the real command a segment runs, skipping transparency wrappers.

    ``sudo bash`` -> ``bash``; ``env FOO=bar sh`` -> ``sh``; ``nohup curl ...``
    -> ``curl``; ``/usr/bin/curl`` -> ``curl``; ``timeout 30 bash`` -> ``bash``.
    """
    index = 0
    while index < len(words):
        token = words[index]
        name = _canonical_name(token)
        if not name:
            index += 1
            continue
        if name in _WRAPPER_COMMANDS:
            wrapper = name
            index += 1
            # Skip the wrapper's own flags and leading VAR=value assignments.
            while index < len(words):
                following = words[index].strip().strip("'\"")
                if following.startswith("-") or _ASSIGNMENT_RE.match(following):
                    index += 1
                    continue
                if wrapper == "timeout" and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", following):
                    index += 1
                    continue
                break
            continue
        return name
    return ""


def _segment_positions(command: str, segments: list[CommandSegment]) -> list[tuple[int, int]]:
    """Locate each segment's raw text in ``command`` so the operator between two
    adjacent segments (``|`` vs ``&&``/``;``) can be inspected."""
    positions: list[tuple[int, int]] = []
    cursor = 0
    for segment in segments:
        text = segment.raw_text
        start = command.find(text, cursor) if text else -1
        if start < 0 and text:
            start = command.find(text)
        if start < 0:
            start = cursor
        end = start + len(text)
        positions.append((start, end))
        cursor = max(end, cursor)
    return positions


def _is_pipeline_operator(
    command: str, positions: list[tuple[int, int]], left: int, right: int
) -> bool:
    """True when a bare ``|`` separates segment ``left`` from segment ``right``."""
    between = command[positions[left][1] : positions[right][0]]
    return bool(_PIPE_RE.search(between))


def detect_remote_shell_pipeline(command: str) -> str | None:
    """Return a block reason when a downloader is piped into a shell, else None.

    Command-position aware: a pipe from ``curl``/``wget`` into a shell command is
    required, so benign discovery and benign pipes are admitted.
    """
    if not isinstance(command, str) or not command.strip():
        return None

    try:
        segments = parse_bash_segments(command)
    except Exception:  # noqa: BLE001 — the parser must never fail-open into an unhandled error
        return None
    if len(segments) < 2:
        return None

    names = [_resolve_effective_command(segment.words) for segment in segments]
    positions = _segment_positions(command, segments)

    for index, name in enumerate(names):
        if name not in _SOURCE_COMMANDS:
            continue
        # Walk the pipeline forward: curl | tee out | sh must still be caught.
        following = index + 1
        while following < len(segments):
            if not _is_pipeline_operator(command, positions, following - 1, following):
                break
            if names[following] in _SHELL_COMMANDS:
                return (
                    f"remote-shell pipeline detected: {name} piped into "
                    f"{names[following]} — downloading and executing a script is blocked"
                )
            following += 1

    return None
