"""Command-position-aware detection of download-to-shell pipelines.

The profile's ``approvals.deny`` list is plain fnmatch over normalized command
text, so a broad glob such as ``*curl*|*sh*`` cannot tell a real
downloaded-content-to-shell pipeline from a benign read-only probe that merely
contains the substring ``sh`` after a pipe (``... | grep -i shop`` or a
``/usr/share`` wordlist path). This module replaces that overbroad floor with a
command-position-aware check built on the bashlex AST: it only fires when a
``curl``/``wget`` command is actually *piped* into a shell executable.
"""

from __future__ import annotations

from .bash_ast import parse_bash_segments

__all__ = ["detect_remote_shell_pipeline"]

# Downloaders whose output is executed when piped into a shell.
_SOURCE_COMMANDS = frozenset({"curl", "wget"})

# Every shell (or scripting host) that executes the bytes it reads on stdin.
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


def detect_remote_shell_pipeline(command: str) -> str | None:
    """Return a block reason when a downloader is piped into a shell, else None."""
    if not isinstance(command, str) or not command.strip():
        return None

    try:
        segments = parse_bash_segments(command)
    except Exception as exc:  # noqa: BLE001 — fail closed on unexpected parser errors
        return f"remote-shell pipeline check failed closed: parser error ({exc})"
    if len(segments) < 2:
        return None

    for index, segment in enumerate(segments):
        if segment.executable not in _SOURCE_COMMANDS:
            continue
        # Walk the pipeline forward: curl | tee out | sh must still be caught.
        current = index
        while current + 1 < len(segments) and segments[current].pipes_into_next:
            nxt = segments[current + 1]
            if nxt.executable in _SHELL_COMMANDS:
                return (
                    f"remote-shell pipeline detected: {segment.executable} piped into "
                    f"{nxt.executable} — downloading and executing a script is blocked"
                )
            current += 1

    return None
