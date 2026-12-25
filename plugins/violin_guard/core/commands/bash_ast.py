"""Bash AST parsing powered by bashlex."""

from __future__ import annotations

import contextlib
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

import bashlex
import bashlex.ast
import bashlex.errors

# bashlex raises these on input it cannot parse. Callers deliberately fall back to a
# naive word split rather than failing the command: an unparseable line must still be
# classified by the terminal policy gate, because a parse error is not a safe default.
# A syntax error arrives as ParsingError, but a construct bashlex recognises and has
# not implemented - arithmetic expansion, $((...)) - arrives as NotImplementedError.
# Both are the parser declining the input, so both must take the same fallback.
_BASH_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    bashlex.errors.ParsingError,
    NotImplementedError,
)

# Interpreters whose -c / -e argument is a nested script whose tokens are
# executed and therefore ARE connection targets (unlike quoted text labels).
_INTERPRETER_CODE_FLAGS: dict[str, tuple[str, ...]] = {
    "bash": ("-c",),
    "sh": ("-c",),
    "zsh": ("-c",),
    "dash": ("-c",),
    "ksh": ("-c",),
    "python": ("-c", "-e"),
    "python3": ("-c", "-e"),
    "python2": ("-c", "-e"),
    "node": ("-e",),
    "perl": ("-e",),
    "ruby": ("-e",),
    "php": ("-r",),
    "awk": ("-f",),
}

# Transparency wrappers that may precede the real command.
_WRAPPER_COMMANDS = frozenset(
    {"command", "env", "exec", "nice", "nohup", "setsid", "sudo", "time", "timeout"}
)

_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:\\")
_ESCAPED_CHAR_RE = re.compile(r"\\(.)")
_PIPE_OP_RE = re.compile(r"(?<!\|)\|(?!\|)")
_TIMEOUT_DURATION_RE = re.compile(r"\d+(?:\.\d+)?[smhd]?")


def canonical_command_name(token: str) -> str:
    """Return a bare, lower-case command name from one shell word.

    Handles quotes (``"curl"``), full paths (``/usr/bin/curl`` or
    ``C:\\Windows\\System32\\curl.exe``), Windows ``.exe`` suffix, and backslash
    escaping (``c\\url``, ``s\\h``).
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


def resolve_effective_command(words: list[str]) -> str:
    """Resolve the real command a segment runs, skipping transparency wrappers.

    ``sudo -E bash`` -> ``bash``; ``env FOO=bar sh`` -> ``sh``; ``nohup curl ...``
    -> ``curl``; ``/usr/bin/curl`` -> ``curl``; ``timeout 30 bash`` -> ``bash``.
    """
    index = 0
    while index < len(words):
        token = words[index]
        if (
            "=" in token
            and not token.startswith("-")
            and not token.startswith("/")
            and _ASSIGNMENT_RE.match(token)
        ):
            index += 1
            continue
        name = canonical_command_name(token)
        if not name:
            index += 1
            continue
        if name in _WRAPPER_COMMANDS:
            wrapper = name
            index += 1
            while index < len(words):
                following = words[index].strip().strip("'\"")
                if following.startswith("-") or _ASSIGNMENT_RE.match(following):
                    index += 1
                    continue
                if wrapper == "timeout" and _TIMEOUT_DURATION_RE.fullmatch(following):
                    index += 1
                    continue
                break
            continue
        return name
    return ""


@dataclass
class CommandSegment:
    raw_text: str
    words: list[str] = field(default_factory=list)
    executable: str = ""
    redirects: list[str] = field(default_factory=list)
    span: tuple[int, int] | None = None
    next_operator: str = ""
    in_substitution: bool = False
    stderr_redirected: bool = False
    assignments: list[tuple[str, str]] = field(default_factory=list)

    @property
    def pipes_into_next(self) -> bool:
        """True when stdout is piped directly into the following segment."""
        return bool(_PIPE_OP_RE.search(self.next_operator))


# A here-document redirect (<<[-]TAG ... TAG). bashlex cannot parse heredoc
# bodies (it raises "here-document ... delimited by end-of-file"), so callers
# fall back to naive whitespace splitting — where URLs and host literals in
# the *payload text* are misread as connection targets. Match the redirect
# operator + tag on a logical first line; the body follows on later lines.
_HEREDOC_RE = re.compile(r"<<-?\s*(?P<q>['\"]?)(?P<tag>[A-Za-z_][A-Za-z0-9_]*)(?P=q)")


def split_heredoc_body(command: str) -> tuple[str, str | None]:
    """Split a command into (executable text, heredoc body) when it carries one.

    The returned executable text keeps the redirect operator and tag but drops
    the body, so downstream tokenizers never see payload text as executed
    tokens. Returns (command, None) when no heredoc is present or the body is
    unterminated (caller keeps the original so nothing silently whitelists).
    """
    match = _HEREDOC_RE.search(command)
    if not match:
        return command, None
    # Only a redirect on the first logical line opens a heredoc body.
    if "\n" in command[: match.start()]:
        return command, None
    tag = match.group("tag")
    body_start = command.find("\n", match.end())
    if body_start == -1:
        return command, None
    body = command[body_start + 1 :]
    end_re = re.compile(rf"^[ \t]*{re.escape(tag)}[ \t]*$", re.MULTILINE)
    end = end_re.search(body)
    if not end:
        return command, None
    body_text = body[: end.start()]
    remainder = body[end.end() :]
    # Keep an empty, terminated heredoc so bashlex can still parse commands
    # following the payload. An unterminated redirect consumed the remainder.
    head = command[: match.end()] + "\n" + tag + "\n" + remainder.lstrip("\n")
    return head.strip("\n"), body_text


class _WordCollector(bashlex.ast.nodevisitor):
    """Collect word and redirect target tokens from an AST subtree."""

    def __init__(self) -> None:
        self.words: list[str] = []

    def visitcommandsubstitution(self, n: Any, command: Any) -> bool:
        return False

    def visitword(self, n: Any, word: str) -> None:
        self.words.append(word)

    def visitredirect(self, n: Any, input: Any, type: str, output: Any, heredoc: Any) -> None:
        if hasattr(output, "word"):
            self.words.append(output.word)


class _CommandVisitor(bashlex.ast.nodevisitor):
    """Traverse bashlex AST nodes to extract command segments and word tokens."""

    def __init__(self, command: str):
        self.command = command
        self.segments: list[CommandSegment] = []
        self._segment_scopes: list[tuple[int, ...]] = []
        self.words: list[str] = []
        self._scope_stack: list[int] = []
        self._next_scope_id = 1

    def visitcommandsubstitution(self, node: Any, command: Any) -> bool:
        scope_id = self._next_scope_id
        self._next_scope_id += 1
        self._scope_stack.append(scope_id)
        try:
            self.visit(command)
        finally:
            self._scope_stack.pop()
        return False

    def visitcommand(self, node: Any, parts: list[Any]) -> None:
        start, end = int(node.pos[0]), int(node.pos[1])
        segment_text = self.command[start:end]

        collector = _WordCollector()
        redirects: list[str] = []
        assignments: list[tuple[str, str]] = []
        stderr_redirected = False
        for part in parts:
            kind = getattr(part, "kind", None)
            if kind == "assignment":
                word = str(getattr(part, "word", ""))
                match = _ASSIGNMENT_RE.match(word)
                if match:
                    assignments.append((match.group(1), match.group(2).strip("'\"")))
            elif kind == "redirect":
                redir_input = getattr(part, "input", None)
                redir_type = str(getattr(part, "type", "") or "")
                if redir_input == 2 or redir_type in {"&>", "&>>"}:
                    stderr_redirected = True
                output = getattr(part, "output", None)
                if hasattr(output, "word"):
                    redirects.append(str(output.word))
            collector.visit(part)
        words = collector.words
        self.words.extend(words)

        executable = resolve_effective_command(words)
        self.segments.append(
            CommandSegment(
                raw_text=segment_text,
                words=words,
                executable=executable,
                redirects=redirects,
                span=(start, end),
                in_substitution=bool(self._scope_stack),
                stderr_redirected=stderr_redirected,
                assignments=assignments,
            )
        )
        self._segment_scopes.append(tuple(self._scope_stack))
        self._visit_interpreter_code(words, executable)

    def finalize_operators(self) -> None:
        """Populate ``next_operator`` between consecutive AST segments in the same scope."""
        for index, current in enumerate(self.segments[:-1]):
            scope = self._segment_scopes[index]
            if current.span is None:
                continue
            for nxt_index in range(index + 1, len(self.segments)):
                if self._segment_scopes[nxt_index] != scope:
                    continue
                nxt = self.segments[nxt_index]
                if nxt.span is not None and nxt.span[0] >= current.span[1]:
                    current.next_operator = self.command[current.span[1] : nxt.span[0]]
                    if "|&" in current.next_operator:
                        current.stderr_redirected = True
                break

    def _visit_interpreter_code(self, words: list[str], executable: str) -> None:
        """Recurse into interpreter -c / -e arguments so their executed
        tokens (e.g. /dev/tcp/...) are still treated as connection targets,
        while quoted text labels (echo '=== SSRF 1.2.3.4 ===') stay atomic.
        Only words are collected — no nested CommandSegments are appended."""
        for flag in _INTERPRETER_CODE_FLAGS.get(executable, ()):
            if flag in words:
                idx = words.index(flag)
                if idx + 1 < len(words):
                    code = words[idx + 1].strip()
                    if code:
                        with contextlib.suppress(_BASH_PARSE_ERRORS):
                            collector = _WordCollector()
                            for child in bashlex.parse(code):
                                collector.visit(child)
                            self.words.extend(collector.words)
                break


# A command the AST parser declines still has to yield its contained commands:
# ``for i in 1 2 3; do n=$((i+1)); curl "$B/items/$n"; done`` is one unparseable
# unit, but the loop body holds the requests. Splitting on control operators and
# block keywords keeps ``for`` from becoming the executable of the whole script,
# which would hide every command inside it from the callers that classify
# commands and correlate requests.
_FALLBACK_BREAKS: frozenset[str] = frozenset(
    {";", "&&", "||", "|", "|&", "&", "do", "then", "else", "elif", "fi", "done", "esac"}
)


def _fallback_tokens(command: str) -> list[str]:
    """Tokenise without an AST, keeping shell operators as their own tokens."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        return command.split()


def _segment_from_words(words: list[str], next_operator: str = "") -> list[CommandSegment]:
    if not words:
        return []
    assignments: list[tuple[str, str]] = []
    for word in words:
        match = _ASSIGNMENT_RE.match(word)
        if not match or word.startswith("-"):
            break
        assignments.append((match.group(1), match.group(2).strip("'\"")))
    return [
        CommandSegment(
            raw_text=" ".join(words),
            words=list(words),
            executable=resolve_effective_command(words),
            next_operator=next_operator,
            stderr_redirected="|&" in next_operator
            or any(token.startswith(("2>", "2>&", "&>")) for token in words),
            assignments=assignments,
        )
    ]


def _fallback_segments(command: str) -> list[CommandSegment]:
    """Best-effort segments for a command the AST parser declined."""
    segments: list[CommandSegment] = []
    words: list[str] = []
    for token in _fallback_tokens(command):
        if token in _FALLBACK_BREAKS:
            segments.extend(_segment_from_words(words, next_operator=token))
            words = []
            continue
        words.append(token)
    segments.extend(_segment_from_words(words))
    return segments


def parse_bash_segments(command: str) -> list[CommandSegment]:
    """Parse shell command into AST segments using bashlex.

    Heredoc bodies are stripped before parsing: bashlex cannot parse
    here-documents (it raises "here-document ... delimited by end-of-file"),
    which would otherwise drop the caller into the naive whitespace-split
    fallback where payload URLs are misread as connection targets.
    """
    if not command or not command.strip():
        return []
    if _HEREDOC_RE.search(command):
        command, _body = split_heredoc_body(command)

    with contextlib.suppress(_BASH_PARSE_ERRORS):
        nodes = bashlex.parse(command)
        visitor = _CommandVisitor(command)
        for node in nodes:
            visitor.visit(node)
        if visitor.segments:
            visitor.finalize_operators()
            return visitor.segments

    segments = _fallback_segments(command)
    if segments:
        return segments

    words = command.split()
    return [
        CommandSegment(
            raw_text=command,
            words=words,
            executable=resolve_effective_command(words),
        )
    ]


def extract_all_command_words(command: str) -> list[str]:
    """Extract all word tokens across subcommands, pipelines, and subshells via bashlex AST."""
    if not command or not command.strip():
        return []
    if _HEREDOC_RE.search(command):
        command, _body = split_heredoc_body(command)

    with contextlib.suppress(_BASH_PARSE_ERRORS):
        nodes = bashlex.parse(command)
        visitor = _CommandVisitor(command)
        for node in nodes:
            visitor.visit(node)
        if visitor.words:
            all_words: list[str] = []
            for word in visitor.words:
                cleaned = word.strip("'\"`")
                if cleaned:
                    all_words.append(cleaned)
                    if any(char in cleaned for char in (";", "|", "&", ">", "<")):
                        for sub in re.split(r"[;|&><]+", cleaned):
                            sub_clean = sub.strip("'\"` \t")
                            if sub_clean:
                                all_words.append(sub_clean)
            return list(dict.fromkeys(all_words))

    try:
        return list(dict.fromkeys(shlex.split(command, posix=True)))
    except ValueError:
        return list(dict.fromkeys(command.split()))


__all__ = [
    "CommandSegment",
    "canonical_command_name",
    "extract_all_command_words",
    "parse_bash_segments",
    "resolve_effective_command",
    "split_heredoc_body",
]
