"""Policy for the built-in Hermes terminal tool.

Violin keeps the built-in ``terminal`` tool available for host-local work, but
raw terminal calls must not become an escape hatch around the typed Violin
execution boundary.  This module is intentionally a conservative, pure
classifier: it blocks commands that are clearly target-touching and leaves
ordinary local development/bookkeeping commands available.

The typed ``violin_exec`` and ``violin_exec_burst`` tools remain the authoritative
path for target commands because they carry the engagement, scope, phase, PTT,
hypothesis, history, evidence, and sync arguments needed by the full guard.
"""

from __future__ import annotations

import ast
import contextlib
import ipaddress
import re
from urllib.parse import urlsplit

from ..core.commands.bash_ast import (
    CommandSegment,
    parse_bash_segments,
    split_heredoc_body,
)
from ..core.commands.remote_shell import detect_remote_shell_pipeline
from ..core.commands.targets import KNOWN_FILE_EXTENSIONS

# ---------------------------------------------------------------------------
# Rule Sets & Pattern Definitions
# ---------------------------------------------------------------------------

_SHELL_WRAPPERS = frozenset(
    {"bash", "cmd", "csh", "dash", "fish", "ksh", "powershell", "pwsh", "sh", "tcsh", "zsh"}
)
_PYTHON_INTERPRETERS = frozenset({"py", "python", "python3"})
_SCRIPT_INTERPRETERS = (
    _SHELL_WRAPPERS
    | _PYTHON_INTERPRETERS
    | {
        "node",
        "perl",
        "ruby",
    }
)
_PACKAGE_OR_SOURCE_COMMANDS = frozenset(
    {"cargo", "curl", "fetch", "git", "go", "npm", "pip", "pip3", "pnpm", "uv", "wget", "yarn"}
)
_LOCAL_COMMANDS = frozenset(
    {
        "awk",
        "cat",
        "cmake",
        "cp",
        "date",
        "diff",
        "dir",
        "echo",
        "false",
        "find",
        "grep",
        "head",
        "hermes",
        "ls",
        "make",
        "mkdir",
        "mv",
        "printf",
        "pwd",
        "pytest",
        "rg",
        "ripgrep",
        "rm",
        "sed",
        "sort",
        "tail",
        "touch",
        "true",
        "uniq",
        "wc",
    }
)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_DOMAIN_RE = re.compile(
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"\b(?:https?|ftp|wss?|file)://[^\s'\"<>]+", re.IGNORECASE)
_KNOWN_SOURCE_HOSTS = frozenset(
    {
        "bitbucket.org",
        "crates.io",
        "files.pythonhosted.org",
        "gist.github.com",
        "gist.githubusercontent.com",
        "github.com",
        "gitlab.com",
        "go.dev",
        "objects.githubusercontent.com",
        "proxy.golang.org",
        "pypi.org",
        "raw.githubusercontent.com",
        "registry.npmjs.org",
    }
)
_NETWORK_PATH_RE = re.compile(r"/(?:dev/)?(?:tcp|udp)/", re.IGNORECASE)
_UNC_PATH_RE = re.compile(
    r"(?<![:\w])(?:\\\\|//)(?![./])(?:\[[0-9a-f:]+\]|[a-z0-9][a-z0-9.-]*)(?:[\\/])",
    re.IGNORECASE,
)
_ASSIGNMENT_RE = re.compile(r"(?<![\w])([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['\"]?)([^\s;|&]+)\2")
_NETWORK_COMMANDS = frozenset(
    {
        "curl",
        "ffuf",
        "ftp",
        "gobuster",
        "httpx",
        "hydra",
        "nc",
        "ncat",
        "netcat",
        "nikto",
        "nmap",
        "ping",
        "scp",
        "sftp",
        "socat",
        "sqlmap",
        "ssh",
        "telnet",
        "wget",
    }
)
_NETWORK_MODULE_RE = re.compile(
    r"\b(?:http\.(?:client|server)|requests|httpx|urllib(?:\.request)?|socket(?:server)?|"
    r"scapy|paramiko|aiohttp|asyncssh|curl_cffi|websockets?|ftplib|smtplib|imaplib|poplib|"
    r"telnetlib|xmlrpc\.client|nntplib|asyncio\.open_connection|ssl\.create_connection|"
    r"playwright|selenium|webbrowser|dgram|undici)\b",
    re.IGNORECASE,
)
_HEX_IPV4_RE = re.compile(r"0x[0-9a-f]{7,8}", re.IGNORECASE)
_OBFUSCATED_IP_SKIP_FLAGS = frozenset(
    {
        "-m",
        "--max-time",
        "--connect-timeout",
        "--retry",
        "--retry-delay",
        "--retry-max-time",
        "--speed-time",
        "--speed-limit",
        "--keepalive-time",
        "--expect100-timeout",
        "-i",
        "-W",
        "-c",
        "-t",
        "--timeout",
        "--wait",
        "-o",
        "--output",
    }
)
_UV_RUN_VALUE_FLAGS = frozenset(
    {"--project", "--python", "--with", "--directory", "--env-file", "-p", "-C"}
)
_SUBPROCESS_NETWORK_CALL_RE = re.compile(
    r"\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|pty\.spawn)\b",
    re.IGNORECASE,
)
_PYTHON_NETWORK_IMPORTS = frozenset(
    {
        "aiohttp",
        "asyncssh",
        "ftplib",
        "http.client",
        "http.server",
        "httpx",
        "paramiko",
        "playwright",
        "pwn",
        "requests",
        "scapy",
        "selenium",
        "socket",
        "socketserver",
        "telnetlib",
        "urllib.request",
        "webbrowser",
    }
)


def _head_interpreter(head: str) -> str:
    """Return the interpreter executable of the command consuming a heredoc."""
    try:
        segments = parse_bash_segments(head)
    except Exception:  # noqa: BLE001 — fail closed so heredoc body is still scanned
        return "sh"
    for segment in segments:
        if segment.executable in _SCRIPT_INTERPRETERS:
            return segment.executable
        if (
            segment.executable == "exec"
            and len(segment.words) > 1
            and segment.words[1] in _SCRIPT_INTERPRETERS
        ):
            return segment.words[1]
    return ""


def _python_code_uses_network(code: str) -> bool:
    """True when Python source imports a network client/server or calls urlopen."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return bool(_NETWORK_MODULE_RE.search(code))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if any(
                    name == mod or name.startswith(f"{mod}.") for mod in _PYTHON_NETWORK_IMPORTS
                ):
                    return True
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if any(
                module == mod or module.startswith(f"{mod}.") for mod in _PYTHON_NETWORK_IMPORTS
            ):
                return True
            if module == "http" and any(a.name in {"client", "server"} for a in node.names):
                return True
            if module == "urllib" and any(a.name == "request" for a in node.names):
                return True
        elif isinstance(node, ast.Call):
            func = node.func
            attr = func.attr if isinstance(func, ast.Attribute) else None
            name = func.id if isinstance(func, ast.Name) else None
            if attr in {"urlopen", "create_connection"} or name in {"urlopen", "create_connection"}:
                return True
    return False


_COMMAND_SUBSTITUTION_RE = re.compile(r"\$\(|`")


def _shell_consumes_heredoc(head: str) -> bool:
    """True when the command feeding the here-document is a shell (or exec-to-shell).

    ``bash -s``, ``sh``, ``dash`` etc. read the heredoc body as *executed*
    shell code. ``python3 -`` / ``node -`` treat it as program source whose
    string literals are data, not connection commands.
    """
    try:
        segments = parse_bash_segments(head)
    except Exception:  # noqa: BLE001 — fail closed so heredoc body is still scanned
        return True
    for segment in segments:
        executable = segment.executable
        if executable in _SHELL_WRAPPERS:
            return True
        # ``exec bash``-style wrappers: executable already resolved to the shell.
        if executable in {"exec"} and any(w in _SHELL_WRAPPERS for w in segment.words[1:2]):
            return True
    return False


_LOCAL_FILE_SUFFIXES = KNOWN_FILE_EXTENSIONS


# ---------------------------------------------------------------------------
# Classifier Logic
# ---------------------------------------------------------------------------


def _url_hosts(command: str) -> list[str]:
    hosts: list[str] = []
    for match in _URL_RE.finditer(command):
        try:
            host = urlsplit(match.group(0)).hostname
        except ValueError:
            host = None
        if host:
            hosts.append(host)
    return hosts


def _is_known_source_host(host: str) -> bool:
    normalized = host.lower().rstrip(".")
    return any(
        normalized == known or normalized.endswith(f".{known}") for known in _KNOWN_SOURCE_HOSTS
    )


def _word_is_target_literal(word: str) -> bool:
    """Inspect a single shell word token for an IP address, remote URL, or domain literal."""
    value = word.strip("'\"()[]{}<>,")
    authority = value.rsplit("@", 1)[-1]
    if authority.count(":") == 1:
        authority = authority.split(":", 1)[0]

    if _IPV4_RE.fullmatch(authority):
        return authority not in {"127.0.0.1", "0.0.0.0"}

    with contextlib.suppress(ValueError):
        clean_ip = authority.strip("[]")
        ip_obj = ipaddress.ip_address(clean_ip)
        return not ip_obj.is_loopback and not ip_obj.is_unspecified

    if "://" in value:
        try:
            hostname = urlsplit(value).hostname
            return bool(
                hostname and hostname.lower() not in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
            )
        except ValueError:
            return True

    # Scheme-less IPv4 with path (e.g. ``curl 10.0.0.1/admin``) is still a target literal.
    if "/" in value and not value.startswith(("/", ".")):
        host_part = value.split("/", 1)[0].rsplit("@", 1)[-1]
        if host_part.count(":") == 1:
            host_part = host_part.split(":", 1)[0]
        if _IPV4_RE.fullmatch(host_part) and host_part not in {"127.0.0.1", "0.0.0.0"}:
            return True

    # Paths and ordinary local scripts are not host literals
    if "/" in value or "\\" in value or value.startswith("."):
        return False
    if authority.lower() in {"localhost"}:
        return False
    if any(value.lower().endswith(suffix) for suffix in _LOCAL_FILE_SUFFIXES):
        return False

    return bool(_DOMAIN_RE.fullmatch(authority))


def _has_target_literal_in_segment(seg: CommandSegment) -> bool:
    """Inspect shell arguments extracted from AST."""
    words = seg.words
    executable = seg.executable
    skip_code = (
        executable in _SCRIPT_INTERPRETERS and executable not in _SHELL_WRAPPERS and "-c" in words
    )
    c_index = words.index("-c") if skip_code else -1
    for index, word in enumerate(words):
        if skip_code and index > c_index:
            continue
        if _word_is_target_literal(word):
            return True
    return False


_READ_ONLY_ADMIN_SUBCOMMANDS = frozenset(
    {"check-bootstrap", "check-command", "generate-closeout", "validate-scope"}
)


def _violin_admin_subcommand(seg: CommandSegment) -> str:
    """Return the local Violin administration subcommand, if any."""
    words = seg.words
    script_index = None
    for index, word in enumerate(words):
        script = word.replace("\\", "/").removeprefix("./")
        if script == "scripts/generate-closeout.py" or script.endswith(
            "/scripts/generate-closeout.py"
        ):
            return "generate-closeout"
        if script == "scripts/violin_guard.py" or script.endswith("/scripts/violin_guard.py"):
            script_index = index
            break
    if script_index is None:
        return ""
    # `uv run [--project ...] python scripts/violin_guard.py ...` is the
    # installed runtime's interpreter form; anything else between the
    # launcher and the script is not an administration call.
    launcher_is_python = seg.executable in {"python", "python3"} or (
        seg.executable.startswith("python3.")
    )
    prev_leaf = (
        words[script_index - 1].replace("\\", "/").rsplit("/", 1)[-1] if script_index > 0 else ""
    )
    launcher_is_uv_run = (
        seg.executable == "uv"
        and "run" in words[:script_index]
        and (prev_leaf in {"python", "python3"} or prev_leaf.startswith("python3."))
    )
    if not (launcher_is_python or launcher_is_uv_run):
        return ""
    return words[script_index + 1] if script_index + 1 < len(words) else ""


def _dynamic_init_host(seg: CommandSegment) -> bool:
    """Reject host indirection while allowing variables in local path arguments."""
    words = seg.words
    for index, word in enumerate(words):
        if word == "--host" and index + 1 < len(words):
            return "$" in words[index + 1] or "`" in words[index + 1]
        if word.startswith("--host="):
            host = word.partition("=")[2]
            return "$" in host or "`" in host
    return False


def _segment_runs_python(seg: CommandSegment) -> bool:
    """Return True when a command segment directly or via ``uv run`` launches Python."""
    if seg.executable.startswith("python") or seg.executable == "py":
        return True
    if seg.executable == "uv" and "run" in seg.words[1:]:
        run_idx = seg.words.index("run", 1)
        skip_next = False
        for token in seg.words[run_idx + 1 :]:
            if skip_next:
                skip_next = False
                continue
            if token in _UV_RUN_VALUE_FLAGS:
                skip_next = True
                continue
            if token.startswith("-"):
                continue
            base = token.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
            return base.startswith("python") or base == "py"
    return False


def _is_local_package_import_check(seg: CommandSegment) -> bool:
    """Return True if command is a local package availability probe (e.g. python3 -c 'import requests')."""
    if _url_hosts(seg.raw_text) or _IPV4_RE.search(seg.raw_text):
        return False
    if not _segment_runs_python(seg) or "-c" not in seg.words:
        return False
    index = seg.words.index("-c") + 1
    if index >= len(seg.words):
        return False
    try:
        body = ast.parse(seg.words[index]).body
    except SyntaxError:
        return False
    return bool(body) and all(isinstance(node, ast.Import | ast.ImportFrom) for node in body)


def _iter_host_candidate_words(words: list[str]) -> list[str]:
    """Return argument tokens excluding known non-host option values."""
    candidates: list[str] = []
    skip_next = False
    for word in words[1:]:
        if skip_next:
            skip_next = False
            continue
        if word in _OBFUSCATED_IP_SKIP_FLAGS:
            skip_next = True
            continue
        if "=" in word and word.split("=", 1)[0] in _OBFUSCATED_IP_SKIP_FLAGS:
            continue
        candidates.append(word)
    return candidates


def _parse_inet_aton_part(part: str) -> tuple[int, bool] | None:
    """Parse one inet_aton numeric component into ``(value, is_obfuscated_radix)``."""
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
        return int(part, 16), True
    if re.fullmatch(r"0[0-7]+", part):
        return int(part, 8), True
    if re.fullmatch(r"0|[1-9][0-9]*", part):
        return int(part, 10), False
    return None


def _word_is_obfuscated_ip(word: str) -> bool:
    """Detect hex, decimal-integer, octal, or shortened IPv4 literals passed to network tools."""
    value = word.strip("'\"()[]{}<>,")
    if "://" in value:
        try:
            authority = urlsplit(value).hostname or ""
        except ValueError:
            return True
    else:
        if value.startswith(("/", ".")):
            return False
        authority = value.split("/", 1)[0].rsplit("@", 1)[-1]
        if authority.count(":") == 1:
            authority = authority.split(":", 1)[0]
    if _HEX_IPV4_RE.fullmatch(authority):
        return True
    parts = authority.split(".")
    if len(parts) not in {1, 2, 3, 4}:
        return False
    parsed = [_parse_inet_aton_part(part) for part in parts]
    if any(item is None for item in parsed):
        return False
    values = [item for item in parsed if item is not None]
    if len(values) == 1:
        val, _is_obf = values[0]
        return 2**24 <= val <= 2**32 - 1
    if len(values) == 2:
        (a, _), (b, _) = values
        return 0 <= a <= 255 and 0 <= b <= 2**24 - 1
    if len(values) == 3:
        (a, _), (b, _), (c, _) = values
        return 0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 2**16 - 1
    return all(0 <= v <= 255 for v, _ in values) and any(obf for _, obf in values)


def _python_invokes_network_tool(seg: CommandSegment) -> bool:
    """Detect Python -c snippets launching a network CLI binary via subprocess/os.system."""
    if not _segment_runs_python(seg) or "-c" not in seg.words:
        return False
    index = seg.words.index("-c") + 1
    if index >= len(seg.words):
        return False
    code = seg.words[index]
    if not _SUBPROCESS_NETWORK_CALL_RE.search(code):
        return False
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for token in node.value.strip().split():
                cleaned = token.strip("'\"").rsplit("/", 1)[-1].lower()
                if cleaned in _NETWORK_COMMANDS:
                    return True
    return False


def _block_terminal_segment(seg: CommandSegment) -> str | None:
    segment_text = seg.raw_text
    executable = seg.executable

    if _NETWORK_PATH_RE.search(segment_text):
        return _message("network socket path detected in the raw terminal command")
    if _UNC_PATH_RE.search(segment_text):
        return _message("UNC or network-share path detected in the raw terminal command")

    admin_subcommand = _violin_admin_subcommand(seg)
    if admin_subcommand == "init-engagement":
        if _COMMAND_SUBSTITUTION_RE.search(segment_text) or _dynamic_init_host(seg):
            return _message(
                "dynamic init-engagement host detected; pass --host directly without "
                "shell or file indirection"
            )
        return None
    if admin_subcommand in _READ_ONLY_ADMIN_SUBCOMMANDS:
        # Read-only diagnostics are parsed and evaluated, never executed, so a
        # target literal in their arguments cannot reach the network.
        return None

    if executable in _PYTHON_INTERPRETERS and "-c" in seg.words:
        c_index = seg.words.index("-c") + 1
        if (
            c_index < len(seg.words)
            and not _is_local_package_import_check(seg)
            and _python_code_uses_network(seg.words[c_index])
        ):
            return _message("network-capable Python primitive detected in the raw terminal command")

    if (
        (executable in _SCRIPT_INTERPRETERS or _segment_runs_python(seg))
        and _NETWORK_MODULE_RE.search(segment_text)
        and not _is_local_package_import_check(seg)
    ):
        return _message("network-capable script primitive detected in the raw terminal command")

    if _python_invokes_network_tool(seg):
        return _message("script invokes a network CLI binary in the raw terminal command")

    if executable in _NETWORK_COMMANDS and any(
        _word_is_obfuscated_ip(word) for word in _iter_host_candidate_words(seg.words)
    ):
        return _message("obfuscated IP literal detected in a raw network command")

    if executable in _NETWORK_COMMANDS and any(
        "$" in word or "`" in word for word in seg.words[1:]
    ):
        return _message("dynamic target expansion detected in a raw network command")

    # Package/source retrieval is allowed for local setup (for example git
    # clone or pip install).  URLs and host literals in all other commands are
    # treated as target interaction and must use the typed guard.
    is_source_command = executable in _PACKAGE_OR_SOURCE_COMMANDS
    url_hosts = _url_hosts(segment_text)
    if not is_source_command and executable not in _LOCAL_COMMANDS and url_hosts:
        return _message("URL detected in a non-local raw terminal command: " + ", ".join(url_hosts))

    # Public package/source URLs are host-local setup, not assessment traffic.
    # Keep numeric authorities conservative: a clone/install from an IP may be
    # an engagement target and must go through the typed guard.
    if (
        is_source_command
        and url_hosts
        and all(_is_known_source_host(host) for host in url_hosts)
        and not _IPV4_RE.search(segment_text)
        and not any(_word_is_target_literal(word) and "://" not in word for word in seg.words[1:])
    ):
        return None

    # Read-only, host-local index lookups such as ``searchsploit <keyword>`` bind
    # no port and touch no target: they are admitted here as ordinary non-local
    # commands precisely because they are *not* in ``_LOCAL_COMMANDS``. Keeping
    # them out of that set is deliberate, because it leaves every target literal
    # in their arguments (an IP, domain, or URL) subject to the check below, so
    # the target-touching admission rule is never weakened. The native runtime's
    # foreground ``server``/``watch`` heuristic can still refuse the raw terminal
    # form; ``skills/pentest/playbooks/tools.md`` documents the admitted form to
    # use instead.
    if executable not in _LOCAL_COMMANDS and _has_target_literal_in_segment(seg):
        return _message("target host literal detected in the raw terminal command")

    return None


def block_terminal_command(command: str) -> str | None:
    """Return a block message for clearly target-touching raw terminal calls."""
    if not isinstance(command, str) or not command.strip():
        return None

    # Unconditional floor: a downloader piped into any shell (or an alternate,
    # wrapped, quoted, or full-path shell) executes remote code. This runs first
    # and is command-position aware, so benign discovery/benign pipes that merely
    # contain "sh" after a pipe are still admitted.
    remote_shell = detect_remote_shell_pipeline(command)
    if remote_shell:
        return _message(remote_shell)

    # A shell fed by a here-document executes the body: scan it as its own
    # command. For Python heredocs, inspect imports/calls via AST so string
    # payload URLs stay allowed while network-client code is blocked.
    head, body = split_heredoc_body(command)
    if body is not None:
        if _shell_consumes_heredoc(head):
            message = block_terminal_command(body)
            if message:
                return message
        else:
            interp = _head_interpreter(head)
            runs_python = interp in _PYTHON_INTERPRETERS or any(
                _segment_runs_python(seg) for seg in parse_bash_segments(head)
            )
            if runs_python and (
                _python_code_uses_network(body) or _SUBPROCESS_NETWORK_CALL_RE.search(body)
            ):
                return _message("network-capable Python primitive detected in raw terminal heredoc")
            if (
                interp in _SCRIPT_INTERPRETERS
                and not runs_python
                and _NETWORK_MODULE_RE.search(body)
            ):
                return _message("network-capable script primitive detected in raw terminal heredoc")

    segments = parse_bash_segments(command)
    tainted_variables = {
        name
        for segment in segments
        for name, value in segment.assignments
        if _word_is_target_literal(value)
    }
    segments = parse_bash_segments(command)
    if any(seg.executable in {"xargs", "parallel"} for seg in segments) and any(
        _has_target_literal_in_segment(seg) for seg in segments
    ):
        return _message("piped target host literal passed to xargs/parallel in raw terminal")
    for segment in segments:
        if (
            tainted_variables
            and segment.executable not in _LOCAL_COMMANDS
            and any(
                re.search(rf"\$(?:{{{re.escape(name)}}}|{re.escape(name)}\b)", segment.raw_text)
                for name in tainted_variables
            )
        ):
            return _message("target-bearing shell variable used by a non-local command")
        if message := _block_terminal_segment(segment):
            return message
    return None


def _message(reason: str) -> str:
    return (
        "RAW TERMINAL TARGET EXECUTION BLOCKED by Violin: "
        f"{reason}. Use `violin_exec` or `violin_exec_burst` to run on the engagement backend (typed tool wrappers)"
        "for any target command so scope, phase, PTT, hypotheses, history, "
        "evidence, and sync gates are enforced. The built-in terminal remains "
        "available for host-local preparation and bookkeeping."
    )


__all__ = ["block_terminal_command"]
