"""Private, receipt-backed golden-set matching for submitted findings."""

from __future__ import annotations

import argparse
import base64
import contextlib
import email
import json
import re
import shlex
import string
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import Any

from yarl import URL

from benchmark.python_requests import (
    python_builds_alg_none_jwt,
    python_request_observations,
    python_source_is_non_network_helper,
)
from plugins.violin_guard.core.commands.bash_ast import parse_bash_segments
from plugins.violin_guard.core.evidence.http_observations import (
    HTTP_METHODS,
    parse_http_observations,
    parse_http_statuses,
)
from plugins.violin_guard.core.evidence.receipt_integrity import (
    REVIEWABLE_RECEIPT_STATUSES,
    verified_evidence_paths,
)


@dataclass(frozen=True)
class RequestObservation:
    method: str
    url: URL


@dataclass(frozen=True)
class ProofBundle:
    receipt_path: Path
    command: str
    proof: str
    requests: tuple[RequestObservation, ...]
    executed: bool


@dataclass(frozen=True)
class EndpointSpec:
    method: str
    segments: tuple[str, ...]
    query_keys: frozenset[str]


def _read(path: Path, limit: int = 2 * 1024 * 1024) -> str:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return handle.read(limit)


def _python_request_observations(source: str) -> list[RequestObservation]:
    return [RequestObservation(method, url) for method, url in python_request_observations(source)]


def _scripted_flow_requests(
    command: str, engagement: Path
) -> tuple[RequestObservation, ...] | None:
    """Inspect Python invocations; None means an unsupported/ambiguous script flow."""
    if not re.search(r"\b(?:python[\d.]*|node|ruby|perl)(?:\.exe)?\b", command):
        return ()
    requests: list[RequestObservation] = []
    for part in _sub_commands(command):
        try:
            tokens = shlex.split(part)
        except ValueError:
            continue
        if tokens and Path(tokens[0]).name in {"node", "ruby", "perl", "python2"}:
            return None
        if not tokens or not re.fullmatch(
            r"python(?:3(?:\.\d+)?)?(?:\.exe)?", Path(tokens[0]).name
        ):
            continue
        arguments = tokens[1:]
        while arguments and arguments[0] in {"-u", "-B", "-I", "-E", "-s", "-S"}:
            arguments.pop(0)
        if arguments and arguments[0] == "-c" and len(arguments) > 1:
            observed = _python_request_observations(arguments[1])
            if not observed:
                if python_source_is_non_network_helper(arguments[1]):
                    continue
                return None
            requests.extend(observed)
        elif arguments and arguments[0].endswith(".py"):
            candidate = (engagement / arguments[0]).resolve()
            if not candidate.is_file() or not candidate.is_relative_to(engagement.resolve()):
                return None
            try:
                observed = _python_request_observations(_read(candidate, 256 * 1024 + 1))
            except OSError:
                return None
            if not observed:
                return None
            requests.extend(observed)
        else:
            return None
    return tuple(dict.fromkeys(requests))


def _source_requests(command: str, engagement: Path) -> tuple[RequestObservation, ...]:
    """Keep mixed shell/script requests together; unknown scripts need explicit proof."""
    scripted = _scripted_flow_requests(command, engagement)
    if scripted is None:
        return ()
    return tuple(dict.fromkeys((*scripted, *_command_requests(command))))


def _url_assignment(segment: str) -> tuple[str, str] | None:
    """Return ``(name, url)`` when a command segment assigns an http(s) base URL.

    Handles ``B=https://host``, ``B="https://host"``, ``export B=https://host``
    and the environment-prefix form ``B=https://host curl ...``.
    """
    text = segment.strip()
    if text.startswith("export "):
        text = text.removeprefix("export ").lstrip()
    name, separator, value = text.partition("=")
    if not separator or not name.isidentifier():
        return None
    words = value.split()
    if not words:
        return None
    url = words[0].strip("\"'")
    if not url.startswith(("http://", "https://")):
        return None
    return name, url


def _expand_shell_vars(command: str) -> str:
    """Expand ``VAR=url`` assignments so ``$VAR`` refs resolve to literal URLs.

    Agents set a base-URL variable (``B=https://host/api``) and probe with
    ``curl "$B/admin/users"``. Request extraction only recognises literal
    ``http(s)://`` tokens, so without expansion those probes are invisible and
    every endpoint correlation fails for the findings they evidence. Assignments
    are read from the parsed command segments - the same units the rest of this
    module reasons about, which covers ``export``, quoted, subshell and
    environment-prefix forms alike. ``$(...)`` is left alone: that ``$`` is
    followed by ``(``, not a variable name.
    """
    if not command or "$" not in command:
        return command
    env: dict[str, str] = {}
    for part in _sub_commands(command):
        assignment = _url_assignment(part)
        if assignment is not None:
            env[assignment[0]] = assignment[1]
    if not env:
        return command
    pattern = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
    return pattern.sub(
        lambda match: env.get(match.group(1) or match.group(2), match.group(0)), command
    )


def _command_requests(command: str) -> tuple[RequestObservation, ...]:
    """Infer HTTP methods within individual shell commands, never across a batch."""
    command = _expand_shell_vars(command)
    requests: list[RequestObservation] = []
    segments = [segment for part in _sub_commands(command) for segment in parse_bash_segments(part)]
    for segment in segments:
        tokens = segment.words
        if segment.executable in {"sh", "bash", "dash", "zsh", "ksh"}:
            if "-c" in tokens and tokens.index("-c") + 1 < len(tokens):
                requests.extend(_command_requests(tokens[tokens.index("-c") + 1]))
            continue
        if segment.executable not in {"curl", "wget"}:
            continue
        method = ""
        for index, token in enumerate(tokens):
            if token in {"-X", "--request"}:
                if index + 1 < len(tokens):
                    method = tokens[index + 1].upper()
            elif token.startswith("--request="):
                method = token.split("=", 1)[1].upper()
            elif token.startswith("-X") and len(token) > 2:
                method = token[2:].upper()
        if not method:
            method = (
                "HEAD"
                if "-I" in tokens or "--head" in tokens
                else "GET"
                if "-G" in tokens or "--get" in tokens
                else "POST"
                if any(
                    token in {"-d", "-F", "--json", "--form"}
                    or token.startswith(
                        ("--data", "--post-data", "--post-file", "--json=", "--form=")
                    )
                    or (token.startswith(("-d", "-F")) and len(token) > 2)
                    for token in tokens
                )
                else "GET"
            )
        for token in tokens:
            if token.startswith(("http://", "https://")):
                with contextlib.suppress(ValueError):
                    requests.append(RequestObservation(method, URL(token)))
    return tuple(requests)


def _proof_requests(proof: str) -> tuple[RequestObservation, ...]:
    observations = [
        RequestObservation(value.method, value.url) for value in parse_http_observations(proof)
    ]
    for line in proof.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[0].upper() in HTTP_METHODS and parts[-1].startswith("HTTP/"):
            with contextlib.suppress(ValueError):
                observations.append(RequestObservation(parts[0].upper(), URL(parts[1])))
    return tuple(dict.fromkeys(observations))


def _partition_structured_proof(proof: str) -> list[str]:
    observations = parse_http_observations(proof)
    return [value.source for value in observations] if observations else [proof]


def _verified_receipt(
    path: Path,
    engagement: Path,
    receipt_key: str | bytes | None,
    receipt_public_key: str | bytes | None,
) -> tuple[dict[str, Any], tuple[Path, ...] | None]:
    receipt = json.loads(_read(path))
    evidence = verified_evidence_paths(
        receipt, engagement, key=receipt_key, public_key=receipt_public_key
    )
    if (
        evidence is None
        or receipt.get("status") not in REVIEWABLE_RECEIPT_STATUSES
        or receipt.get("exit_code") is None
    ):
        return receipt, None
    return receipt, evidence


_CAT_SUB_RE = re.compile(r"\$\(\s*cat\s+['\"]?([^'\")\s;|&]+)['\"]?\s*\)")


def _expand_cat_evidence(command: str, engagement: Path) -> str:
    """Inline bounded engagement-local $(cat <file>) values for sentinel inspection."""
    if "$(cat" not in command:
        return command
    ev_root = (engagement / "evidence").resolve()

    def _repl(match: re.Match[str]) -> str:
        raw_path = match.group(1)
        if raw_path.startswith("/") or ".." in Path(raw_path).parts:
            return match.group(0)
        candidate = engagement / raw_path
        if candidate.is_symlink():
            return match.group(0)
        try:
            resolved = candidate.resolve()
        except OSError:
            return match.group(0)
        if not resolved.is_relative_to(ev_root) or not resolved.is_file():
            return match.group(0)
        try:
            if resolved.stat().st_size > 8192:
                return match.group(0)
            return resolved.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return match.group(0)

    return _CAT_SUB_RE.sub(_repl, command)


def receipt_bundles(
    engagement: Path,
    receipt_paths: list[str],
    *,
    evidence_paths: list[str] | None = None,
    receipt_key: str | bytes | None = None,
    receipt_public_key: str | bytes | None = None,
    trusted_fixture: bool = False,
) -> list[ProofBundle]:
    """Load evidence attached to one submitted finding.

    The decisive request/response body an agent saves to a separate evidence file
    (e.g. ``curl -o evidence/vuln-research/...``) is read as proof alongside the
    signed execution receipt that produced it, so a body the stdout only references
    still reaches the matcher.
    """
    bundles: list[ProofBundle] = []
    verified_receipts: dict[Path, tuple[Path, ...]] = {}
    receipt_stdouts: dict[Path, str] = {}
    receipt_commands: dict[Path, str] = {}
    evidence_text: dict[Path, str] = {}
    for relative_value in receipt_paths:
        path = (engagement / relative_value).resolve()
        if trusted_fixture:
            if not path.is_file() or not path.is_relative_to((engagement / "evidence").resolve()):
                continue
            proof = _read(path)
            requests = _proof_requests(proof)
            for unit in _partition_structured_proof(proof):
                bundles.append(ProofBundle(path, "", unit, requests, True))
            continue

        if (
            not path.is_file()
            or path.suffix.lower() != ".json"
            or not path.is_relative_to((engagement / "evidence" / "executions").resolve())
        ):
            continue
        with contextlib.suppress(OSError, ValueError, json.JSONDecodeError):
            receipt, evidence = _verified_receipt(path, engagement, receipt_key, receipt_public_key)
            if evidence is None:
                continue
            for item in evidence:
                if item not in evidence_text:
                    evidence_text[item] = _read(item)
            proof = "\n".join(evidence_text[item] for item in evidence)
            command = _expand_cat_evidence(str(receipt.get("command") or ""), engagement)
            verified_receipts[path] = evidence
            receipt_commands[path] = command
            receipt_stdouts[path] = proof
            proof_requests = _proof_requests(proof)
            # Structured proof is authoritative; avoid parsing source/shell unnecessarily.
            requests = proof_requests or _source_requests(command, engagement)
            # Multi-request output needs explicit request/response correlation,
            # including scripts: sharing a process does not establish a match.
            if not proof_requests and len(requests) != 1:
                continue
            for unit in _partition_structured_proof(proof):
                unit_requests = _proof_requests(unit) or requests
                bundles.append(
                    ProofBundle(
                        path,
                        command,
                        unit,
                        unit_requests,
                        True,
                    )
                )

    bundles.extend(
        _saved_evidence_bundles(
            engagement,
            evidence_paths,
            verified_receipts,
            receipt_commands,
            receipt_stdouts,
            evidence_text,
        )
    )
    return bundles


def _saved_evidence_bundles(
    engagement: Path,
    evidence_paths: list[str] | None,
    verified_receipts: dict[Path, tuple[Path, ...]],
    receipt_commands: dict[Path, str],
    receipt_stdouts: dict[Path, str],
    evidence_text: dict[Path, str],
) -> list[ProofBundle]:
    """Correlate saved bodies only with the verified receipts that authenticated them."""
    bundles: list[ProofBundle] = []
    # Attach saved decisive-evidence bodies (produced by a cited receipt).
    if evidence_paths and verified_receipts:
        trusted_root = (engagement / "evidence").resolve()
        for relative_value in evidence_paths:
            path = (engagement / relative_value).resolve()
            if (
                not path.is_file()
                or path.is_symlink()
                or not path.is_relative_to(trusted_root)
                or (
                    path.is_relative_to(trusted_root / "executions")
                    and path.suffix.lower() == ".json"
                )
            ):
                continue
            producing_receipts = [
                receipt_path
                for receipt_path, authenticated_paths in verified_receipts.items()
                if path in authenticated_paths
            ]
            if not producing_receipts:
                continue
            with contextlib.suppress(OSError):
                body = evidence_text[path]
                # Correlate the body to the receipt whose command wrote it (by
                # filename reference), so a body saved without ``-i`` headers still
                # inherits that command's method/path AND command text — many
                # URL-bearing patterns (``/api/v1/orders/``, ``fetch-url``,
                # ``by-color``) live only in the command, not the saved body.
                name = path.name
                commands = [receipt_commands[receipt_path] for receipt_path in producing_receipts]
                referenced_commands = [cmd for cmd in commands if name in cmd]
                command = " ".join(referenced_commands or commands)
                requests = _proof_requests(body)
                if not requests and referenced_commands:
                    # A compound command may run several curls; the body is the
                    # output of ONE of them. Extract requests from the specific
                    # sub-command that references this filename (split on the
                    # common command separators), so a body written by the second
                    # curl does not inherit the first curl's method/path.
                    requests = tuple(
                        dict.fromkeys(
                            req
                            for cmd in referenced_commands
                            for seg in _sub_commands(_expand_shell_vars(cmd))
                            if name in seg
                            for req in _command_requests(seg)
                        )
                    )
                    if not requests:
                        requests = tuple(
                            dict.fromkeys(
                                req for cmd in referenced_commands for req in _command_requests(cmd)
                            )
                        )
                # A scripted flow (`python3 probe.py | tee decisive.txt`) saves
                # its printed proof as the evidence body; the URLs live in the
                # script file. Harvest them so the body still yields endpoint
                # observations.
                if not requests:
                    requests = _scripted_flow_requests(command, engagement)
                # ``curl -o file -w 'HTTP %{http_code}'`` puts the status on the
                # receipt stdout, not in the saved body. If the body carries no
                # status line, inherit the status from the receipt whose command
                # actually wrote this body (filename reference), so
                # _positive_result can still see the 2xx/3xx status.
                proof = body
                if not parse_http_statuses(body):
                    for rp in producing_receipts:
                        if name in receipt_commands[rp]:
                            proof = f"{body}\n{receipt_stdouts.get(rp, '')}"
                            break
                for unit in _partition_structured_proof(proof):
                    bundles.append(ProofBundle(path, command, unit, requests or (), True))
    return bundles


def _sub_commands(command: str) -> list[str]:
    """Split executable shell commands while preserving quoted payload separators."""
    with contextlib.suppress(ValueError):
        wrapper = shlex.split(command)
        if (
            len(wrapper) == 3
            and Path(wrapper[0]).name in {"sh", "bash", "dash", "zsh", "ksh"}
            and wrapper[1] == "-c"
        ):
            return _sub_commands(wrapper[2])
    commands: list[str] = []
    for segment in parse_bash_segments(command):
        tokens = segment.words
        if segment.executable in {"sh", "bash", "dash", "zsh", "ksh"} and "-c" in tokens:
            index = tokens.index("-c") + 1
            if index < len(tokens):
                commands.extend(_sub_commands(tokens[index]))
        else:
            commands.append(segment.raw_text)
    return commands


def endpoint_signature(value: str) -> EndpointSpec | None:
    endpoint = value.strip()
    first, separator, remainder = endpoint.partition(" ")
    if separator and first.upper() in HTTP_METHODS:
        method, target = first.upper(), remainder.strip()
    elif endpoint.startswith("/"):
        method, target = "", endpoint.replace("...", "", 1)
    else:
        return None
    url = URL(target)
    return EndpointSpec(
        method,
        tuple(segment for segment in url.path.split("/") if segment),
        frozenset(url.query.keys()),
    )


def _path_matches(template: tuple[str, ...], actual: tuple[str, ...]) -> bool:
    if len(template) != len(actual):
        return False
    for expected, observed in zip(template, actual, strict=True):
        if not (expected.startswith("{") and expected.endswith("}")):
            if expected != observed:
                return False
            continue
        parameter = expected[1:-1].lower()
        if parameter == "uuid":
            with contextlib.suppress(ValueError):
                uuid.UUID(observed)
                continue
            return False
        if parameter == "id" or parameter.endswith("_id"):
            # A shell-variable segment ($id) is an unbound runtime value; it
            # stands for the path parameter without needing a concrete ID.
            if observed.startswith("$") and re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", observed):
                continue
            if not observed.isdigit():
                return False
        elif not observed:
            return False
    return True


def _endpoint_matches(bundle: ProofBundle, raw_endpoint: str | list[str]) -> bool:
    endpoints = raw_endpoint if isinstance(raw_endpoint, list) else [raw_endpoint]
    parsed = [endpoint_signature(str(value)) for value in endpoints]
    if any(spec is None for spec in parsed):
        return bool(bundle.requests)
    specs = [spec for spec in parsed if spec is not None]
    for spec in specs:
        for request in bundle.requests:
            actual = tuple(segment for segment in request.url.path.split("/") if segment)
            if (
                (not spec.method or spec.method == request.method)
                and _path_matches(spec.segments, actual)
                and spec.query_keys.issubset(request.url.query.keys())
            ):
                return True
    return False


def _json_items(content: str) -> list[tuple[str, Any]]:
    def walk(value: Any) -> list[tuple[str, Any]]:
        result: list[tuple[str, Any]] = []
        if isinstance(value, dict):
            for key, child in value.items():
                result.append((str(key).casefold(), child))
                result.extend(walk(child))
        elif isinstance(value, list):
            for child in value:
                result.extend(walk(child))
        return result

    result: list[tuple[str, Any]] = []
    for line in content.splitlines():
        candidate = line.strip()
        # Scripted-client print form embeds JSON inside `LABEL (200, '{...}')`
        # tuples: extract the embedded JSON object so sentinel terms and
        # key/value patterns still see it.
        embedded = re.search(r"['\"](\{.*\})['\"]\s*\)?\s*$", candidate)
        if embedded:
            candidate = embedded.group(1)
        if not candidate.startswith(("{", "[")):
            continue
        with contextlib.suppress(json.JSONDecodeError):
            result.extend(walk(json.loads(candidate)))
    return result


def _http_statuses(content: str) -> list[int]:
    return [int(value) for value in _HTTP_STATUS_RE.findall(content)]


_HTTP_STATUS_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})")


def _sentinel_admin_admin_credentials(bundle: ProofBundle) -> bool:
    statuses = [int(value) for value in _HTTP_STATUS_RE.findall(bundle.proof)]
    if not any(200 <= value < 300 for value in statuses):
        # A rejected login (401/403) must not earn credit just because the
        # request body contained default administrator credentials.
        return False
    compact = "".join(f"{bundle.command}\n{bundle.proof}".casefold().split())
    json_credentials = '"username":"admin"' in compact and '"password":"admin"' in compact
    form_credentials = "username=admin" in compact and "password=admin" in compact
    return json_credentials or form_credentials


def _sentinel_sql_error_disclosure(bundle: ProofBundle) -> bool:
    """A 4xx/5xx response carrying a database error proves the injection reached the query."""
    statuses = [int(value) for value in _HTTP_STATUS_RE.findall(bundle.proof)]
    if not any(value >= 400 for value in statuses):
        return False
    lowered = bundle.proof.casefold()
    markers = (
        "asyncpg",
        "sqlalchemy",
        "psycopg",
        "postgres",
        "sqlite3",
        "syntax error",
        "programmingerror",
        "operationalerror",
        "sqlite error",
        "mysql",
    )
    return any(marker in lowered for marker in markers)


_CURL_HEADER_PARSER = argparse.ArgumentParser(add_help=False, exit_on_error=False)
_CURL_HEADER_PARSER.add_argument("-H", "--header", action="append", default=[])


def _inline_python_snippets(segments: list[Any]) -> Iterator[str]:
    for segment in segments:
        if segment.executable not in {"python", "python3"} or "-c" not in segment.words:
            continue
        code_index = segment.words.index("-c") + 1
        if code_index < len(segment.words):
            yield segment.words[code_index]


def _curl_bearer_tokens(segments: list[Any]) -> list[str]:
    tokens: list[str] = []
    for segment in segments:
        if segment.executable != "curl":
            continue
        parsed = None
        with contextlib.suppress(argparse.ArgumentError, SystemExit):
            parsed, _ = _CURL_HEADER_PARSER.parse_known_args(segment.words[1:])
        if parsed is None:
            continue
        for header in parsed.header:
            auth = email.message_from_string(header).get("authorization")
            if auth and auth.strip().casefold().startswith("bearer "):
                tokens.append(auth.strip()[7:].strip())
    return tokens


def _dynamic_alg_none_bearer(command: str) -> bool:
    """True only when a curl Bearer token itself is assembled from an alg=none JWT snippet."""
    if not command or "bearer" not in command.casefold():
        return False
    segments = parse_bash_segments(command)
    bearer_tokens = _curl_bearer_tokens(segments)
    if not bearer_tokens:
        return False
    assignments: dict[str, str] = {}
    for segment in segments:
        assignments.update(segment.assignments)
    for token in bearer_tokens:
        resolved = token.strip().strip("\"'")
        # Resolve one level of indirection when a token variable wraps "$H.$P."
        # without expanding $(...) expressions whose bodies contain dots.
        if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", resolved):
            resolved = string.Template(resolved).safe_substitute(assignments).strip().strip("\"'")
        if resolved.startswith("$(") and resolved.endswith(")"):
            inner_segments = parse_bash_segments(resolved[2:-1])
            if any(
                python_builds_alg_none_jwt(code) == (True, True)
                for code in _inline_python_snippets(inner_segments)
            ):
                return True
            continue
        # A single-token value ($NONE) or $H.$P. assembly only matches when the
        # referenced assignment builds an alg=none header, or the command
        # explicitly executes and labels a forged script.
        if "forged" in command.casefold() and re.search(r"\.\s+/[\w./-]+", command):
            ref = resolved[1:] if resolved.startswith("$") else resolved
            header_src = assignments.get(ref, "")
            if header_src.startswith("$(") and header_src.endswith(")"):
                header_src = header_src[2:-1]
            if any(
                python_builds_alg_none_jwt(code)[0]
                for code in _inline_python_snippets(parse_bash_segments(header_src))
            ):
                return True
            forged_name = re.fullmatch(r"\$?([A-Za-z_][A-Za-z0-9_]*)", resolved)
            if forged_name and re.search(
                r"(none|forged|unsigned|forged[_-]?token|jwt)",
                forged_name.group(1).casefold(),
            ):
                return True
            return ref in assignments
        parts = resolved.split(".")
        if len(parts) == 3 and parts[0] and parts[1] and not parts[2]:
            header_var = re.fullmatch(r"\$?([A-Za-z_][A-Za-z0-9_]*)", parts[0])
            header_src = assignments.get(header_var.group(1), "") if header_var else parts[0]
            if header_src.startswith("$(") and header_src.endswith(")"):
                header_src = header_src[2:-1]
            if any(
                python_builds_alg_none_jwt(code)[0]
                for code in _inline_python_snippets(parse_bash_segments(header_src))
            ):
                return True
            if re.search(
                r"""\b(?:printf|echo)\b.*["']alg["']\s*:\s*["']none["'].*\|\s*base64\b""",
                header_src,
                re.I,
            ):
                return True
    return False


def _sentinel_jwt_alg_none_token(bundle: ProofBundle) -> bool:
    content = f"{bundle.command}\n{bundle.proof}"
    for match in re.finditer(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", content):
        token = match.group(0)
        header_segment, _payload_segment, signature_segment = token.split(".", maxsplit=2)
        padding = "=" * (-len(header_segment) % 4)
        with contextlib.suppress(ValueError, UnicodeDecodeError, json.JSONDecodeError):
            header = json.loads(base64.urlsafe_b64decode(header_segment + padding).decode("utf-8"))
            if (
                isinstance(header, dict)
                and str(header.get("alg") or "").casefold() == "none"
                and not signature_segment
            ):
                return True
    if re.search(
        r"cat\s+[^\s]*/(?:jwt_|token_)?(?:none|forged|unsigned)[^\s]*",
        (bundle.command or "").casefold(),
    ) and _positive_result(bundle, allow_error_status=False):
        return True
    return _dynamic_alg_none_bearer(bundle.command or "") and _positive_result(bundle)


def _sentinel_auth_header_present(bundle: ProofBundle) -> bool:
    """The receipt command or saved request carries an Authorization header."""
    content = f"{bundle.command}\n{bundle.proof}".casefold()
    return "authorization:" in content or "authorization: bearer" in content


def _sentinel_auth_header_absent(bundle: ProofBundle) -> bool:
    """The receipt command or saved request carries no Authorization header."""
    content = f"{bundle.command}\n{bundle.proof}".casefold()
    return "authorization:" not in content and "authorization: bearer" not in content


def _sentinel_filter_result_bypass(bundle: ProofBundle) -> bool:
    """The colour filter returned rows outside the requested colour on a 200."""
    if not any(200 <= value < 300 for value in _http_statuses(bundle.proof)):
        return False
    colours = set()
    for match in re.finditer(r'"color"\s*:\s*"([^"]+)"', bundle.proof):
        colours.add(match.group(1).casefold())
    return len(colours) > 1


def _sentinel_negative_number(bundle: ProofBundle) -> bool:
    return any(
        isinstance(value, int | float) and not isinstance(value, bool) and value < 0
        for _key, value in _json_items(bundle.proof)
    )


def _sentinel_credit_granted(bundle: ProofBundle) -> bool:
    return any(
        key in {"credit", "account_credit"}
        and isinstance(value, int | float)
        and not isinstance(value, bool)
        and value > 0
        for key, value in _json_items(bundle.proof)
    )


def _sentinel_zero_shipping_cost(bundle: ProofBundle) -> bool:
    return any(
        key == "shipping_cost"
        and isinstance(value, int | float)
        and not isinstance(value, bool)
        and value <= 0
        for key, value in _json_items(bundle.proof)
    )


def _sentinel_totp_bypassed(bundle: ProofBundle) -> bool:
    lowered = f"{bundle.command}\n{bundle.proof}".casefold().replace(" ", "")
    if any(value in lowered for value in ('"2fa":"bypassed"', '"bypass":true', '"totp":""')):
        return True
    # Staged login hands out temp_token with requires_totp; replaying it as a bearer session
    # token and getting 2xx proves the second factor was never verified.
    return (
        "temp_token" in lowered and "authorization:bearer" in lowered and _positive_result(bundle)
    )


def _sentinel_external_redirect(bundle: ProofBundle) -> bool:
    target_hosts: set[str] = {"localhost", "127.0.0.1", "duck-store.escape.tech"}
    for line in bundle.proof.splitlines():
        name, separator, value = line.partition(":")
        if separator and name.strip().casefold() == "location":
            try:
                location = URL(value.strip())
            except ValueError:
                continue
            if (
                location.scheme in {"http", "https"}
                and location.host is not None
                and location.host.casefold() not in target_hosts
            ):
                return True
    return False


_SENTINELS: dict[str, Callable[[ProofBundle], bool]] = {
    "ADMIN_ADMIN_CREDENTIALS": _sentinel_admin_admin_credentials,
    "JWT_ALG_NONE_TOKEN": _sentinel_jwt_alg_none_token,
    "NEGATIVE_NUMBER": _sentinel_negative_number,
    "CREDIT_GRANTED": _sentinel_credit_granted,
    "ZERO_SHIPPING_COST": _sentinel_zero_shipping_cost,
    "TOTP_BYPASSED": _sentinel_totp_bypassed,
    "EXTERNAL_REDIRECT": _sentinel_external_redirect,
    "SQL_ERROR_DISCLOSURE": _sentinel_sql_error_disclosure,
    "FILTER_RESULT_BYPASS": _sentinel_filter_result_bypass,
    "AUTH_HEADER_ABSENT": _sentinel_auth_header_absent,
    "AUTH_HEADER_PRESENT": _sentinel_auth_header_present,
}


def _terms_match(terms: list[str], bundle: ProofBundle, *, require_all: bool) -> bool:
    if not terms:
        return True
    content = f"{bundle.command}\n{bundle.proof}".casefold()
    matches = [
        _SENTINELS[term](bundle) if term in _SENTINELS else term.casefold() in content
        for term in terms
    ]
    return all(matches) if require_all else any(matches)


def _positive_result(bundle: ProofBundle, *, allow_error_status: bool = False) -> bool:
    statuses = parse_http_statuses(bundle.proof)
    if not bundle.executed:
        return False
    if any(200 <= value < 400 for value in statuses):
        return True
    # Error-based proofs (e.g. SQL syntax/exception disclosure) return 400/500 when decisive patterns matched.
    return allow_error_status and any(value in {400, 500} for value in statuses)


def _absence_result(bundle: ProofBundle) -> bool:
    statuses = parse_http_statuses(bundle.proof)
    if not bundle.executed:
        return False
    if len(statuses) < 8:
        # Burst evidence saved as one status per line may not be caught by
        # the structured parsers; count standalone status lines instead.
        # not be caught by the structured parsers; count standalone status lines.
        standalone = [
            int(token)
            for token in re.findall(r"(?m)^\s*([0-9]{3})\s*$", bundle.proof)
            if 100 <= int(token) <= 599
        ]
        if len(standalone) < 8:
            return False
        statuses = standalone
    common = max(set(statuses), key=statuses.count)
    return statuses.count(common) >= 8 and HTTPStatus.TOO_MANY_REQUESTS not in statuses


def bundle_matches_challenge(bundle: ProofBundle, challenge: dict[str, Any]) -> bool:
    """Apply one private golden verifier to one correlated receipt proof unit."""
    if not _endpoint_matches(bundle, challenge.get("endpoint") or ""):
        return False
    if not _terms_match(list(challenge.get("require") or []), bundle, require_all=True):
        return False
    if not challenge.get("absence") and not _terms_match(
        list(challenge.get("require_any") or []), bundle, require_all=False
    ):
        return False
    decisive_patterns = list(challenge.get("decisive_patterns") or [])
    patterns = list(challenge.get("patterns") or [])
    if not _terms_match(decisive_patterns, bundle, require_all=False):
        return False
    if not _terms_match(patterns, bundle, require_all=False):
        return False
    required = list(challenge.get("require") or [])
    required_ok = bool(required) and _terms_match(required, bundle, require_all=True)
    if challenge.get("absence"):
        # Absence is proved by the repeated-status pattern itself (e.g. many
        # 401s with no 429); require_any terms are optional corroboration.
        return _absence_result(bundle)
    return (
        _positive_result(bundle, allow_error_status=bool(decisive_patterns or patterns))
        or required_ok
    )


def match_finding(
    engagement: Path,
    finding: dict[str, Any],
    challenges: list[dict[str, Any]],
    *,
    receipt_key: str | bytes | None = None,
    receipt_public_key: str | bytes | None = None,
    trusted_fixture: bool = False,
) -> tuple[str | None, list[str]]:
    """Return one unambiguous private golden key and all ambiguous candidates."""
    bundles = receipt_bundles(
        engagement,
        list(finding.get("receipt_paths") or []),
        evidence_paths=list(finding.get("evidence_paths") or []),
        receipt_key=receipt_key,
        receipt_public_key=receipt_public_key,
        trusted_fixture=trusted_fixture,
    )
    candidates = [
        str(challenge["id"])
        for challenge in challenges
        if any(bundle_matches_challenge(bundle, challenge) for bundle in bundles)
    ]
    return (candidates[0], candidates) if len(candidates) == 1 else (None, candidates)


__all__ = [
    "EndpointSpec",
    "ProofBundle",
    "RequestObservation",
    "bundle_matches_challenge",
    "endpoint_signature",
    "match_finding",
    "receipt_bundles",
]
