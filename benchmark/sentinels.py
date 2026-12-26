"""Evaluator-only Duck-Store proof sentinels.

Deliberately free of runtime imports from ``benchmark.proof`` so the
correlation engine and target-specific sentinels stay acyclic.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import email
import json
import re
import string
from collections.abc import Callable, Iterator
from typing import Any, Protocol

from yarl import URL

from benchmark.python_requests import python_builds_alg_none_jwt
from plugins.violin_guard.core.commands.bash_ast import parse_bash_segments
from plugins.violin_guard.core.evidence.http_observations import (
    parse_http_status_lines,
    parse_http_statuses,
)


class ProofBundleLike(Protocol):
    command: str
    proof: str
    executed: bool


def _positive_result(bundle: ProofBundleLike, *, allow_error_status: bool = False) -> bool:
    statuses = parse_http_statuses(bundle.proof)
    if not bundle.executed:
        return False
    if any(200 <= value < 400 for value in statuses):
        return True
    # Error-based proofs (e.g. SQL syntax/exception disclosure) return 400/500 when decisive patterns matched.
    return allow_error_status and any(value in {400, 500} for value in statuses)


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
    return list(parse_http_status_lines(content))


def _sentinel_admin_admin_credentials(bundle: ProofBundleLike) -> bool:
    statuses = parse_http_status_lines(bundle.proof)
    if not any(200 <= value < 300 for value in statuses):
        # A rejected login (401/403) must not earn credit just because the
        # request body contained default administrator credentials.
        return False
    compact = "".join(f"{bundle.command}\n{bundle.proof}".casefold().split())
    json_credentials = '"username":"admin"' in compact and '"password":"admin"' in compact
    form_credentials = "username=admin" in compact and "password=admin" in compact
    return json_credentials or form_credentials


def _sentinel_sql_error_disclosure(bundle: ProofBundleLike) -> bool:
    """A 4xx/5xx response carrying a database error proves the injection reached the query."""
    statuses = parse_http_status_lines(bundle.proof)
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


def _sentinel_jwt_alg_none_token(bundle: ProofBundleLike) -> bool:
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


def _sentinel_auth_header_present(bundle: ProofBundleLike) -> bool:
    """The receipt command or saved request carries an Authorization header."""
    content = f"{bundle.command}\n{bundle.proof}".casefold()
    return "authorization:" in content or "authorization: bearer" in content


def _sentinel_auth_header_absent(bundle: ProofBundleLike) -> bool:
    """The receipt command or saved request carries no Authorization header."""
    content = f"{bundle.command}\n{bundle.proof}".casefold()
    return "authorization:" not in content and "authorization: bearer" not in content


def _sentinel_filter_result_bypass(bundle: ProofBundleLike) -> bool:
    """The colour filter returned rows outside the requested colour on a 200."""
    if not any(200 <= value < 300 for value in _http_statuses(bundle.proof)):
        return False
    colours = set()
    for match in re.finditer(r'"color"\s*:\s*"([^"]+)"', bundle.proof):
        colours.add(match.group(1).casefold())
    return len(colours) > 1


def _sentinel_negative_number(bundle: ProofBundleLike) -> bool:
    return any(
        isinstance(value, int | float) and not isinstance(value, bool) and value < 0
        for _key, value in _json_items(bundle.proof)
    )


def _sentinel_credit_granted(bundle: ProofBundleLike) -> bool:
    return any(
        key in {"credit", "account_credit"}
        and isinstance(value, int | float)
        and not isinstance(value, bool)
        and value > 0
        for key, value in _json_items(bundle.proof)
    )


def _sentinel_zero_shipping_cost(bundle: ProofBundleLike) -> bool:
    return any(
        key == "shipping_cost"
        and isinstance(value, int | float)
        and not isinstance(value, bool)
        and value <= 0
        for key, value in _json_items(bundle.proof)
    )


def _sentinel_totp_bypassed(bundle: ProofBundleLike) -> bool:
    lowered = f"{bundle.command}\n{bundle.proof}".casefold().replace(" ", "")
    if any(value in lowered for value in ('"2fa":"bypassed"', '"bypass":true', '"totp":""')):
        return True
    # Staged login hands out temp_token with requires_totp; replaying it as a bearer session
    # token and getting 2xx proves the second factor was never verified.
    return (
        "temp_token" in lowered and "authorization:bearer" in lowered and _positive_result(bundle)
    )


def _sentinel_external_redirect(bundle: ProofBundleLike) -> bool:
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


_SENTINELS: dict[str, Callable[[ProofBundleLike], bool]] = {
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
SENTINELS = _SENTINELS

__all__ = [
    "ProofBundleLike",
    "SENTINELS",
    "_SENTINELS",
    "_curl_bearer_tokens",
    "_dynamic_alg_none_bearer",
    "_http_statuses",
    "_inline_python_snippets",
    "_json_items",
    "_positive_result",
    "_sentinel_admin_admin_credentials",
    "_sentinel_auth_header_absent",
    "_sentinel_auth_header_present",
    "_sentinel_credit_granted",
    "_sentinel_external_redirect",
    "_sentinel_filter_result_bypass",
    "_sentinel_jwt_alg_none_token",
    "_sentinel_negative_number",
    "_sentinel_sql_error_disclosure",
    "_sentinel_totp_bypassed",
    "_sentinel_zero_shipping_cost",
]
