"""Unified redaction utilities for credentials, tokens, and sensitive material."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"
REDACTED_JWT = "[REDACTED_JWT]"
REDACTED_TOKEN = "[REDACTED_TOKEN]"
REDACTED_API_KEY = "[REDACTED_API_KEY]"
REDACTED_PRIVATE_KEY = "[REDACTED_PRIVATE_KEY]"

SENSITIVE_FIELD_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "passwd",
        "password",
        "private_key",
        "refresh_token",
        "secret",
        "set_cookie",
        "token",
        "x_api_key",
    }
)

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----.*?"
    r"(?:-----END (?P=label)-----|\Z)",
    re.IGNORECASE | re.DOTALL,
)

AUTHORIZATION_RE = re.compile(
    r"(?im)((?:^[ \t]*authorization[ \t]*:|"
    r"[\"']\bauthorization\b[\"'][ \t]*[:=]|"
    r"\bauthorization\b[ \t]*=|"
    r"\bauthorization[ \t]*:[ \t]*(?:basic|digest|negotiate|ntlm|oauth|bot)[ \t]+)[ \t]*)"
    r"(?![ \t]*[\"']?(?:bearer|token)\b)"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\r\n,;}'\"$`(){}&<>]+)"
)

COOKIE_RE = re.compile(
    r"(?im)([\"']?\b(?:set[-_]?cookie|cookie)\b[\"']?\s*[:=]\s*)"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\r\n,}$`(){}&<>]+)"
)

SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)([\"']?\b(?:[A-Za-z0-9_-]*[_-])?(?:password|passwd|secret|token|"
    r"access[_-]?token|refresh[_-]?token|access[_-]?key|api[_-]?key|apikey|"
    r"x[-_]api[-_]key|private[_-]?key)\b[\"']?\s*[:=]\s*)"
    r"(?!\[(?:REDACTED)(?:_[A-Z]+)?\])"
    # Values stay quote/shell-metacharacter free so a redaction pass over a
    # command cannot swallow a regex or shell expression and change what runs.
    r"(?:"
    r'"(?:[^"\\$()\[\]{}|&;<>`]*)"|'
    r"'(?:[^'\\$()\[\]{}|&;<>`]*)'|"
    r"[A-Za-z0-9][A-Za-z0-9._~+/-]{3,}"
    r")"
)

AUTH_BEARER_RE = re.compile(
    r"(?i)([\"']?\bauthorization\b[\"']?\s*[:=]\s*[\"']?bearer[ \t]+)"
    r"(?!\[(?:REDACTED)(?:_[A-Z]+)?\])"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;}\]\"'$`(){}|&<>]+)"
)
BEARER_TOKEN_RE = re.compile(
    r"(?i)\b(bearer)[ \t]+(?!\[(?:REDACTED)(?:_[A-Z]+)?\])"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|"
    r"(?=[A-Za-z0-9._~+/:=-]*[^A-Za-z\s,;}\]\"'])[A-Za-z0-9._~+/:=-]{8,}|"
    r"[A-Za-z0-9._~+/:=-]{20,})"
)
AUTH_TOKEN_RE = re.compile(
    r"(?i)([\"']?\bauthorization\b[\"']?\s*[:=]\s*[\"']?token[ \t]+)"
    r"(?!\[(?:REDACTED)(?:_[A-Z]+)?\])"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;}\]\"'$`(){}|&<>]+)"
)

URL_CREDENTIALS_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")

JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\."
    r"[A-Za-z0-9_-]{5,}(?![A-Za-z0-9_-])"
)

PROVIDER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-or-v1-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|"
    r"sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])"
)


def _redact(value: str, provider_replacement: str) -> str:
    redacted = PRIVATE_KEY_RE.sub(REDACTED_PRIVATE_KEY, value)
    redacted = URL_CREDENTIALS_RE.sub(rf"\1{REDACTED}:{REDACTED}@", redacted)
    redacted = AUTH_BEARER_RE.sub(lambda match: f"{match.group(1)}{REDACTED_TOKEN}", redacted)
    redacted = BEARER_TOKEN_RE.sub(lambda match: f"{match.group(1)} {REDACTED_TOKEN}", redacted)
    redacted = AUTH_TOKEN_RE.sub(lambda match: f"{match.group(1)}{REDACTED_TOKEN}", redacted)
    redacted = COOKIE_RE.sub(lambda match: f"{match.group(1)}{REDACTED}", redacted)
    redacted = AUTHORIZATION_RE.sub(lambda match: f"{match.group(1)}{REDACTED}", redacted)
    redacted = SECRET_ASSIGNMENT_RE.sub(lambda match: f"{match.group(1)}{REDACTED}", redacted)
    redacted = JWT_RE.sub(REDACTED_JWT, redacted)
    return PROVIDER_TOKEN_RE.sub(provider_replacement, redacted)


def redact_text(value: str) -> str:
    """Perform comprehensive multi-pass secret redaction on arbitrary text."""
    if not value:
        return value
    return _redact(value, REDACTED_TOKEN)


def redact_single_line(note: str) -> str:
    """Collapse note to a single line and redact credentials for tabular records."""
    one_line = " ".join(note.splitlines()).strip()
    return _redact(one_line, REDACTED_API_KEY)
