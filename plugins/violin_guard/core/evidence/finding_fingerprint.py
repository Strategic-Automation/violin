"""Deterministic finding fingerprinting for duplicate detection.

Computes a SHA-256 fingerprint (``fp:<32 hex chars>``) from three required
axes so differently worded submissions for the same vulnerability collapse to
one canonical record without relying solely on exact title equality:

1. normalized vulnerability class (explicit ``vuln_class`` or canonical class
   inferred conservatively from the title),
2. normalized host/asset key from a URL in the claim text,
3. normalized affected endpoint path and sorted query/parameter names.

If any of the three axes cannot be extracted unambiguously, this module returns
``""`` so callers fall back to exact title identity rather than creating false
collisions.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qsl, urlsplit

_URL_RE = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)
_METHOD_PATH_RE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s\"'<>\]\)]+)",
    re.IGNORECASE,
)
_BARE_PATH_RE = re.compile(r"(?:^|[\s(\[\"'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)")
_PARAM_RE = re.compile(
    r"\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*"
    r"[\"'`]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})[\"'`]?",
    re.IGNORECASE,
)
_PARAM_BEFORE_RE = re.compile(
    r"[\"'`]([a-zA-Z_][a-zA-Z0-9_.-]{0,63})[\"'`]\s+(?:query\s+)?(?:param(?:eter)?|field)\b",
    re.IGNORECASE,
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_TRAILING_PUNCT = ".,;:!?)"

_CLASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sqli", re.compile(r"\b(?:sql\s+injection|sqli|cwe[-_\s]*89)\b", re.I)),
    ("xss", re.compile(r"\b(?:cross[-_\s]+site\s+scripting|xss|cwe[-_\s]*79)\b", re.I)),
    ("ssrf", re.compile(r"\b(?:server[-_\s]+side\s+request\s+forgery|ssrf|cwe[-_\s]*918)\b", re.I)),
    ("idor", re.compile(r"\b(?:idor|insecure\s+direct\s+object\s+ref|cwe[-_\s]*639)\b", re.I)),
    ("bola", re.compile(r"\b(?:bola|broken\s+object\s+level\s+auth)\b", re.I)),
    ("xxe", re.compile(r"\b(?:xxe|xml\s+external\s+entity|cwe[-_\s]*611)\b", re.I)),
    ("ssti", re.compile(r"\b(?:ssti|template\s+injection|cwe[-_\s]*1336)\b", re.I)),
    ("csrf", re.compile(r"\b(?:csrf|cross[-_\s]+site\s+request\s+forgery|cwe[-_\s]*352)\b", re.I)),
    ("open_redirect", re.compile(r"\b(?:open\s+redirect|cwe[-_\s]*601)\b", re.I)),
    ("path_traversal", re.compile(r"\b(?:path\s+traversal|lfi|cwe[-_\s]*22)\b", re.I)),
    ("mass_assignment", re.compile(r"\b(?:mass\s+assign(?:ment)?|cwe[-_\s]*915)\b", re.I)),
    (
        "rce",
        re.compile(
            r"\b(?:remote\s+code\s+exec(?:ution)?|command\s+injection|rce|cwe[-_\s]*78)\b", re.I
        ),
    ),
    ("rate_limit", re.compile(r"\b(?:rate\s+limit(?:ing)?|cwe[-_\s]*770|cwe[-_\s]*307)\b", re.I)),
    (
        "broken_access_control",
        re.compile(
            r"\b(?:broken\s+access\s+control|missing\s+auth(?:orization)?|cwe[-_\s]*862|cwe[-_\s]*863)\b",
            re.I,
        ),
    ),
    (
        "user_enumeration",
        re.compile(r"\b(?:user\s+enumeration|account\s+enumeration|cwe[-_\s]*204)\b", re.I),
    ),
)


def _normalize_token(value: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned:
        return ""
    return _NON_ALNUM_RE.sub("_", cleaned).strip("_")


def _normalize_path(path: str) -> str:
    cleaned = path.strip().lower()
    if not cleaned or cleaned == "/":
        return ""
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    cleaned = cleaned.rstrip("/")
    return cleaned


def _sorted_query_params(raw_query: str) -> list[str]:
    if not raw_query.strip():
        return []
    names = {
        k.strip().lower() for k, _ in parse_qsl(raw_query, keep_blank_values=True) if k.strip()
    }
    return sorted(names)


def _canonical_class(vuln_class: str, title: str) -> str:
    explicit = _normalize_token(vuln_class)
    if explicit:
        for canonical, pattern in _CLASS_PATTERNS:
            if pattern.search(vuln_class):
                return canonical
        return explicit
    for canonical, pattern in _CLASS_PATTERNS:
        if pattern.search(title):
            return canonical
    return ""


def _canonical_asset_key(corpus: str, target_host: str = "") -> str:
    if target_host.strip():
        raw = target_host.strip()
        if "://" in raw:
            parsed = urlsplit(raw)
            host = (parsed.hostname or "").lower().rstrip(".")
        else:
            host = raw.split("/", 1)[0].lower().rstrip(".")
        if host:
            return f"host:{host}"
    for match in _URL_RE.findall(corpus):
        candidate = match.rstrip(_TRAILING_PUNCT)
        try:
            parsed = urlsplit(candidate)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower().rstrip(".")
        if host:
            port = f":{parsed.port}" if parsed.port else ""
            return f"host:{host}{port}"
    return ""


def _canonical_endpoint_key(corpus: str, endpoint: str = "", parameter: str = "") -> str:
    path_sig = ""
    params: list[str] = []

    if endpoint.strip():
        raw_ep = endpoint.strip()
        if "://" in raw_ep:
            parsed = urlsplit(raw_ep)
            path_sig = _normalize_path(parsed.path)
            params.extend(_sorted_query_params(parsed.query))
        else:
            path_part, _, query_part = raw_ep.partition("?")
            path_sig = _normalize_path(path_part)
            params.extend(_sorted_query_params(query_part))

    if not path_sig:
        for match in _URL_RE.findall(corpus):
            candidate = match.rstrip(_TRAILING_PUNCT)
            try:
                parsed = urlsplit(candidate)
            except ValueError:
                continue
            normalized = _normalize_path(parsed.path)
            if normalized:
                path_sig = normalized
                params.extend(_sorted_query_params(parsed.query))
                break

    if not path_sig:
        method_match = _METHOD_PATH_RE.search(corpus)
        if method_match:
            path_part, _, query_part = method_match.group(1).rstrip(_TRAILING_PUNCT).partition("?")
            path_sig = _normalize_path(path_part)
            params.extend(_sorted_query_params(query_part))

    if not path_sig:
        for raw_path in _BARE_PATH_RE.findall(corpus):
            candidate = raw_path.rstrip(_TRAILING_PUNCT)
            if len(candidate) <= 1 or candidate.startswith("//"):
                continue
            path_part, _, query_part = candidate.partition("?")
            normalized = _normalize_path(path_part)
            if normalized:
                path_sig = normalized
                params.extend(_sorted_query_params(query_part))
                break

    if parameter.strip():
        params.append(parameter.strip().lower())
    for match in (*_PARAM_RE.findall(corpus), *_PARAM_BEFORE_RE.findall(corpus)):
        name = match.strip().lower()
        if name:
            params.append(name)

    unique_params = sorted(dict.fromkeys(params))
    if not path_sig and not unique_params:
        return ""
    if not unique_params:
        return f"path:{path_sig}"
    return f"path:{path_sig}|params:{','.join(unique_params)}"


def compute_finding_fingerprint(
    *,
    title: str,
    summary: str = "",
    vuln_class: str = "",
    target_host: str = "",
    endpoint: str = "",
    parameter: str = "",
) -> str:
    """Return ``fp:<32 hex>`` when all three identity axes are unambiguous, else ``""``."""
    class_key = _canonical_class(vuln_class, title)
    if not class_key:
        return ""
    corpus = "\n".join(part for part in (title, summary) if part)
    asset_key = _canonical_asset_key(corpus, target_host=target_host)
    if not asset_key:
        return ""
    title_endpoint = (
        _canonical_endpoint_key(title, endpoint=endpoint, parameter=parameter) if title else ""
    )
    endpoint_key = title_endpoint or _canonical_endpoint_key(
        corpus, endpoint=endpoint, parameter=parameter
    )
    if not endpoint_key:
        return ""
    digest = hashlib.sha256(f"{class_key}\x00{asset_key}\x00{endpoint_key}".encode()).hexdigest()
    return f"fp:{digest[:32]}"


__all__ = ["compute_finding_fingerprint"]
