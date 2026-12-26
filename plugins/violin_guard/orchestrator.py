"""Generic OpenAPI/Swagger surface grouping for parallel sub-agent lane planning.

Reads discovered engagement schemas and execution receipts to surface untested API
path families with generic specialist skill routing. Contains zero target-specific
rules or evaluator knowledge.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from .core.commands.bash_ast import parse_bash_segments

__all__ = [
    "discover_schema_families",
    "route_skill_for_family",
    "schema_family_lanes",
]

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})

_FAMILY_SKILL_HINTS: tuple[tuple[re.Pattern[str], tuple[str, str]], ...] = (
    (
        re.compile(r"auth|login|token|jwt|totp|mfa|2fa|oauth|session|user|admin|role|profile"),
        ("identity-auth", "idor-access-control"),
    ),
    (re.compile(r"upload|import|export|fetch|webhook|url|file|avatar|media"), ("web-app", "ssrf")),
    (
        re.compile(r"product|search|filter|query|sort|catalog|review|comment|testimonial"),
        ("web-app", "sqli"),
    ),
    (
        re.compile(r"cart|order|checkout|coupon|referral|billing|payment|credit|wallet|price"),
        ("business-logic", "workflow-state-abuse"),
    ),
)


def route_skill_for_family(family: str) -> tuple[str, str]:
    """Select a generic specialist skill and default technique for an API path family."""
    key = family.strip().lower()
    for pattern, choice in _FAMILY_SKILL_HINTS:
        if pattern.search(key):
            return choice
    return ("pentest", "recon")


def _load_openapi_spec(eng_dir: Path) -> dict[str, Any] | None:
    recon_dir = eng_dir / "evidence" / "recon"
    if not recon_dir.is_dir():
        return None
    specs = sorted(
        p
        for pat in ("*openapi*.json", "*swagger*.json", "*openapi*.txt", "*swagger*.txt")
        for p in recon_dir.rglob(pat)
    )
    for spec_path in specs:
        try:
            raw = spec_path.read_text(encoding="utf-8", errors="replace")
            if "{" not in raw:
                continue
            parsed = json.loads(raw[raw.index("{") :])
        except (OSError, ValueError):
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("paths"), dict):
            return parsed
    return None


def _family_for_path(path: str) -> str:
    parts = [p for p in path.strip("/").split("/") if p and not p.startswith("{")]
    # Skip common API version prefixes (/api/v1/users -> users).
    idx = 0
    while idx < len(parts) and re.fullmatch(r"api|v\d+(?:\.\d+)?", parts[idx], re.I):
        idx += 1
    if idx < len(parts):
        return parts[idx].lower()
    return parts[0].lower() if parts else "root"


# Options whose next argv token is a value, not a flag (prevents misreading -H/-o values).
_CURL_VALUE_OPTIONS = frozenset(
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
_CURL_DATA_OPTIONS = frozenset(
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


def _infer_http_method_from_words(words: list[str]) -> str:
    """Infer the HTTP method a single curl/wget invocation sends from parsed argv."""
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
            explicit = words[idx + 1].strip("'\"").lower()
            idx += 2
            continue
        if tok.startswith("--request="):
            explicit = tok.split("=", 1)[1].strip("'\"").lower()
            idx += 1
            continue
        if tok.startswith("-X") and len(tok) > 2:
            explicit = tok[2:].strip("'\"").lower()
            idx += 1
            continue
        if tok in _CURL_VALUE_OPTIONS:
            idx += 2
            continue
        if tok in _CURL_DATA_OPTIONS:
            has_data = True
            idx += 2
            continue
        if tok in {"-G", "--get"}:
            force_get = True
        elif any(tok.startswith(f"{opt}=") for opt in _CURL_DATA_OPTIONS if opt.startswith("--")):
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
        return "get"
    if has_data:
        return "post"
    if is_head:
        return "head"
    return "get"


def _infer_http_method(raw_command: str) -> str:
    """Infer the HTTP method a single curl/wget command string actually sends."""
    segments = [
        segment
        for segment in parse_bash_segments(raw_command)
        if str(getattr(segment, "executable", "")).lower() in {"curl", "wget"}
    ]
    if segments:
        return _infer_http_method_from_words(segments[0].words)
    return _infer_http_method_from_words(raw_command.split())


def _tested_exec_commands(eng_dir: Path) -> list[tuple[str, str]]:
    """Return ``(method, command_lower)`` pairs from execution receipts.

    Each ``curl``/``wget`` segment is scored separately: a compound command such as
    ``T=$(curl -X POST .../auth/login) && curl -isS .../users/1`` issues a ``POST``
    to the login route and a ``GET`` to the users route.
    """
    exec_dir = eng_dir / "evidence" / "executions"
    if not exec_dir.is_dir():
        return []
    rows: list[tuple[str, str]] = []
    for rec in exec_dir.glob("*.json"):
        try:
            data = json.loads(rec.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        cmd = str(data.get("command") or "")
        low = cmd.lower()
        segments = [
            segment
            for segment in parse_bash_segments(cmd)
            if str(getattr(segment, "executable", "")).lower() in {"curl", "wget"}
        ]
        if not segments:
            rows.append((_infer_http_method(cmd), low))
            continue
        for segment in segments:
            raw = str(getattr(segment, "raw_text", "") or low)
            rows.append((_infer_http_method_from_words(segment.words), raw.lower()))
    return rows


def discover_schema_families(eng_dir: str | Path) -> list[dict[str, Any]]:
    """Group discovered OpenAPI/Swagger operations by path family with method+path tested status."""
    root = Path(eng_dir)
    spec = _load_openapi_spec(root)
    if spec is None:
        return []
    exec_rows = _tested_exec_commands(root)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for path, item in sorted(spec["paths"].items()):
        if not isinstance(item, dict):
            continue
        family = _family_for_path(path)
        pat = re.compile(
            re.escape(re.sub(r"\{[^}]+\}", "___", path.lower().rstrip("/"))).replace(
                "___", r"[^/?\s'\"]+"
            )
            + r"(?:[/?#\s'\"]|$)"
        )
        seen_methods = {method for method, cmd in exec_rows if pat.search(cmd)}
        for method in sorted(item):
            if method.lower() in _HTTP_METHODS:
                grouped[family].append(
                    {
                        "op": f"{method.upper()} {path}",
                        "tested": method.lower() in seen_methods,
                    }
                )
    families: list[dict[str, Any]] = []
    for family in sorted(grouped):
        ops = grouped[family]
        untested = [entry["op"] for entry in ops if not entry["tested"]]
        skill, technique = route_skill_for_family(family)
        families.append(
            {
                "family": family,
                "skill": skill,
                "technique": technique,
                "total_ops": len(ops),
                "untested_ops": untested,
                "all_ops": [entry["op"] for entry in ops],
            }
        )
    return families


def schema_family_lanes(eng_dir: str | Path) -> list[dict[str, Any]]:
    """Untested OpenAPI path families as delegate lanes (``lane_id``/``family``/``op_count``)."""
    return [
        {
            "lane_id": f"api-{fam['family']}",
            "family": fam["family"],
            "skill": fam["skill"],
            "op_count": len(fam["untested_ops"]),
        }
        for fam in discover_schema_families(eng_dir)
        if fam["untested_ops"]
    ]
