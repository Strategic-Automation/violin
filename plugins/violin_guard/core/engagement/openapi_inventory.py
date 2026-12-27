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

from ..commands.bash_ast import parse_bash_segments
from ..commands.http_cli import (
    infer_http_method as _cli_infer_http_method,
)
from ..commands.http_cli import (
    infer_http_method_from_words as _cli_infer_http_method_from_words,
)
from ..evidence.http_observations import HTTP_METHODS

__all__ = [
    "discover_schema_families",
    "route_skill_for_family",
    "schema_family_lanes",
]

_HTTP_METHODS = frozenset(method.lower() for method in HTTP_METHODS)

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


def _infer_http_method_from_words(words: list[str]) -> str:
    """Infer the lowercase HTTP method a single curl/wget invocation sends from parsed argv."""
    return _cli_infer_http_method_from_words(words).lower()


def _infer_http_method(raw_command: str) -> str:
    """Infer the lowercase HTTP method a single curl/wget command string actually sends."""
    return _cli_infer_http_method(raw_command).lower()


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
            if str(getattr(segment, "executable", "")).lower().removesuffix(".exe")
            in {"curl", "wget"}
        ]
        if not segments:
            rows.append((_infer_http_method(cmd), low))
            continue
        for segment in segments:
            raw = str(getattr(segment, "raw_text", "") or low)
            rows.append((_infer_http_method_from_words(segment.words), raw.lower()))
    return rows


def _sanitize_braces(text: str) -> str:
    """Replace ``{param}`` placeholders with ``<param>`` to avoid brace interpolation."""
    return re.sub(r"\{([^}]+)\}", r"<\1>", text)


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
        untested = [_sanitize_braces(entry["op"]) for entry in ops if not entry["tested"]]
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
            "lane_id": _sanitize_braces(f"api-{fam['family']}"),
            "family": _sanitize_braces(str(fam["family"])),
            "skill": fam["skill"],
            "op_count": len(fam["untested_ops"]),
        }
        for fam in discover_schema_families(eng_dir)
        if fam["untested_ops"]
    ]
