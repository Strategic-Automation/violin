"""Audit contract for Hermes' arbitrary ``execute_code`` tool.

``execute_code`` can run arbitrary Python outside Violin's typed executor.  It
therefore remains available only with explicit engagement metadata and produces
an engagement-local source receipt plus a command-history record.
"""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import math
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..core.commands.targets import (
    KNOWN_FILE_EXTENSIONS,
    _host_in_scope_data,
    extract_target_candidates,
    normalize_target,
    resolve_target,
)
from ..core.engagement import state
from ..core.engagement.ptt import find_active_task, parse_ptt
from ..core.evidence import history
from ..core.evidence.redaction import REDACTED, SENSITIVE_FIELD_KEYS, redact_text
from ..gates import command, scope_gate
from .execution import PREVIEW_BYTES

_HEADER = re.compile(r"^\s*#\s*violin:\s*(\{.*\})\s*$")
_DOCUMENTED_FIELDS = frozenset({"eng_dir", "phase"})
_REQUIRED_FIELDS = frozenset({"eng_dir", "phase", "target", "session_id"})
_HEADER_FORM = '# violin: {"eng_dir":"<path>","phase":"<phase>"}'
_HEADER_ERROR = (
    "execute_code requires the first-line metadata header 'eng_dir' and 'phase' "
    "(target and session_id are filled from engagement state). "
    "Header format (line 1 of code): "
    + _HEADER_FORM
    + ' Example: # violin: {"eng_dir":"/engagements/<client>","phase":"RECON"}'
)

# Match the executor's 32 KiB preview budget so result manifests remain useful
# without becoming an unbounded second copy of tool output.
MAX_STORED_RESULT_BYTES = PREVIEW_BYTES

_LOCAL_PATH_EXTENSIONS = KNOWN_FILE_EXTENSIONS
_LOCAL_PATH_RE = re.compile(r"(?i)evidence/|state/|scope/|\./|\.\./|/tmp/|\.creds/")
_LOCAL_ANALYSIS_IMPORTS = frozenset(
    {
        "ast",
        "base64",
        "binascii",
        "collections",
        "csv",
        "dataclasses",
        "datetime",
        "decimal",
        "difflib",
        "enum",
        "fractions",
        "functools",
        "gzip",
        "hashlib",
        "hmac",
        "html",
        "io",
        "itertools",
        "json",
        "math",
        "mimetypes",
        "numbers",
        "operator",
        "pathlib",
        "pprint",
        "random",
        "re",
        "secrets",
        "stat",
        "statistics",
        "string",
        "struct",
        "tarfile",
        "tempfile",
        "textwrap",
        "time",
        "typing",
        "unicodedata",
        "urllib.parse",
        "uuid",
        "xml.etree.ElementTree",
        "zipfile",
        "zlib",
        "pandas",
        "numpy",
        "yaml",
        "pydantic",
    }
)
_TARGET_CAPABLE_NAMES = frozenset(
    {
        "aiohttp",
        "asyncssh",
        "ctypes",
        "ftplib",
        "httpx",
        "importlib",
        "os",
        "paramiko",
        "playwright",
        "pwn",
        "requests",
        "scapy",
        "selenium",
        "socket",
        "subprocess",
        "sys",
        "telnetlib",
        "urllib",
        "webbrowser",
    }
)
_DYNAMIC_EXECUTION_CALLS = frozenset(
    {
        "__import__",
        "compile",
        "connect",
        "connect_ex",
        "create_connection",
        "eval",
        "exec",
        "execv",
        "execve",
        "fork",
        "popen",
        "spawn",
        "system",
        "urlopen",
    }
)


def _load_scope_data(eng_dir: str | Path) -> dict:
    """Return the parsed scope.yaml for an engagement, or {} when it is absent."""
    scope_path = state.resolve_eng_dir(str(eng_dir)) / "scope" / "scope.yaml"
    if not scope_path.exists():
        return {}
    return scope_gate.load_scope(scope_path)


def _resolve_target(eng_dir: str) -> str:
    """Return the engagement's single declared in-scope target from scope.yaml."""
    scope_path = state.resolve_eng_dir(eng_dir) / "scope" / "scope.yaml"
    scope_data = scope_gate.load_scope(scope_path)
    target = resolve_target(scope_data, None, None)
    if not target:
        raise ValueError("no single declared target in scope")
    return target


def parse_metadata(source: object) -> tuple[dict[str, str] | None, str | None]:
    """Parse the required first-line Violin JSON header from Python source."""
    if not isinstance(source, str) or not source.strip():
        return None, "execute_code requires a non-empty `code` string"
    first_line = source.splitlines()[0] if source.splitlines() else ""
    match = _HEADER.fullmatch(first_line)
    if not match:
        return (
            None,
            f"execute_code requires first-line metadata: {_HEADER_FORM} (saw line 1: {first_line!r})",
        )
    try:
        raw = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        return None, f"execute_code metadata must be valid JSON: {exc.msg}"
    if not isinstance(raw, dict):
        return None, _HEADER_ERROR
    if set(raw) == _DOCUMENTED_FIELDS:
        try:
            target = _resolve_target(raw["eng_dir"])
            session_id = state.resolve_session_id(raw["eng_dir"])
        except Exception as exc:
            cause = str(exc).strip()
            return None, _HEADER_ERROR + (f" Cause: {cause}" if cause else "")
        if not target or not session_id:
            missing = [
                name for name, val in (("target", target), ("session_id", session_id)) if not val
            ]
            return (
                None,
                f"{_HEADER_ERROR} Missing engagement state: {', '.join(missing)}.",
            )
        raw["target"] = target
        raw["session_id"] = session_id
    elif set(raw) != _REQUIRED_FIELDS:
        return None, _header_field_error(set(raw))
    if not all(isinstance(raw[name], str) and raw[name].strip() for name in _REQUIRED_FIELDS):
        return None, "execute_code metadata values must be non-empty strings"
    return {name: raw[name].strip() for name in _REQUIRED_FIELDS}, None


def _header_field_error(found: set[str]) -> str:
    """Name the offending metadata keys instead of restating the template alone.

    Restating the form reads as though the header were missing entirely, which
    hides the real mistake — usually an extra key the caller invented.
    """
    parts = []
    extra = sorted(found - _DOCUMENTED_FIELDS)
    missing = sorted(_DOCUMENTED_FIELDS - found)
    if extra:
        parts.append("unexpected key(s): " + ", ".join(repr(key) for key in extra))
    if missing:
        parts.append("missing key(s): " + ", ".join(repr(key) for key in missing))
    return (
        _HEADER_ERROR
        + " "
        + "("
        + "; ".join(parts)
        + ". Write only "
        + ", ".join(sorted(_DOCUMENTED_FIELDS))
        + " — target and session_id are resolved for you)"
    )


def _is_local_analysis_import(module_name: str) -> bool:
    """True when ``module_name`` matches an allowed local-analysis module or submodule."""
    if not module_name:
        return False
    return any(
        module_name == allowed or module_name.startswith(f"{allowed}.")
        for allowed in _LOCAL_ANALYSIS_IMPORTS
    )


def _classify_tree(tree: ast.AST) -> str:
    """Classify a parsed module as target-capable or local analysis."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(not _is_local_analysis_import(alias.name) for alias in node.names):
                return "target_touching"
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level or not module:
                return "target_touching"
            if _is_local_analysis_import(module):
                if any(
                    not _is_local_analysis_import(f"{module}.{alias.name}")
                    and alias.name in _TARGET_CAPABLE_NAMES
                    for alias in node.names
                ):
                    return "target_touching"
            elif any(
                not _is_local_analysis_import(f"{module}.{alias.name}") for alias in node.names
            ):
                return "target_touching"
        elif isinstance(node, ast.Name) and node.id in _TARGET_CAPABLE_NAMES:
            return "target_touching"
        elif isinstance(node, ast.Call):
            name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else node.func.attr
                if isinstance(node.func, ast.Attribute)
                else ""
            )
            if name in _DYNAMIC_EXECUTION_CALLS:
                return "target_touching"
    return "local_analysis"


def execution_class(source: object) -> str:
    """Classify whether Python can touch a target or launch another process.

    This changes review accounting, never authorization. Unknown imports and
    dynamic execution primitives fail closed as target-capable.
    """
    return _classify_tree(ast.parse(str(source)))


def _audit_command_text(classification: str, digest: str, target: str) -> str:
    """Return the single canonical command identity used by gate, receipt, and history."""
    return f"execute_code class={classification} sha256={digest} target={target}"


def _resolve_inferred_metadata(
    tree: ast.AST,
    *,
    inferred_eng_dir: str | None,
    inferred_phase: str | None,
    inferred_session_id: str | None,
) -> tuple[dict[str, str] | None, str | None, str]:
    """Infer metadata for headerless execute_code from bound session/lane state."""
    eng_raw, sess_raw = str(inferred_eng_dir or "").strip(), str(inferred_session_id or "").strip()
    if not eng_raw or not sess_raw:
        return (
            None,
            "execute_code requires either a bound session engagement (call violin_status first) "
            f"or first-line metadata: {_HEADER_FORM}",
            "",
        )
    classification, eng_path = _classify_tree(tree), state.resolve_eng_dir(eng_raw)
    phase = str(inferred_phase or "").strip()
    if not phase:
        if classification != "local_analysis":
            return (
                None,
                "execute_code target-capable code requires an active [~] PTT task phase "
                f"or explicit first-line metadata: {_HEADER_FORM}",
                "",
            )
        ckpt = state.read_json(eng_path / "state" / "checkpoint.json")
        ckpt_phase = str(ckpt.get("phase_current") or "").strip() if isinstance(ckpt, dict) else ""
        # Avoid defaulting to SCOPING when scope.yaml only permits assessment phases.
        phase = ckpt_phase if ckpt_phase and ckpt_phase.upper() != "SCOPING" else "RECON"
    try:
        target = _resolve_target(str(eng_path))
    except Exception as exc:
        if classification != "local_analysis":
            return (
                None,
                f"execute_code target-capable code needs explicit target metadata ({exc}): "
                '{"eng_dir":"<path>","phase":"<phase>","target":"<host>","session_id":"<id>"}',
                "",
            )
        targets_block = _load_scope_data(eng_path).get("targets") or {}
        target = next(
            (
                str(v).strip()
                for k in ("ip_addresses", "in_scope_urls", "domains")
                for v in (targets_block.get(k) or [])
                if str(v).strip()
            ),
            "local",
        )
    return (
        {"eng_dir": str(eng_path), "phase": phase, "target": target, "session_id": sess_raw},
        None,
        classification,
    )


def _validate_source_and_classify(
    source: object,
    *,
    trusted_session_id: str | None = None,
    lane_id: str = state.DEFAULT_LANE,
    inferred_eng_dir: str | None = None,
    inferred_phase: str | None = None,
    inferred_session_id: str | None = None,
) -> tuple[dict[str, str] | None, str | None, str]:
    """Validate metadata (explicit header or session inference) and classify source in one pass."""
    if not isinstance(source, str) or not source.strip():
        return None, "execute_code requires a non-empty `code` string", ""
    has_header = source.splitlines()[0].lstrip().startswith("# violin:")
    if has_header:
        metadata, error = parse_metadata(source)
        if error or metadata is None:
            return None, error, ""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return None, f"execute_code source must parse as Python: {exc.msg}", ""
    if has_header:
        classification = _classify_tree(tree)
    else:
        metadata, error, classification = _resolve_inferred_metadata(
            tree,
            inferred_eng_dir=inferred_eng_dir,
            inferred_phase=inferred_phase,
            inferred_session_id=inferred_session_id or trusted_session_id,
        )
        if error or metadata is None:
            return None, error, ""
    digest = source_digest(source)
    eng_dir = state.resolve_eng_dir(metadata["eng_dir"])
    gate = command.check_command(
        command.CheckCommandArgs(
            command=_audit_command_text(classification, digest, metadata["target"]),
            phase=metadata["phase"],
            eng_dir=str(eng_dir),
            scope=str(eng_dir / "scope" / "scope.yaml"),
            target=metadata["target"],
            session_id=metadata["session_id"],
            trusted_session_id=trusted_session_id,
            lane_id=lane_id or state.DEFAULT_LANE,
            account_sync=classification == "target_touching",
        )
    )
    if gate.errors:
        return None, "execute_code blocked by Violin guard: " + "; ".join(gate.errors), ""
    declared = normalize_target(metadata["target"])
    scope_data = _load_scope_data(eng_dir)
    foreign: dict[str, int] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        value = node.value
        if not _names_network_endpoint(value):
            continue  # Identifier-shaped text is not a network endpoint.
        if (
            _is_local_path_literal(value)
            and "://" not in value
            and not value.strip().startswith("//")
        ):
            continue  # Local filename and path strings are not network targets.
        for candidate in extract_target_candidates(f"probe {value}"):
            normalized = normalize_target(candidate)
            if normalized in {declared, "localhost", "127.0.0.1", "0.0.0.0", "::", "::1"}:
                continue
            # A literal covered by an in-scope CIDR/range is in scope, not foreign.
            if scope_data and _host_in_scope_data(scope_data, normalized):
                continue
            foreign.setdefault(normalized, node.lineno)
    if foreign:
        located = ", ".join(f"{target} (line {line})" for target, line in sorted(foreign.items()))
        return (
            None,
            "execute_code contains non-local target literals that differ from declared target: "
            + located,
            "",
        )
    return metadata, None, classification


def validate_source(source: object) -> tuple[dict[str, str] | None, str | None]:
    """Validate metadata against the same engagement gates as command execution."""
    metadata, error, _ = _validate_source_and_classify(source)
    return metadata, error


def _is_local_path_literal(value: str) -> bool:
    """True when a string literal is clearly a local file path, not a network target.

    Guards the execute_code target-literal scanner against false positives on
    evidence paths and temp paths that appear inside code payloads.
    """
    stripped = value.strip()
    if not stripped:
        return True
    lowered = stripped.lower()
    if _LOCAL_PATH_RE.search(lowered):
        return True
    if "\\" in stripped:
        return True
    return any(lowered.endswith(ext) for ext in _LOCAL_PATH_EXTENSIONS)


def _names_network_endpoint(value: str) -> bool:
    """True when a literal names a network endpoint the guard can identify.

    A URL scheme or an IP address identifies an endpoint. Identifier-shaped text
    (DOM API names, module paths, search patterns) does not, and a bare hostname
    cannot be told apart from one, so it is left to the command gate that sees
    what is actually contacted.
    """
    if not any(character.isalnum() for character in value):
        # Punctuation and separators cannot name a host. Every real host, IP or
        # URL carries at least one alphanumeric character; without this check
        # "::" — the IPv6 unspecified address, and a common log separator —
        # parses as a network target and blocks an in-scope script.
        return False
    if "://" in value or value.lstrip().startswith("//"):
        return True
    for word in value.split():
        try:
            ipaddress.ip_address(normalize_target(word))
        except ValueError:
            continue
        return True
    return False


def source_digest(source: object) -> str:
    return hashlib.sha256(str(source).encode("utf-8")).hexdigest()


def prepare_execution(
    source: object,
    *,
    trusted_session_id: str | None = None,
    lane_id: str = state.DEFAULT_LANE,
    pre_commit_check: Any = None,
    inferred_eng_dir: str | None = None,
    inferred_phase: str | None = None,
    inferred_session_id: str | None = None,
) -> tuple[dict[str, str], Path]:
    """Persist intent and account only for target-capable dispatches."""
    effective_lane = lane_id or state.DEFAULT_LANE
    if trusted_session_id and effective_lane == state.DEFAULT_LANE:
        lane_eng_dir = str(inferred_eng_dir or "").strip()
        parsed_meta, _parse_err = parse_metadata(source)
        if parsed_meta and parsed_meta.get("eng_dir"):
            lane_eng_dir = parsed_meta["eng_dir"]
        if lane_eng_dir:
            from ..core.engagement import sessions

            effective_lane = sessions.lane_for_session(lane_eng_dir, trusted_session_id)
    metadata, error, classification = _validate_source_and_classify(
        source,
        trusted_session_id=trusted_session_id,
        lane_id=effective_lane,
        inferred_eng_dir=inferred_eng_dir,
        inferred_phase=inferred_phase,
        inferred_session_id=inferred_session_id,
    )
    if error or metadata is None:
        raise ValueError(error or "execute_code validation failed")
    if classification == "target_touching" and callable(pre_commit_check):
        turn_block = pre_commit_check(metadata, classification)
        if turn_block:
            raise ValueError(str(turn_block))
    eng_dir = state.resolve_eng_dir(metadata["eng_dir"])
    digest = source_digest(source)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    audit_id = str(uuid.uuid4())
    evidence_dir = eng_dir / "evidence" / "executions"
    source_path = evidence_dir / f"{stamp}-{audit_id[:8]}-execute-code.py"
    receipt_path = evidence_dir / f"{stamp}-{audit_id[:8]}-execute-code.json"
    state.ensure_dir(evidence_dir)
    state.atomic_text(source_path, str(source))
    command_text = _audit_command_text(classification, digest, metadata["target"])
    receipt = {
        "schema_version": 1,
        "audit_id": audit_id,
        "eng_dir": str(eng_dir),
        "lane_id": effective_lane,
        "status": "starting",
        "command": command_text,
        "execution_class": classification,
        "sync_accounted": classification == "target_touching",
        "source_digest": digest,
        "phase": metadata["phase"],
        "target": metadata["target"],
        "session_id": metadata["session_id"],
        "started_at": state.timestamp(),
        "evidence_paths": {
            "manifest": receipt_path.relative_to(eng_dir).as_posix(),
            "source": source_path.relative_to(eng_dir).as_posix(),
        },
    }
    state.atomic_json(receipt_path, receipt)
    if classification == "target_touching":
        try:
            task_id = ""
            if effective_lane != state.DEFAULT_LANE:
                lane_info = state.get_lane(eng_dir, effective_lane) or {}
                task_id = str(lane_info.get("task_id") or "").strip()
            if not task_id:
                active = find_active_task(parse_ptt(eng_dir / "state" / "ptt.md"))
                task_id = active.id if active else ""
            remaining = state.commit_execution_start(
                eng_dir,
                command_text,
                metadata["phase"],
                task_id,
                audit_id,
                lane_id=effective_lane,
            )[0]
        except Exception as exc:
            receipt.update(status="failed_to_dispatch", error=str(exc))
            state.atomic_json(receipt_path, receipt)
            raise
    else:
        remaining = state.sync_credit_remaining(eng_dir, metadata["phase"], lane_id=effective_lane)
    receipt["sync_credit_remaining"] = remaining
    state.atomic_json(receipt_path, receipt)
    return metadata, receipt_path


def record_completion(
    source: object,
    result: object,
    duration_ms: object = 0,
    *,
    receipt_path: str | Path,
) -> Path:
    """Finalize the pre-dispatch receipt and append one explicit history record."""
    digest = source_digest(source)
    receipt_file = Path(receipt_path)
    with state.lock_file(receipt_file):
        receipt = state.read_json(receipt_file)
        if receipt.get("source_digest") != digest:
            raise ValueError("execute_code completion does not match its intent receipt")
        if receipt.get("status") != "starting":
            raise ValueError(
                f"execute_code intent receipt is already finalized as {receipt.get('status')}"
            )
        stored_eng_dir = str(receipt.get("eng_dir") or "").strip()
        stored_phase = str(receipt.get("phase") or "").strip()
        if not stored_eng_dir or not stored_phase:
            raise ValueError("execute_code intent receipt is missing eng_dir or phase")
        eng_dir = state.resolve_eng_dir(stored_eng_dir)

        # Command identity is created before dispatch and is also stored in the
        # pending sync batch.  Keep it byte-for-byte stable so review/rebind can
        # reconcile the completed execution against that batch.  Outcome metadata
        # belongs in the receipt and dedicated history fields, not in command=.
        command_text = str(receipt.get("command") or "").strip()
        if not command_text:
            raise ValueError("execute_code intent receipt has no command identity")
        summary = _result_summary(result, duration_ms)
        completed_receipt = {
            **receipt,
            "status": "completed" if summary["status"] == "ok" else "completed_with_error",
            "completed_at": state.timestamp(),
            "duration_ms": summary["duration_ms"],
            "exit_code": summary["exit_code"],
            "result": summary["result"],
        }
        receipt_rel = receipt_file.resolve().relative_to(eng_dir.resolve()).as_posix()
        history.append_history(
            eng_dir,
            command_text,
            stored_phase,
            summary["exit_code"],
            receipt_rel,
            status=str(completed_receipt["status"]),
            execution_id=str(receipt.get("audit_id") or ""),
        )
        state.atomic_json(receipt_file, completed_receipt)
    return receipt_file


def abandon_execution(receipt_path: str | Path, reason: str) -> None:
    """Close a prepared intent that cannot receive a post-tool completion."""
    receipt_file = Path(receipt_path)
    with state.lock_file(receipt_file):
        receipt = state.read_json(receipt_file)
        if receipt.get("status") != "starting":
            return
        stored_eng_dir = str(receipt.get("eng_dir") or "").strip()
        eng_dir = Path(stored_eng_dir) if stored_eng_dir else receipt_file.resolve().parents[2]
        command_text = str(receipt.get("command") or "").strip()
        abandoned = {
            **receipt,
            "status": "abandoned",
            "completed_at": state.timestamp(),
            "exit_code": -1,
            "error": reason,
        }
        if command_text:
            receipt_rel = receipt_file.resolve().relative_to(eng_dir.resolve()).as_posix()
            history.append_history(
                eng_dir,
                command_text,
                str(receipt.get("phase") or "RECON"),
                -1,
                receipt_rel,
                status="abandoned",
                execution_id=str(receipt.get("audit_id") or ""),
            )
        state.atomic_json(receipt_file, abandoned)


def _normalized_result_key(key: object) -> str:
    return re.sub(r"[-\s]+", "_", str(key).strip().casefold())


def _normalize_result_value(value: object, *, redact: bool) -> Any:
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            normalized_key = str(key)
            if redact and _normalized_result_key(key) in SENSITIVE_FIELD_KEYS:
                normalized[normalized_key] = REDACTED
            else:
                normalized[normalized_key] = _normalize_result_value(item, redact=redact)
        return normalized
    if isinstance(value, list | tuple):
        return [_normalize_result_value(item, redact=redact) for item in value]
    if isinstance(value, str):
        return redact_text(value) if redact else value
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    rendered = str(value)
    return redact_text(rendered) if redact else rendered


def _canonical_result_json(value: object) -> str:
    # ASCII escapes make every normalized JSON value UTF-8 encodable, including
    # JSON strings containing unpaired surrogate escapes from arbitrary tools.
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _bounded_result(result: object) -> tuple[dict[str, Any], object]:
    if isinstance(result, str):
        original_text = result
        try:
            parsed = json.loads(result)
        except json.JSONDecodeError:
            parsed = {"error": "non-JSON tool result"}
            stored_text = redact_text(result)
            parsed_as_json = False
            representation_type = "text"
        else:
            stored_text = _canonical_result_json(_normalize_result_value(parsed, redact=True))
            parsed_as_json = True
            representation_type = "json"
    else:
        parsed = result
        original_text = _canonical_result_json(_normalize_result_value(result, redact=False))
        stored_text = _canonical_result_json(_normalize_result_value(result, redact=True))
        parsed_as_json = True
        representation_type = "json"

    original_size = len(original_text.encode("utf-8"))
    stored_bytes = stored_text.encode("utf-8")
    truncated = len(stored_bytes) > MAX_STORED_RESULT_BYTES
    if truncated:
        stored_text = stored_bytes[:MAX_STORED_RESULT_BYTES].decode("utf-8", errors="ignore")
        stored_bytes = stored_text.encode("utf-8")
    return (
        {
            "parsed_as_json": parsed_as_json,
            "representation_type": representation_type,
            "original_size_bytes": original_size,
            "stored_size_bytes": len(stored_bytes),
            "max_stored_size_bytes": MAX_STORED_RESULT_BYTES,
            "truncated": truncated,
            "value": stored_text,
        },
        parsed,
    )


def _result_summary(result: object, duration_ms: object) -> dict[str, Any]:
    bounded_result, parsed = _bounded_result(result)
    failed = isinstance(parsed, dict) and bool(parsed.get("error"))
    try:
        elapsed = max(0, int(duration_ms))
    except (TypeError, ValueError):
        elapsed = 0
    return {
        "status": "error" if failed else "ok",
        "exit_code": int(failed),
        "duration_ms": elapsed,
        "result": bounded_result,
    }


__all__ = [
    "MAX_STORED_RESULT_BYTES",
    "abandon_execution",
    "execution_class",
    "parse_metadata",
    "prepare_execution",
    "record_completion",
    "source_digest",
    "validate_source",
]
