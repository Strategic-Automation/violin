"""Deterministic, fail-closed output reducers for structured scanner artifacts.

Reducers extract bounded navigation summaries (counts, key fields, anomalies)
from saved raw scanner outputs without invoking an LLM and without modifying or
deleting the raw evidence file or its execution receipt.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

from ..commands.bash_ast import parse_bash_segments

ADVISORY = "Navigation summary only; cite raw evidence and receipt for findings."

_FORBIDDEN_XML_ENTITY_RE = re.compile(r"<!\s*ENTITY\b", re.IGNORECASE)
_XML_DOCTYPE_RE = re.compile(r"<!\s*DOCTYPE\b([^>]*)", re.IGNORECASE | re.DOTALL)


def _reject_unsafe_xml_declarations(raw_text: str) -> None:
    """Reject the entity-expansion vectors, not the bare declaration Nmap itself writes.

    Nmap emits ``<!DOCTYPE nmaprun>`` in its own ``-oX`` output, so refusing every
    DOCTYPE made the reducer unusable on real nmap evidence — the case it exists for.
    Refusing a bare declaration buys nothing: ``ElementTree`` never resolves external
    entities. What has to stay refused is an ``<!ENTITY>`` declaration (the expansion
    vector), a ``SYSTEM``/``PUBLIC`` external identifier, and an internal subset
    (``[ ... ]``) that could define one.
    """
    if _FORBIDDEN_XML_ENTITY_RE.search(raw_text):
        raise ValueError("XML rejected: forbidden ENTITY declaration")
    for match in _XML_DOCTYPE_RE.finditer(raw_text):
        header = match.group(1)
        if "[" in header or re.search(r"\b(?:SYSTEM|PUBLIC)\b", header, re.IGNORECASE):
            raise ValueError(
                "XML rejected: forbidden DOCTYPE internal subset or external identifier"
            )


_TOOL_EXTENSION_SPECS: dict[tuple[str, str], tuple[str, str]] = {
    ("nmap", ".xml"): ("nmap", "xml"),
    ("nuclei", ".jsonl"): ("nuclei", "jsonl"),
    ("ffuf", ".json"): ("ffuf", "json"),
    ("ffuf", ".ejson"): ("ffuf", "ejson"),
}

_KNOWN_SCANNER_TOOLS = frozenset(tool for tool, _ in _TOOL_EXTENSION_SPECS)

_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": 5,
}

_MAX_FIELD_CHARS = 512
_MAX_LIST_ELEMENTS = 20


def _clip_str(value: Any, limit: int = _MAX_FIELD_CHARS) -> str:
    text = str(value) if value is not None else ""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def _encoded_size(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


def _command_executables(command: str) -> list[str]:
    """Return distinct executed binary names from a command string, in order."""
    executables: list[str] = []
    for seg in parse_bash_segments(command or ""):
        if not seg.executable:
            continue
        exe = seg.executable.removesuffix(".exe").lower()
        if exe not in executables:
            executables.append(exe)
    return executables


def infer_command_tool(command: str) -> str:
    """Return the primary executed binary name from a shell command string."""
    executables = _command_executables(command)
    for exe in executables:
        if exe in _KNOWN_SCANNER_TOOLS:
            return exe
    return executables[0] if executables else ""


def infer_reducer_spec(command: str, evidence_outputs: list[str]) -> tuple[str, str] | None:
    """Derive ``(tool, fmt)`` strictly from executed command and declared output extensions.

    Never inspects target-controlled artifact content.
    """
    if not command or not evidence_outputs:
        return None
    executables = _command_executables(command)
    if not executables:
        return None
    for output in evidence_outputs:
        ext = Path(str(output).strip()).suffix.lower()
        if not ext:
            continue
        for exe in executables:
            spec = _TOOL_EXTENSION_SPECS.get((exe, ext))
            if spec is not None:
                return spec
    return None


def _parse_nmap_port(
    port_el: ET.Element,
    primary_host: str,
    host_state: str,
    services_counter: Counter[str],
    anomalies: list[dict[str, Any]],
) -> tuple[dict[str, Any], str]:
    """Parse one Nmap ``<port>`` element, updating service counts and anomalies."""
    protocol = port_el.get("protocol", "")
    raw_port = port_el.get("portid", "")
    port_val: int | str = int(raw_port) if raw_port.isdigit() else raw_port

    pstate_el = port_el.find("state")
    port_state = pstate_el.get("state", "unknown") if pstate_el is not None else "unknown"

    svc_el = port_el.find("service")
    svc_name = svc_el.get("name", "") if svc_el is not None else ""
    product = svc_el.get("product", "") if svc_el is not None else ""
    version = svc_el.get("version", "") if svc_el is not None else ""
    extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
    method = svc_el.get("method", "") if svc_el is not None else ""
    conf_raw = svc_el.get("conf", "") if svc_el is not None else ""
    conf_val: int | str = int(conf_raw) if conf_raw.isdigit() else conf_raw
    cpes = (
        [
            _clip_str(c.text.strip(), 256)
            for c in svc_el.findall("cpe")
            if c.text and c.text.strip()
        ][:_MAX_LIST_ELEMENTS]
        if svc_el is not None
        else []
    )

    if svc_name:
        services_counter[svc_name] += 1
    if svc_name == "tcpwrapped":
        anomalies.append(
            {
                "type": "tcpwrapped",
                "host": primary_host,
                "port": port_val,
                "protocol": protocol,
            }
        )
    if port_state == "open" and isinstance(conf_val, int) and conf_val < 5:
        anomalies.append(
            {
                "type": "low_confidence_service",
                "host": primary_host,
                "port": port_val,
                "protocol": protocol,
                "service": svc_name,
                "conf": conf_val,
            }
        )
    if "filtered" in port_state:
        anomalies.append(
            {
                "type": "filtered_port_state",
                "host": primary_host,
                "port": port_val,
                "protocol": protocol,
                "state": port_state,
            }
        )

    item = {
        "host": primary_host,
        "host_state": host_state,
        "port": port_val,
        "protocol": protocol,
        "state": port_state,
        "service": svc_name,
        "product": _clip_str(product),
        "version": _clip_str(version),
        "extrainfo": _clip_str(extrainfo),
        "method": method,
        "conf": conf_val,
        "cpe": cpes,
    }
    return item, port_state


def _parse_nmap_xml(raw_text: str) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    """Parse Nmap XML fail-closed against entity-expansion declarations."""
    _reject_unsafe_xml_declarations(raw_text)
    if not raw_text.strip():
        raise ValueError("empty Nmap XML file")

    root = ET.fromstring(raw_text)
    if root.tag != "nmaprun":
        raise ValueError(f"invalid Nmap XML root tag: {root.tag!r}")

    hosts = root.findall("host")
    hosts_by_state: Counter[str] = Counter()
    ports_by_state: Counter[str] = Counter()
    services_counter: Counter[str] = Counter()
    anomalies: list[dict[str, Any]] = []
    items: list[dict[str, Any]] = []
    total_ports = 0

    for host_el in hosts:
        status_el = host_el.find("status")
        host_state = status_el.get("state", "unknown") if status_el is not None else "unknown"
        hosts_by_state[host_state] += 1

        addresses = [
            addr.get("addr", "") for addr in host_el.findall("address") if addr.get("addr")
        ]
        hostnames = [
            hn.get("name", "") for hn in host_el.findall("./hostnames/hostname") if hn.get("name")
        ]
        primary_host = addresses[0] if addresses else (hostnames[0] if hostnames else "")

        for extra_el in host_el.findall("./ports/extraports"):
            extra_state = extra_el.get("state", "")
            raw_count = extra_el.get("count", "0")
            try:
                extra_count = int(raw_count)
            except ValueError:
                extra_count = 0
            if "filtered" in extra_state and extra_count > 0:
                anomalies.append(
                    {
                        "type": "extraports_filtered",
                        "host": primary_host,
                        "state": extra_state,
                        "count": extra_count,
                    }
                )

        port_els = host_el.findall("./ports/port")
        if not port_els and host_state != "down":
            items.append(
                {
                    "host": primary_host,
                    "hostnames": hostnames[:_MAX_LIST_ELEMENTS],
                    "host_state": host_state,
                    "port": None,
                    "protocol": "",
                    "state": "",
                    "service": "",
                    "product": "",
                    "version": "",
                    "extrainfo": "",
                    "method": "",
                    "conf": "",
                    "cpe": [],
                }
            )
            continue

        for port_el in port_els:
            total_ports += 1
            item, port_state = _parse_nmap_port(
                port_el, primary_host, host_state, services_counter, anomalies
            )
            ports_by_state[port_state] += 1
            items.append(item)

    counts: dict[str, Any] = {
        "hosts_total": len(hosts),
        "hosts_by_state": dict(hosts_by_state),
        "ports_total": total_ports,
        "ports_by_state": dict(ports_by_state),
        "services": dict(services_counter.most_common()),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies[:25],
    }

    open_preview = [
        f"{item['port']}/{item['protocol']} {item['service'] or 'unknown'}"
        + (
            f" ({' '.join(p for p in (item['product'], item['version']) if p)})"
            if item.get("product") or item.get("version")
            else ""
        )
        for item in items
        if item.get("state") == "open" and item.get("port") is not None
    ][:5]
    hosts_up = hosts_by_state.get("up", 0)
    open_count = ports_by_state.get("open", 0)
    summary = (
        f"Nmap XML: {hosts_up} host(s) up ({len(hosts)} total), "
        f"{open_count} open port(s) ({total_ports} total). "
        + (f"Open: {', '.join(open_preview)}. " if open_preview else "")
        + f"Anomalies: {len(anomalies)}."
    )
    return items, counts, summary


def _parse_nuclei_jsonl(raw_text: str) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    """Parse line-by-line Nuclei JSONL objects."""
    items: list[dict[str, Any]] = []
    by_severity: Counter[str] = Counter()
    by_template: Counter[str] = Counter()
    by_host: Counter[str] = Counter()

    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid Nuclei JSONL at line {lineno}: {exc.msg}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"invalid Nuclei JSONL at line {lineno}: expected JSON object")

        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        template_id = str(obj.get("template-id") or obj.get("template_id") or "")
        name = str(info.get("name") or obj.get("name") or "")
        severity = str(info.get("severity") or obj.get("severity") or "unknown").lower()
        host = str(obj.get("host") or obj.get("ip") or "")
        matched_at = str(obj.get("matched-at") or obj.get("matched_at") or obj.get("url") or "")
        matcher_name = str(obj.get("matcher-name") or obj.get("matcher_name") or "")

        raw_extracted = (
            obj.get("extracted-results")
            if "extracted-results" in obj
            else obj.get("extracted_results")
        )
        if isinstance(raw_extracted, list):
            extracted_results = [_clip_str(val) for val in raw_extracted[:_MAX_LIST_ELEMENTS]]
        elif raw_extracted is None:
            extracted_results = []
        else:
            extracted_results = [_clip_str(raw_extracted)]

        by_severity[severity] += 1
        if template_id:
            by_template[template_id] += 1
        if host:
            by_host[host] += 1

        items.append(
            {
                "template_id": template_id,
                "name": _clip_str(name),
                "severity": severity,
                "host": _clip_str(host),
                "matched_at": _clip_str(matched_at),
                "matcher_name": _clip_str(matcher_name),
                "extracted_results": extracted_results,
            }
        )

    ordered_severity = dict(
        sorted(
            by_severity.items(),
            key=lambda kv: (_SEVERITY_ORDER.get(kv[0], 99), -kv[1], kv[0]),
        )
    )
    counts: dict[str, Any] = {
        "matches": len(items),
        "by_severity": ordered_severity,
        "by_template": dict(by_template.most_common()),
        "by_host": dict(by_host.most_common()),
    }
    sev_parts = [f"{k}={v}" for k, v in ordered_severity.items()]
    summary = (
        f"Nuclei JSONL: {len(items)} match(es) across {len(by_host)} host(s), "
        f"{len(by_template)} template(s)."
        + (f" Severity: {', '.join(sev_parts)}." if sev_parts else "")
    )
    return items, counts, summary


def _parse_ffuf_json(
    raw_text: str, *, fmt: str
) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    """Parse ffuf JSON or eJSON saved results."""
    if not raw_text.strip():
        raise ValueError(f"empty ffuf {fmt} file")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid ffuf {fmt}: {exc.msg}") from exc

    if not isinstance(data, dict) or "results" not in data:
        raise ValueError(f"invalid ffuf {fmt}: expected JSON object with 'results' key")
    raw_results = data.get("results")
    if raw_results is None:
        raw_results = []
    if not isinstance(raw_results, list):
        raise ValueError(f"invalid ffuf {fmt}: 'results' must be a list")

    items: list[dict[str, Any]] = []
    by_status: Counter[str] = Counter()
    by_content_type: Counter[str] = Counter()

    for idx, entry in enumerate(raw_results):
        if not isinstance(entry, dict):
            raise ValueError(f"invalid ffuf {fmt}: results[{idx}] must be an object")

        raw_input = entry.get("input")
        if isinstance(raw_input, dict):
            norm_input: Any = {str(k): _clip_str(v, 256) for k, v in list(raw_input.items())[:10]}
        elif raw_input is None:
            norm_input = {}
        else:
            norm_input = _clip_str(raw_input, 256)

        status_val = entry.get("status")
        if status_val is not None:
            by_status[str(status_val)] += 1

        raw_content_type = (
            entry.get("content-type") if "content-type" in entry else entry.get("content_type")
        )
        content_type = str(raw_content_type) if raw_content_type is not None else ""
        if content_type:
            by_content_type[content_type] += 1

        items.append(
            {
                "url": _clip_str(entry.get("url") or ""),
                "input": norm_input,
                "status": status_val,
                "length": entry.get("length"),
                "words": entry.get("words"),
                "lines": entry.get("lines"),
                "redirectlocation": _clip_str(entry.get("redirectlocation") or ""),
                "content-type": _clip_str(content_type, 256),
            }
        )

    counts: dict[str, Any] = {
        "matches": len(items),
        "by_status": dict(sorted(by_status.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_content_type": dict(by_content_type.most_common()),
    }
    status_parts = [f"{k}={v}" for k, v in counts["by_status"].items()]
    label = "ffuf eJSON" if fmt == "ejson" else "ffuf JSON"
    summary = f"{label}: {len(items)} match(es)." + (
        f" Statuses: {', '.join(status_parts)}." if status_parts else ""
    )
    return items, counts, summary


def _truncate_str_field(payload: dict[str, Any], field: str, max_bytes: int) -> None:
    """Binary-search ``payload[field]`` so JSON-escaped UTF-8 output fits ``max_bytes``."""
    raw = str(payload.get(field) or "")
    if not raw or _encoded_size(payload) <= max_bytes:
        return
    low, high = 0, len(raw)
    best = ""
    while low <= high:
        mid = (low + high) // 2
        candidate = (raw[:mid] + "...") if mid > 0 else ""
        payload[field] = candidate
        if _encoded_size(payload) <= max_bytes:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    payload[field] = best


def _trim_counts_to_fit(payload: dict[str, Any], max_bytes: int) -> None:
    """Binary-search trim nested count maps/lists if counts alone exceed ``max_bytes``."""
    counts = payload.get("counts")
    if not isinstance(counts, dict):
        return
    trimmable_keys = ("anomalies", "by_template", "by_host", "services", "by_content_type")
    for key in trimmable_keys:
        if _encoded_size(payload) <= max_bytes:
            return
        value = counts.get(key)
        if isinstance(value, list) and value:
            counts["counts_truncated"] = True
            items = list(value)
            low, high, best = 0, len(items), 0
            while low <= high:
                mid = (low + high) // 2
                counts[key] = items[:mid]
                if _encoded_size(payload) <= max_bytes:
                    best = mid
                    low = mid + 1
                else:
                    high = mid - 1
            counts[key] = items[:best]
        elif isinstance(value, dict) and value:
            counts["counts_truncated"] = True
            entries = list(value.items())
            low, high, best = 0, len(entries), 0
            while low <= high:
                mid = (low + high) // 2
                counts[key] = dict(entries[:mid])
                if _encoded_size(payload) <= max_bytes:
                    best = mid
                    low = mid + 1
                else:
                    high = mid - 1
            counts[key] = dict(entries[:best])


def _enforce_max_bytes(payload: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    """Bound serialized UTF-8 byte length while preserving required metadata keys."""
    if _encoded_size(payload) <= max_bytes:
        return payload

    items = payload.get("items")
    if isinstance(items, list) and items:
        low, high = 0, len(items)
        best = 0
        while low <= high:
            mid = (low + high) // 2
            payload["items"] = items[:mid]
            if _encoded_size(payload) <= max_bytes:
                best = mid
                low = mid + 1
            else:
                high = mid - 1
        payload["items"] = items[:best]
        if best < len(items):
            payload["truncated"] = True

    if _encoded_size(payload) <= max_bytes:
        return payload

    _trim_counts_to_fit(payload, max_bytes)
    if _encoded_size(payload) <= max_bytes:
        return payload

    _truncate_str_field(payload, "summary", max_bytes)
    if "reducer_error" in payload:
        _truncate_str_field(payload, "reducer_error", max_bytes)
    return payload


_REDUCER_REGISTRY: dict[tuple[str, str], Any] = {
    ("nmap", "xml"): _parse_nmap_xml,
    ("nuclei", "jsonl"): _parse_nuclei_jsonl,
    ("ffuf", "json"): lambda raw_text: _parse_ffuf_json(raw_text, fmt="json"),
    ("ffuf", "ejson"): lambda raw_text: _parse_ffuf_json(raw_text, fmt="ejson"),
}


def _build_reduction_payload(
    *,
    status: str,
    reducer_available: bool,
    tool: str,
    fmt: str,
    evidence_path: str,
    receipt_path: str,
    summary: str,
    counts: dict[str, Any] | None = None,
    items: list[dict[str, Any]] | None = None,
    total_items: int = 0,
    truncated: bool = False,
    reducer_error: str | None = None,
    max_bytes: int,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "status": status,
        "reducer_available": reducer_available,
        "tool": tool,
        "format": fmt,
        "evidence_path": evidence_path,
        "receipt_path": receipt_path,
        "advisory": ADVISORY,
        "summary": summary,
        "counts": {} if counts is None else counts,
        "items": [] if items is None else items,
        "total_items": total_items,
        "truncated": truncated,
    }
    if reducer_error is not None:
        payload["reducer_error"] = reducer_error
    return _enforce_max_bytes(payload, max_bytes)


def _failed_payload(
    *,
    tool: str,
    fmt: str,
    evidence_path: str,
    receipt_path: str,
    error: str,
    max_bytes: int,
) -> dict[str, Any]:
    summary = (
        f"Reducer failed for {tool or 'unknown'} ({fmt or 'unknown'}): {error}. "
        f"Inspect raw evidence at {evidence_path}"
        + (f" and receipt at {receipt_path}." if receipt_path else ".")
    )
    return _build_reduction_payload(
        status="reducer_failed",
        reducer_available=True,
        reducer_error=error,
        tool=tool,
        fmt=fmt,
        evidence_path=evidence_path,
        receipt_path=receipt_path,
        summary=summary,
        max_bytes=max_bytes,
    )


def reduce_evidence(
    *,
    tool: str,
    fmt: str = "",
    path: str | Path,
    receipt_path: str = "",
    max_items: int = 50,
    max_bytes: int = 8192,
) -> dict[str, Any]:
    """Deterministically summarize a saved scanner output artifact.

    Never mutates or deletes the raw evidence file, never calls an LLM, and
    fails gracefully with ``status='reducer_failed'`` on malformed or missing
    structured artifacts.
    """
    tool_norm = str(tool or "").strip().lower().removesuffix(".exe")
    fmt_norm = str(fmt or "").strip().lower().lstrip(".")
    evidence_path_str = str(path)
    if not fmt_norm:
        fmt_norm = Path(evidence_path_str).suffix.lstrip(".").lower()
    receipt_str = str(receipt_path or "")
    items_cap = max(0, int(max_items))
    bytes_cap = max(1, int(max_bytes))

    parser = _REDUCER_REGISTRY.get((tool_norm, fmt_norm))
    if parser is None:
        summary = (
            f"No deterministic reducer available for tool={tool_norm or 'unknown'} "
            f"format={fmt_norm or 'unknown'}; inspect raw evidence at {evidence_path_str}"
            + (f" and receipt at {receipt_str}." if receipt_str else ".")
        )
        return _build_reduction_payload(
            status="ok",
            reducer_available=False,
            tool=tool_norm,
            fmt=fmt_norm,
            evidence_path=evidence_path_str,
            receipt_path=receipt_str,
            summary=summary,
            max_bytes=bytes_cap,
        )

    file_path = Path(path)
    try:
        if not file_path.is_file():
            raise FileNotFoundError(f"evidence file not found: {file_path}")
        raw_text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return _failed_payload(
            tool=tool_norm,
            fmt=fmt_norm,
            evidence_path=evidence_path_str,
            receipt_path=receipt_str,
            error=str(exc),
            max_bytes=bytes_cap,
        )

    try:
        all_items, counts, summary = parser(raw_text)
    except (ET.ParseError, ValueError, json.JSONDecodeError) as exc:
        return _failed_payload(
            tool=tool_norm,
            fmt=fmt_norm,
            evidence_path=evidence_path_str,
            receipt_path=receipt_str,
            error=str(exc),
            max_bytes=bytes_cap,
        )

    total_items = len(all_items)
    bounded_items = list(all_items[:items_cap])
    return _build_reduction_payload(
        status="ok",
        reducer_available=True,
        tool=tool_norm,
        fmt=fmt_norm,
        evidence_path=evidence_path_str,
        receipt_path=receipt_str,
        summary=summary,
        counts=counts,
        items=bounded_items,
        total_items=total_items,
        truncated=total_items > len(bounded_items),
        max_bytes=bytes_cap,
    )


__all__ = [
    "ADVISORY",
    "infer_command_tool",
    "infer_reducer_spec",
    "reduce_evidence",
]
