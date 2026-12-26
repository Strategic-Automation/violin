"""Shared leaf helpers for service, business-logic, and credential inventory discovery."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path

__all__ = [
    "INVENTORY_RELATIVE_PATH",
    "_inventory_text",
    "canonical_host",
]

INVENTORY_RELATIVE_PATH = Path("state") / "service-inventory.jsonl"


def canonical_host(host: str) -> str:
    """Return a canonical host token, bracket-wrapping IPv6 addresses.

    Uses :mod:`ipaddress` rather than string parsing so ``2001:db8::1``,
    ``2001:0db8::1`` and ``[2001:db8::1]`` share one identity; hostnames are
    lowercased and passed through unchanged.
    """
    text = str(host or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if not text:
        return ""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text.lower()
    if address.version == 6:
        return f"[{address.compressed}]"
    return address.compressed


@lru_cache(maxsize=64)
def _read_inventory_cached(resolved_path: str, mtime_ns: int, size: int) -> str:
    """Read one inventory snapshot; any mtime/size change invalidates."""
    return Path(resolved_path).read_text(encoding="utf-8")


def _inventory_text(path: str | Path) -> str | None:
    """Read the inventory file once per mtime+size snapshot (``None`` when absent).

    Shared by the service and surface readers so a discovery pass that consults
    both parses ``state/service-inventory.jsonl`` from a single disk read.
    """
    target = Path(path)
    try:
        st = target.stat()
        return _read_inventory_cached(str(target.resolve()), st.st_mtime_ns, st.st_size)
    except OSError:
        return None
