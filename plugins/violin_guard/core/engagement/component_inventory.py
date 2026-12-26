"""Generic architectural component inventory mirroring state/service-inventory.jsonl.

Records the distinct architectural layers observed during RECON (transport, api,
auth, worker, storage, client) so VULN_RESEARCH receives component-level coverage
obligations and routed specialist lanes without regex scraping or target rules.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

__all__ = [
    "COMPONENT_INVENTORY_RELATIVE_PATH",
    "LAYER_DEFAULT_SKILLS",
    "VALID_LAYERS",
    "ComponentObservation",
    "component_obligation_key",
    "discover_component_lanes",
    "discover_component_obligations",
    "read_component_inventory",
]

COMPONENT_INVENTORY_RELATIVE_PATH = Path("state") / "component-inventory.jsonl"
VALID_LAYERS: tuple[str, ...] = ("transport", "api", "auth", "worker", "storage", "client")
LAYER_DEFAULT_SKILLS: dict[str, str] = {
    "transport": "misconfig",
    "api": "api-testing",
    "auth": "identity-auth",
    "worker": "web-app",
    "storage": "misconfig",
    "client": "web-app",
}
_SLUG_RE = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class ComponentObservation:
    layer: str
    name: str
    entrypoint: str = ""
    source: str = ""

    @property
    def slug(self) -> str:
        return _SLUG_RE.sub("-", self.name.strip().lower()).strip("-")


def component_obligation_key(obs: ComponentObservation) -> str:
    """Return canonical coverage-matrix key ``component:<layer>:<slug>``."""
    return f"component:{obs.layer}:{obs.slug}"


def read_component_inventory(path: Path) -> list[ComponentObservation]:
    """Read, validate, and deduplicate JSONL component observations."""
    if not path.is_file():
        return []
    seen: dict[str, ComponentObservation] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        data = json.loads(line)
        if not isinstance(data, dict):
            raise ValueError(f"{path.name}:{lineno}: expected JSON object")
        layer = str(data.get("layer") or "").strip().lower()
        name = str(data.get("name") or "").strip()
        if layer not in VALID_LAYERS:
            raise ValueError(
                f"{path.name}:{lineno}: invalid component layer {layer!r}; "
                f"expected one of {', '.join(VALID_LAYERS)}"
            )
        obs = ComponentObservation(
            layer=layer,
            name=name,
            entrypoint=str(data.get("entrypoint") or "").strip(),
            source=str(data.get("source") or "").strip(),
        )
        if not obs.slug:
            raise ValueError(f"{path.name}:{lineno}: component name is required")
        seen.setdefault(component_obligation_key(obs), obs)
    return list(seen.values())


def discover_component_obligations(engagement: str | Path) -> tuple[str, ...]:
    """Return canonical ``component:<layer>:<slug>`` obligations for an engagement."""
    path = Path(engagement) / COMPONENT_INVENTORY_RELATIVE_PATH
    try:
        items = read_component_inventory(path)
    except (OSError, ValueError):
        return ()
    return tuple(component_obligation_key(item) for item in items)


def _dispositioned_keys(eng_dir: Path) -> set[str]:
    matrix = eng_dir / "state" / "coverage-matrix.yaml"
    if not matrix.is_file():
        return set()
    try:
        parsed = yaml.safe_load(matrix.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return set()
    coverage = parsed.get("coverage") if isinstance(parsed, dict) else None
    if not isinstance(coverage, dict):
        return set()
    done: set[str] = set()
    for key, entry in coverage.items():
        status = str(entry.get("status") if isinstance(entry, dict) else "").strip().lower()
        if status and status != "pending":
            done.add(str(key).strip().lower())
    return done


def discover_component_lanes(engagement: str | Path) -> list[dict[str, str]]:
    """Return untested component investigation lanes with routed generic skills."""
    root = Path(engagement)
    path = root / COMPONENT_INVENTORY_RELATIVE_PATH
    try:
        items = read_component_inventory(path)
    except (OSError, ValueError):
        return []
    done = _dispositioned_keys(root)
    lanes: list[dict[str, str]] = []
    for item in items:
        key = component_obligation_key(item)
        if key in done:
            continue
        lane = {
            "lane_id": key.replace(":", "-"),
            "obligation": key,
            "layer": item.layer,
            "skill": LAYER_DEFAULT_SKILLS[item.layer],
        }
        if item.entrypoint:
            lane["entrypoint"] = item.entrypoint
        lanes.append(lane)
    return lanes
