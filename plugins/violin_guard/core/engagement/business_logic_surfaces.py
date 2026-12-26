"""Generic business-logic surface routing and work items (split from ``service_inventory``)."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .credential_obligations import _default_scope_host

__all__ = [
    "BUSINESS_LOGIC_SKILL",
    "BusinessLogicWorkItem",
    "SurfaceObservation",
    "business_logic_checks",
    "business_logic_obligations",
    "business_logic_work_items",
    "classify_business_logic_surface",
    "discover_business_logic_obligations",
    "discover_business_logic_work_items",
    "parse_surface_observations",
    "read_surface_inventory",
]

BUSINESS_LOGIC_SKILL = "business-logic"
_BUSINESS_LOGIC_CHECKS = (
    "state-transition",
    "idempotency-replay",
    "boundary-value",
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_SURFACE_OBSERVATION_TYPES = frozenset(
    {"surface_observation", "route_observation", "endpoint_observation"}
)

_SURFACE_SINGLE_TOKENS: tuple[tuple[str, str], ...] = (
    ("referral", "referral"),
    ("referrals", "referral"),
    ("referrer", "referral"),
    ("reward", "reward"),
    ("rewards", "reward"),
    ("cashback", "reward"),
    ("rebate", "reward"),
    ("bonus", "reward"),
    ("loyalty", "loyalty"),
    ("giftcard", "gift-card"),
    ("giftcards", "gift-card"),
    ("voucher", "gift-card"),
    ("vouchers", "gift-card"),
    ("points", "points"),
    ("coupon", "coupon"),
    ("coupons", "coupon"),
    ("promocode", "coupon"),
    ("promo", "coupon"),
    ("accountcredit", "account-credit"),
    ("storecredit", "account-credit"),
    ("wallet", "account-credit"),
    ("credit", "account-credit"),
    ("credits", "account-credit"),
)

_SURFACE_PHRASE_TOKENS: tuple[tuple[tuple[str, str], str], ...] = (
    (("account", "credit"), "account-credit"),
    (("account", "credits"), "account-credit"),
    (("store", "credit"), "account-credit"),
    (("store", "credits"), "account-credit"),
    (("credit", "balance"), "account-credit"),
    (("credit", "transfer"), "account-credit"),
    (("gift", "card"), "gift-card"),
    (("gift", "cards"), "gift-card"),
    (("loyalty", "point"), "loyalty"),
    (("loyalty", "points"), "loyalty"),
    (("reward", "point"), "reward"),
    (("reward", "points"), "reward"),
    (("redeem", "point"), "points"),
    (("redeem", "points"), "points"),
    (("referral", "code"), "referral"),
    (("referral", "bonus"), "referral"),
    (("signup", "bonus"), "reward"),
    (("promo", "code"), "coupon"),
    (("promo", "codes"), "coupon"),
)


@dataclass(frozen=True)
class SurfaceObservation:
    """One recon-discovered application route or functional surface."""

    host: str
    surface: str
    method: str = ""
    category: str = ""
    description: str = ""
    source: str = ""


@dataclass(frozen=True)
class BusinessLogicWorkItem:
    """Deterministic business-logic work item derived from a recon surface."""

    key: str
    host: str
    surface: str
    surface_class: str
    skill: str
    vuln_class: str
    candidate_source: str
    check: str
    title: str

    def to_dict(self) -> dict[str, str]:
        return {
            "key": self.key,
            "host": self.host,
            "surface": self.surface,
            "surface_class": self.surface_class,
            "skill": self.skill,
            "vuln_class": self.vuln_class,
            "candidate_source": self.candidate_source,
            "check": self.check,
            "title": self.title,
        }


def _surface_tokens(text: str) -> list[str]:
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", str(text or ""))
    return [tok for tok in re.split(r"[^a-z0-9]+", spaced.lower()) if tok]


def classify_business_logic_surface(
    surface: str, *, description: str = "", category: str = ""
) -> str | None:
    """Return canonical business-logic surface class or ``None`` when unrelated."""
    tokens = _surface_tokens(f"{surface} {category} {description}")
    if not tokens:
        return None
    pairs = set(zip(tokens, tokens[1:], strict=False))
    for phrase, surface_class in _SURFACE_PHRASE_TOKENS:
        if phrase in pairs:
            return surface_class
    token_set = set(tokens)
    for token, surface_class in _SURFACE_SINGLE_TOKENS:
        if token in token_set:
            return surface_class
    return None


def _surface_slug(surface: str, method: str = "") -> str:
    combined = (
        f"{method} {surface}".strip()
        if method and not surface.upper().startswith(method.upper())
        else surface
    )
    parts = [tok for tok in re.split(r"[^a-z0-9]+", combined.lower()) if tok]
    return "-".join(parts) or "surface"


def _surface_from_item(
    item: SurfaceObservation | str | Mapping[str, Any],
) -> SurfaceObservation | None:
    from .service_inventory import canonical_host

    if isinstance(item, SurfaceObservation):
        return item if item.surface.strip() else None
    if isinstance(item, str):
        text = item.strip()
        return SurfaceObservation(host="", surface=text) if text else None
    if isinstance(item, Mapping):
        raw_surface = str(
            item.get("surface")
            or item.get("route")
            or item.get("endpoint")
            or item.get("path")
            or ""
        ).strip()
        if not raw_surface:
            return None
        return SurfaceObservation(
            host=canonical_host(str(item.get("host") or item.get("target") or "")),
            surface=raw_surface,
            method=str(item.get("method") or "").strip().upper(),
            category=str(item.get("category") or "").strip(),
            description=str(item.get("description") or item.get("notes") or "").strip(),
            source=str(item.get("source") or "").strip(),
        )
    return None


def parse_surface_observations(text: str) -> tuple[SurfaceObservation, ...]:
    """Parse structured JSONL surface observations from ``service-inventory.jsonl``."""
    observations: list[SurfaceObservation] = []
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(value, dict):
            continue
        record_type = str(value.get("type") or "").strip()
        if record_type not in _SURFACE_OBSERVATION_TYPES and not (
            record_type == "service_observation"
            and any(value.get(key) for key in ("surface", "route", "endpoint", "path"))
        ):
            continue
        obs = _surface_from_item(value)
        if obs is not None:
            observations.append(obs)
    return tuple(observations)


def read_surface_inventory(path: str | Path) -> tuple[SurfaceObservation, ...]:
    """Read recon-discovered surfaces from an inventory file (empty when absent)."""
    from .service_inventory import _inventory_text

    text = _inventory_text(path)
    if text is None:
        return ()
    return parse_surface_observations(text)


def business_logic_checks(surface_class: str) -> tuple[str, ...]:
    """Return the deterministic check set for one business-logic surface class."""
    if not surface_class:
        return ()
    return _BUSINESS_LOGIC_CHECKS


def business_logic_work_items(
    surfaces: Iterable[SurfaceObservation | str | Mapping[str, Any]],
) -> tuple[BusinessLogicWorkItem, ...]:
    """Build deterministic ``business-logic`` work items for matching recon surfaces."""
    by_key: dict[str, BusinessLogicWorkItem] = {}
    for raw in surfaces:
        obs = _surface_from_item(raw)
        if obs is None:
            continue
        surface_class = classify_business_logic_surface(
            obs.surface, description=obs.description, category=obs.category
        )
        if surface_class is None:
            continue
        slug = _surface_slug(obs.surface, obs.method)
        display_surface = (
            f"{obs.method} {obs.surface}".strip()
            if obs.method and not obs.surface.upper().startswith(obs.method.upper())
            else obs.surface
        )
        for check in business_logic_checks(surface_class):
            key = (
                f"business-logic:{obs.host}:{slug}:{check}"
                if obs.host
                else f"business-logic:{slug}:{check}"
            )
            by_key.setdefault(
                key,
                BusinessLogicWorkItem(
                    key=key,
                    host=obs.host,
                    surface=display_surface,
                    surface_class=surface_class,
                    skill=BUSINESS_LOGIC_SKILL,
                    vuln_class="workflow-state-abuse",
                    candidate_source=surface_class,
                    check=check,
                    title=(f"Test {surface_class} {check.replace('-', ' ')} on {display_surface}"),
                ),
            )
    return tuple(sorted(by_key.values(), key=lambda item: item.key))


def business_logic_obligations(
    surfaces: Iterable[SurfaceObservation | str | Mapping[str, Any]],
) -> tuple[str, ...]:
    """Return sorted, de-duplicated ``business-logic:...`` obligation keys for surfaces."""
    return tuple(item.key for item in business_logic_work_items(surfaces))


def discover_business_logic_obligations(engagement: str | Path) -> tuple[str, ...]:
    """Return dynamic business-logic obligations from recon surface observations."""
    from .service_inventory import INVENTORY_RELATIVE_PATH

    return business_logic_obligations(
        read_surface_inventory(Path(engagement) / INVENTORY_RELATIVE_PATH)
    )


def discover_business_logic_work_items(engagement: str | Path) -> tuple[BusinessLogicWorkItem, ...]:
    """Return deterministic ``business-logic`` work items from recon inventory and scope routes."""
    from ..commands.targets import read_scope_yaml
    from .service_inventory import INVENTORY_RELATIVE_PATH

    eng_path = Path(engagement)
    surfaces: list[SurfaceObservation | str] = list(
        read_surface_inventory(eng_path / INVENTORY_RELATIVE_PATH)
    )
    scope_path = eng_path / "scope" / "scope.yaml"
    if scope_path.is_file():
        loaded, _exc = read_scope_yaml(scope_path)
        if isinstance(loaded, Mapping):
            default_host = _default_scope_host(loaded)
            declared = (loaded.get("engagement") or {}).get("coverage_obligations") or []
            for item in declared if isinstance(declared, list) else []:
                text = str(item or "").strip()
                if text:
                    surfaces.append(SurfaceObservation(host=default_host, surface=text))
    return business_logic_work_items(surfaces)
