"""Structured, load-on-demand pentest tool selection registry."""

from __future__ import annotations

import re
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    ValidationError,
    field_validator,
    model_validator,
)

REQUIRED_TOOL_CATEGORIES: frozenset[str] = frozenset(
    {
        "recon",
        "web-discovery",
        "vulnerability-scanning",
        "authentication-password",
        "network-services",
        "api-testing",
        "exploitation",
    }
)

VALID_TOOL_CATEGORIES: frozenset[str] = REQUIRED_TOOL_CATEGORIES | frozenset(
    {
        "post-exploitation",
        "osint",
        "network-attacks",
        "wireless",
        "forensics",
        "cloud-container",
        "binary-analysis",
        "utilities",
    }
)

MAX_SELECT_RESULTS = 10

_STOP_WORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "at",
        "by",
        "for",
        "from",
        "in",
        "into",
        "is",
        "my",
        "of",
        "on",
        "or",
        "the",
        "to",
        "using",
        "via",
        "with",
    }
)

_CATALOG_ROW_RE = re.compile(r"^\|\s*\*\*([^*]+)\*\*")
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]*")

SLICE_FIELDS: tuple[str, ...] = (
    "id",
    "categories",
    "capabilities",
    "preferred_for",
    "alternatives",
    "noninteractive",
    "structured_outputs",
    "requirements",
    "avoid_when",
    "evidence_hint",
    "skill_ref",
)


def _repo_root() -> Path:
    # plugins/violin_guard/core/skills/tool_registry.py -> repo root
    return Path(__file__).resolve().parents[4]


def default_registry_path() -> Path:
    """Return the canonical path to ``tool-registry.yaml``."""
    return _repo_root() / "skills" / "pentest" / "references" / "tool-registry.yaml"


def default_catalog_path() -> Path:
    """Return the canonical path to ``tool-catalog.md``."""
    return _repo_root() / "skills" / "pentest" / "references" / "tool-catalog.md"


def _normalize_slug(value: str) -> str:
    return "-".join(value.strip().lower().replace("_", "-").split())


def _clean_nonempty_list(values: list[str], *, field_name: str, unique: bool = False) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in values:
        item = raw.strip()
        if not item:
            raise ValueError(f"{field_name} entries must be non-empty strings")
        key = item.casefold()
        if unique and key in seen:
            raise ValueError(f"duplicate entry in {field_name}: {item!r}")
        seen.add(key)
        cleaned.append(item)
    return cleaned


class ToolEntryModel(BaseModel):
    """Typed capability and operational metadata for one security tool."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1)
    aliases: list[str] = Field(default_factory=list)
    categories: list[str] = Field(..., min_length=1)
    capabilities: list[str] = Field(..., min_length=1)
    preferred_for: list[str] = Field(..., min_length=1)
    alternatives: list[str] = Field(default_factory=list)
    noninteractive: StrictBool
    structured_outputs: list[str] = Field(default_factory=list)
    requirements: list[str] = Field(default_factory=list)
    avoid_when: list[str] = Field(default_factory=list)
    evidence_hint: str = Field(..., min_length=1)
    skill_ref: str = Field(..., min_length=1)

    @field_validator("id", "evidence_hint", "skill_ref")
    @classmethod
    def _validate_nonempty_text(cls, value: str, info) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{info.field_name} must be non-empty")
        if info.field_name == "id":
            return stripped.lower()
        return stripped

    @field_validator("categories")
    @classmethod
    def _validate_categories(cls, values: list[str]) -> list[str]:
        cleaned = [
            _normalize_slug(item)
            for item in _clean_nonempty_list(values, field_name="categories", unique=True)
        ]
        unknown = [cat for cat in cleaned if cat not in VALID_TOOL_CATEGORIES]
        if unknown:
            raise ValueError(f"unknown categories: {', '.join(unknown)}")
        return cleaned

    @field_validator("capabilities")
    @classmethod
    def _validate_capabilities(cls, values: list[str]) -> list[str]:
        cleaned = _clean_nonempty_list(values, field_name="capabilities", unique=True)
        for cap in cleaned:
            if not any(ch.isalnum() for ch in cap):
                raise ValueError(f"malformed capability record: {cap!r}")
        return cleaned

    @field_validator("preferred_for")
    @classmethod
    def _validate_preferred_for(cls, values: list[str]) -> list[str]:
        return _clean_nonempty_list(values, field_name="preferred_for", unique=True)

    @field_validator("aliases", "alternatives")
    @classmethod
    def _validate_id_lists(cls, values: list[str], info) -> list[str]:
        cleaned = _clean_nonempty_list(values, field_name=info.field_name, unique=True)
        return [item.lower() for item in cleaned]

    @field_validator("structured_outputs", "requirements", "avoid_when")
    @classmethod
    def _validate_optional_text_lists(cls, values: list[str], info) -> list[str]:
        return _clean_nonempty_list(values, field_name=info.field_name, unique=True)

    def to_selection_slice(self) -> dict[str, Any]:
        """Return the compact selection slice exposed to agents and CLI."""
        return {
            "id": self.id,
            "categories": list(self.categories),
            "capabilities": list(self.capabilities),
            "preferred_for": list(self.preferred_for),
            "alternatives": list(self.alternatives),
            "noninteractive": self.noninteractive,
            "structured_outputs": list(self.structured_outputs),
            "requirements": list(self.requirements),
            "avoid_when": list(self.avoid_when),
            "evidence_hint": self.evidence_hint,
            "skill_ref": self.skill_ref,
        }


class ToolRegistryModel(BaseModel):
    """Root schema for ``skills/pentest/references/tool-registry.yaml``."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(1, ge=1)
    tools: list[ToolEntryModel] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _validate_cross_references(self) -> ToolRegistryModel:
        seen_ids: set[str] = set()
        seen_names: dict[str, str] = {}
        for entry in self.tools:
            key = entry.id.casefold()
            if key in seen_ids:
                raise ValueError(f"duplicate tool id: {entry.id!r}")
            seen_ids.add(key)
            for name in (entry.id, *entry.aliases):
                norm = name.casefold()
                owner = seen_names.get(norm)
                if owner is not None and owner != entry.id:
                    raise ValueError(
                        f"tool name/alias collision on {name!r} between {owner!r} and {entry.id!r}"
                    )
                seen_names[norm] = entry.id

        for entry in self.tools:
            for alt in entry.alternatives:
                if alt.casefold() == entry.id.casefold():
                    raise ValueError(f"tool {entry.id!r} cannot list itself in alternatives")
                if alt.casefold() not in seen_ids:
                    raise ValueError(f"tool {entry.id!r} references unknown alternative {alt!r}")
        return self


def extract_catalog_tool_names(catalog_text: str) -> list[str]:
    """Extract ordered, deduplicated tool names from ``tool-catalog.md`` tables."""
    names: list[str] = []
    seen: set[str] = set()
    for line in catalog_text.splitlines():
        match = _CATALOG_ROW_RE.match(line)
        if not match:
            continue
        name = match.group(1).strip().lower()
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def load_tool_registry(registry_path: Path | None = None) -> ToolRegistryModel:
    """Load and schema-validate the tool selection registry."""
    path = registry_path or default_registry_path()
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError(f"tool registry must be a YAML mapping: {path}")
    return ToolRegistryModel.model_validate(raw)


@lru_cache(maxsize=4)
def _load_cached_registry(resolved_path: str, mtime_ns: int) -> ToolRegistryModel:
    del mtime_ns
    return load_tool_registry(Path(resolved_path))


def _default_registry() -> ToolRegistryModel:
    path = default_registry_path().resolve()
    stat = path.stat()
    return _load_cached_registry(str(path), stat.st_mtime_ns)


def validate_tool_registry(
    registry: ToolRegistryModel | Mapping[str, Any] | Path | None = None,
    *,
    registry_path: Path | None = None,
    catalog_path: Path | None = None,
    check_catalog_coverage: bool = True,
) -> tuple[str, ...]:
    """Validate registry schema, cross-references, categories, and catalog sync.

    Returns a tuple of diagnostic error strings (empty when valid).
    """
    errors: list[str] = []
    model: ToolRegistryModel | None = None

    if isinstance(registry, ToolRegistryModel):
        model = registry
    else:
        raw: Any = None
        if isinstance(registry, Mapping):
            raw = registry
        else:
            target_path = (
                registry
                if isinstance(registry, Path)
                else (registry_path or default_registry_path())
            )
            if not target_path.is_file():
                return (f"tool-registry.yaml not found: {target_path}",)
            try:
                raw = yaml.safe_load(target_path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                return (f"failed to parse tool registry {target_path}: {exc}",)
            if not isinstance(raw, Mapping):
                return (f"tool registry must be a YAML mapping: {target_path}",)
        try:
            model = ToolRegistryModel.model_validate(raw)
        except ValidationError as exc:
            for item in exc.errors(include_url=False):
                loc = ".".join(str(part) for part in item.get("loc", ())) or "registry"
                errors.append(f"{loc}: {item.get('msg', 'validation error')}")
            return tuple(errors)

    present_categories = {cat for entry in model.tools for cat in entry.categories}
    missing_categories = sorted(REQUIRED_TOOL_CATEGORIES - present_categories)
    if missing_categories:
        errors.append(
            "tool-registry.yaml missing required categories: " + ", ".join(missing_categories)
        )

    if check_catalog_coverage:
        cat_path = catalog_path or default_catalog_path()
        if not cat_path.is_file():
            errors.append(f"tool-catalog.md not found: {cat_path}")
        else:
            catalog_names = extract_catalog_tool_names(cat_path.read_text(encoding="utf-8"))
            catalog_set = {name.casefold() for name in catalog_names}
            covered_names = {
                name.casefold() for entry in model.tools for name in (entry.id, *entry.aliases)
            }
            missing_in_registry = [
                name for name in catalog_names if name.casefold() not in covered_names
            ]
            if missing_in_registry:
                errors.append(
                    "tool-catalog.md tools missing from tool-registry.yaml: "
                    + ", ".join(missing_in_registry)
                )
            missing_in_catalog = [
                entry.id
                for entry in model.tools
                if not any(name.casefold() in catalog_set for name in (entry.id, *entry.aliases))
            ]
            if missing_in_catalog:
                errors.append(
                    "tool-registry.yaml entries missing from tool-catalog.md: "
                    + ", ".join(missing_in_catalog)
                )

    return tuple(errors)


def _stem_token(token: str) -> str:
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 4 and token.endswith("ing"):
        return token[:-3]
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def _tokenize_text(text: str) -> set[str]:
    tokens: set[str] = set()
    for raw in _TOKEN_RE.findall(text.lower()):
        if raw in _STOP_WORDS:
            continue
        tokens.add(raw)
        tokens.add(_stem_token(raw))
        for part in re.split(r"[-_./]+", raw):
            if part and part not in _STOP_WORDS:
                tokens.add(part)
                tokens.add(_stem_token(part))
    return tokens


def _token_overlap(query_tokens: set[str], field_tokens: set[str]) -> int:
    if not query_tokens or not field_tokens:
        return 0
    hits = len(query_tokens & field_tokens)
    for q in query_tokens:
        if (
            len(q) >= 4
            and q not in field_tokens
            and any(ft.startswith(q) or q.startswith(ft) for ft in field_tokens if len(ft) >= 4)
        ):
            hits += 1
    return hits


def _score_entry(entry: ToolEntryModel, query_tokens: set[str]) -> int:
    if not query_tokens:
        return 1
    id_tokens = _tokenize_text(" ".join((entry.id, *entry.aliases)))
    cap_tokens = _tokenize_text(" ".join(entry.capabilities))
    pref_tokens = _tokenize_text(" ".join(entry.preferred_for))
    cat_tokens = _tokenize_text(" ".join(entry.categories))
    meta_tokens = _tokenize_text(f"{entry.skill_ref} {entry.evidence_hint}")

    score = 0
    if entry.id.lower() in query_tokens or any(a.lower() in query_tokens for a in entry.aliases):
        score += 20
    else:
        score += _token_overlap(query_tokens, id_tokens) * 10
    score += _token_overlap(query_tokens, cap_tokens) * 5
    score += _token_overlap(query_tokens, pref_tokens) * 3
    score += _token_overlap(query_tokens, cat_tokens) * 2
    score += _token_overlap(query_tokens, meta_tokens)
    return score


def select_tools(
    goal: str = "",
    category: str = "",
    require_noninteractive: bool = False,
    require_structured_output: bool = False,
    max_results: int = 5,
    *,
    registry: ToolRegistryModel | None = None,
) -> list[dict[str, Any]]:
    """Return a bounded, compact slice of matching tools for an engagement goal."""
    if max_results < 1:
        raise ValueError("max_results must be >= 1")
    limit = min(int(max_results), MAX_SELECT_RESULTS)

    model = registry if registry is not None else _default_registry()
    normalized_category = _normalize_slug(category) if category.strip() else ""
    query_tokens = _tokenize_text(goal) if goal.strip() else set()

    ranked: list[tuple[int, int, int, ToolEntryModel]] = []
    for index, entry in enumerate(model.tools):
        if normalized_category and normalized_category not in entry.categories:
            continue
        if require_noninteractive and not entry.noninteractive:
            continue
        if require_structured_output and not entry.structured_outputs:
            continue

        score = _score_entry(entry, query_tokens)
        if query_tokens and score <= 0:
            continue
        # Prefer non-interactive tools when goal/category scores tie.
        ranked.append((-score, 0 if entry.noninteractive else 1, index, entry))

    ranked.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3].to_selection_slice() for item in ranked[:limit]]


__all__ = [
    "MAX_SELECT_RESULTS",
    "REQUIRED_TOOL_CATEGORIES",
    "SLICE_FIELDS",
    "ToolEntryModel",
    "ToolRegistryModel",
    "VALID_TOOL_CATEGORIES",
    "default_catalog_path",
    "default_registry_path",
    "extract_catalog_tool_names",
    "load_tool_registry",
    "select_tools",
    "validate_tool_registry",
]
