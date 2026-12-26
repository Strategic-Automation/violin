"""Target extraction, scope enforcement, and target resolution for guarded commands.

This module owns the networking-aware parsing boundary, using AST-based shell tokenization
via bashlex, netaddr for IP/CIDR set arithmetic, and yarl for RFC 3986 URL parsing.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import netaddr
import yaml
from yarl import URL

from ...core.commands.bash_ast import extract_all_command_words

_PATH_VALUE_FLAGS = {
    "-o",
    "-oA",
    "-oG",
    "-oN",
    "-oX",
    "--log-file",
    "--outfile",
    "--output",
    "--output-dir",
}
_TARGET_VALUE_FLAGS = {
    "--resolve": "resolve",
    "-H": "header",
    "--header": "header",
    "--vhost": "hostname",
    "--virtual-host": "hostname",
}
_REDIRECTION_OPERATORS = {">", ">>", "2>", "2>>", "&>"}
_DEV_NETWORK_PREFIXES = ("/dev/tcp/", "/dev/udp/")
KNOWN_FILE_EXTENSIONS = frozenset(
    {
        ".bash",
        ".c",
        ".cc",
        ".cfg",
        ".cjs",
        ".conf",
        ".cpp",
        ".cs",
        ".css",
        ".csv",
        ".dat",
        ".dll",
        ".env",
        ".err",
        ".exe",
        ".gif",
        ".go",
        ".gz",
        ".h",
        ".hpp",
        ".htm",
        ".html",
        ".ini",
        ".java",
        ".jpeg",
        ".jpg",
        ".js",
        ".json",
        ".jsonl",
        ".jsx",
        ".key",
        ".log",
        ".lua",
        ".md",
        ".mjs",
        ".mp3",
        ".out",
        ".pdf",
        ".pem",
        ".php",
        ".pl",
        ".png",
        ".ps1",
        ".py",
        ".pyw",
        ".rb",
        ".rs",
        ".rst",
        ".sh",
        ".sql",
        ".svg",
        ".tar",
        ".tar.gz",
        ".tar.xz",
        ".tgz",
        ".token",
        ".tokens.env",
        ".ts",
        ".tsv",
        ".tsx",
        ".txt",
        ".vsix",
        ".wav",
        ".xml",
        ".yaml",
        ".yml",
        ".zip",
        ".zsh",
    }
)
_NON_TARGET_DOTTED_TOKENS = frozenset(
    {
        "urllib.request",
        "urllib.parse",
        "urllib.error",
        "http.client",
        "http.server",
        "json.decoder",
        "json.encoder",
        "json.tool",
        "xml.etree",
        "unittest.mock",
        "importlib.util",
        "asyncio.runner",
        "wsgiref.simple_server",
        "jwt.io",
        "example.com",
        "example.org",
        "example.net",
        "schema.org",
        "w3.org",
    }
)
_LOCAL_HOSTS = {"127.0.0.1", "0.0.0.0", "localhost", "::1"}


@dataclass
class TargetCheckResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _unknown_hostname_diagnostic(
    hostname: str,
    scope_path: Path,
    *,
    subject: str,
) -> str:
    return (
        f"{subject} {hostname} is not present in scope.yaml; "
        f"scope file used for validation: {scope_path}; "
        "relevant keys: targets.hostnames and targets.in_scope_urls. "
        "The operator must confirm authorization before editing scope.yaml; "
        "Violin never edits scope.yaml automatically. "
        "After an authorized scope update, validate it with: "
        "uv run python scripts/violin_guard.py validate-scope "
        f'--scope "{scope_path}"'
    )


@dataclass(frozen=True)
class _TargetPolicy:
    scope_path: Path
    allowed: set[str]
    excluded: set[str]
    allowed_ip_set: netaddr.IPSet
    excluded_ip_set: netaddr.IPSet
    research_hosts: set[str]
    callback_hosts: set[str]
    excluded_urls: set[str]
    excluded_paths: set[str]

    def check_command_payload(self, command: str, result: TargetCheckResult) -> None:
        if not self.excluded_urls and not self.excluded_paths:
            return
        for token in _command_tokens(command):
            candidate = token.strip("'\"(),;")
            if not candidate:
                continue
            for kind, value in _matched_exclusions(
                candidate, self.excluded_urls, self.excluded_paths
            ):
                result.errors.append(
                    f"strict block: command payload contains excluded {kind} '{value}'"
                )

    def is_excluded(self, candidate: str) -> bool:
        return _matches_host(candidate, self.excluded) or _matches_ip_set(
            candidate, self.excluded_ip_set
        )

    def is_assessment_target(self, candidate: str) -> bool:
        return _matches_host(candidate, self.allowed) or _matches_ip_set(
            candidate, self.allowed_ip_set
        )

    def is_secondary_only(self, candidate: str) -> bool:
        return _matches_host(candidate, self.callback_hosts | self.research_hosts | _LOCAL_HOSTS)

    def check_primary(
        self,
        candidate: str,
        result: TargetCheckResult,
        *,
        allow_research: bool = False,
    ) -> None:
        if self.is_excluded(candidate):
            result.errors.append(f"excluded target {candidate} must not be touched")
        elif allow_research and _matches_host(candidate, self.research_hosts):
            return
        elif _matches_host(candidate, self.callback_hosts | self.research_hosts):
            result.errors.append(
                f"secondary-only endpoint {candidate} must not be used as a primary target"
            )
        elif self.is_assessment_target(candidate):
            return
        elif self.is_secondary_only(candidate):
            result.errors.append(
                f"secondary-only endpoint {candidate} must not be used as a primary target"
            )
        elif _is_ip_network(candidate):
            result.errors.append(
                f"out-of-scope target {candidate} (not present in scope.yaml targets)"
            )
        else:
            result.warnings.append(
                _unknown_hostname_diagnostic(
                    candidate,
                    self.scope_path,
                    subject="primary target",
                )
            )

    def check_secondary(self, candidate: str, result: TargetCheckResult) -> None:
        if self.is_excluded(candidate):
            result.errors.append(f"excluded target {candidate} must not be touched")
        elif self.is_assessment_target(candidate) or self.is_secondary_only(candidate):
            return
        elif _is_ip_network(candidate):
            result.errors.append(f"out-of-scope target {candidate} (not present in scope.yaml)")
        else:
            result.warnings.append(
                _unknown_hostname_diagnostic(candidate, self.scope_path, subject="host")
            )


def extract_target_candidates(command: str) -> list[str]:
    """Return ordered, unique network targets found in a shell command."""
    candidates: list[str] = []
    skip_path_value = False
    skip_next_token = False
    pending_target_value: str | None = None
    for token in _command_tokens(command):
        if pending_target_value is not None:
            candidates.extend(_parse_target_value(pending_target_value, token))
            pending_target_value = None
            continue
        if skip_path_value:
            skip_path_value = False
            continue
        if skip_next_token:
            skip_next_token = False
            continue
        if token in _PATH_VALUE_FLAGS:
            skip_path_value = True
            continue
        if token == "-m" or token.startswith("-m="):
            if token == "-m":
                skip_next_token = True
            continue
        target_argument = _target_value_argument(token)
        if target_argument is not None:
            target_kind, target_value = target_argument
            if target_value is None:
                pending_target_value = target_kind
            else:
                candidates.extend(_parse_target_value(target_kind, target_value))
            continue
        if token in _REDIRECTION_OPERATORS or any(
            token.startswith(f"{flag}=") for flag in _PATH_VALUE_FLAGS
        ):
            continue

        if token.rstrip(";, ").endswith("()"):
            continue
        parsed = _parse_command_target_token(token)
        if parsed:
            candidates.append(parsed)
    return list(dict.fromkeys(candidates))


def _target_value_argument(token: str) -> tuple[str, str | None] | None:
    for flag, target_kind in _TARGET_VALUE_FLAGS.items():
        if token == flag:
            return target_kind, None
        prefix = f"{flag}="
        if token.startswith(prefix):
            return target_kind, token.removeprefix(prefix)
    if token.startswith("-H") and len(token) > 2:
        return "header", token[2:].removeprefix("=")
    return None


def _parse_target_value(target_kind: str, value: str) -> list[str]:
    if target_kind == "resolve":
        return _parse_curl_resolve_targets(value)
    if target_kind == "header":
        match = re.match(r"(?i)^\s*host\s*:\s*(\S+)", value)
        candidate = (
            _parse_target_token(match.group(1)) if match else _parse_command_target_token(value)
        )
        return [candidate] if candidate else []
    candidate = _parse_target_token(value)
    return [candidate] if candidate else []


def _parse_curl_resolve_targets(value: str) -> list[str]:
    raw_value = value.strip()
    if raw_value.startswith("+"):
        raw_value = raw_value[1:]
    elif raw_value.startswith("-"):
        return []

    if raw_value.startswith("["):
        closing_bracket = raw_value.find("]")
        if closing_bracket < 0 or not raw_value[closing_bracket + 1 :].startswith(":"):
            return []
        hostname = raw_value[1:closing_bracket]
        remainder = raw_value[closing_bracket + 2 :]
    else:
        hostname, separator, remainder = raw_value.partition(":")
        if not separator:
            return []

    port, separator, addresses = remainder.partition(":")
    if not port or not separator:
        return []

    candidates: list[str] = []
    hostname_candidate = _parse_target_token(hostname)
    if hostname_candidate:
        candidates.append(hostname_candidate)
    for address in addresses.split(","):
        address_candidate = _parse_target_token(address.strip())
        if address_candidate:
            candidates.append(address_candidate)
    return candidates


def _parse_command_target_token(token: str) -> str | None:
    candidate = token.strip("'\"(),;")
    if not candidate or candidate.lower() in _NON_TARGET_DOTTED_TOKENS:
        return None
    if _looks_like_local_path(candidate) and not (
        candidate.startswith(_DEV_NETWORK_PREFIXES)
        or candidate.startswith("//")
        or "://" in candidate
    ):
        return None
    return _parse_target_token(candidate)


def normalize_target(value: str) -> str:
    """Return a canonical hostname, taking advantage of yarl for RFC 3986 URL parsing."""
    raw = re.split(r"\s+\(", value.strip(), maxsplit=1)[0].strip()
    with contextlib.suppress(ValueError, TypeError):
        url = URL(raw if "://" in raw else f"//{raw}")
        if url.host:
            return url.host.lower()
    return raw.lower()


def resolve_target(
    scope_data: dict[str, Any],
    role: str | None,
    host_query: str | None,
    field: str = "ip",
    *,
    scope_path: Path | None = None,
) -> str | None:
    """Resolve a single target value from scope data."""
    targets_sec = scope_data.get("targets", {}) or {}
    role = str(role or "").strip()
    host_query = str(host_query or "").strip()
    if role and host_query:
        raise ValueError("provide exactly one of role or host, not both")

    target_val: str | None = None
    if role:
        roles = targets_sec.get("roles", {}) or {}
        if role not in roles:
            # The agent may pass --role web out of habit when the scope has no
            # roles section. If exactly one unique target exists, resolve it
            # directly instead of erroring (the target is unambiguous).
            raw_values = [
                value.strip()
                for key in ("ip_addresses", "urls", "in_scope_urls", "domains", "hostnames")
                for value in _values(targets_sec.get(key, []))
                if value.strip()
            ]
            unique_hosts = list(dict.fromkeys(normalize_target(v) for v in raw_values))
            if not roles and len(unique_hosts) == 1:
                target_val = raw_values[0]
            else:
                raise ValueError(
                    f"target role {role!r} is not defined in scope.yaml (roles: "
                    f"{', '.join(roles) or 'none'}); scope has {len(unique_hosts)} distinct "
                    f"targets, so omit role or pass host=<target>"
                )
        else:
            values = [value.strip() for value in _values(roles[role]) if value.strip()]
            unique = list(dict.fromkeys(values))
            if len(unique) != 1:
                raise ValueError(f"target role {role!r} is ambiguous; expected exactly one value")
            target_val = unique[0]
    elif host_query:
        normalized_host = normalize_target(host_query)
        if not _host_in_scope_data(scope_data, normalized_host):
            if _host_is_excluded(scope_data, normalized_host):
                raise ValueError(
                    f"target host {host_query!r} is explicitly excluded in scope.yaml "
                    "(exclusions win over inclusion); remove it from exclusions or "
                    "choose an in-scope target"
                )
            if scope_path is not None and not _is_ip_network(normalized_host):
                raise ValueError(
                    _unknown_hostname_diagnostic(
                        normalized_host,
                        scope_path.expanduser().resolve(),
                        subject="target host",
                    )
                )
            raise ValueError(f"target host {host_query!r} is not present in scope.yaml")
        target_val = host_query
    else:
        raw_values = [
            value.strip()
            for key in (
                "ip_addresses",
                "cidrs",
                "ranges",
                "urls",
                "in_scope_urls",
                "domains",
                "hostnames",
                "roles",
            )
            for value in _values(targets_sec.get(key, []))
            if value.strip()
        ]
        by_host: dict[str, str] = {}
        raw_values_kept = _collapse_covered_networks(raw_values)
        for value in raw_values_kept:
            by_host.setdefault(_target_identity(value), value)
        if len(by_host) > 1:
            raise ValueError("multiple targets are in scope; select one with host or role")
        target_val = next(iter(by_host.values()), None)

    if not target_val:
        return None

    if "://" in target_val and field in ("ip", "host"):
        with contextlib.suppress(ValueError, TypeError):
            url = URL(target_val)
            if url.host:
                return url.host

    return target_val


def _research_hosts(scope: dict[str, Any]) -> set[str]:
    """Return explicit public reference hosts, never assessment targets."""
    return {normalize_target(val) for val in _values(scope.get("research_hosts", []))}


def is_research_host(scope: dict[str, Any], candidate: str | None) -> bool:
    """Return whether ``candidate`` is an explicitly authorized research host."""
    normalized = normalize_target(candidate) if candidate else ""
    return bool(normalized and _matches_host(normalized, _research_hosts(scope)))


def _callback_hosts(scope: dict[str, Any]) -> set[str]:
    """Return operator-approved local callback/listener infrastructure."""
    assessment_hosts = scope.get("assessment_hosts", {}) or {}
    if not isinstance(assessment_hosts, dict):
        return set()
    return {normalize_target(val) for val in _values(assessment_hosts.get("callback_hosts", []))}


def check_scope_targets(
    scope_path: Path,
    command: str,
    primary_target: str | None = None,
    *,
    allow_research_primary: bool = False,
    scope_data: dict[str, Any] | None = None,
) -> TargetCheckResult:
    """Block excluded or out-of-scope IP/CIDR targets in ``command``."""
    result = TargetCheckResult()
    canonical_scope_path = scope_path.expanduser().resolve()
    if scope_data is not None:
        scope: dict[str, Any] | None = scope_data
    else:
        scope, scope_error = _read_scope_with_error(canonical_scope_path)
        if scope_error is not None:
            result.errors.append(scope_error)
            return result
    if scope is None:
        return result

    target_ip_set, target_ip_errors = _scope_ip_set_with_errors(scope, "targets")
    excluded_ip_set, excluded_ip_errors = _scope_ip_set_with_errors(scope, "exclusions")
    result.errors.extend((*target_ip_errors, *excluded_ip_errors))
    if target_ip_errors or excluded_ip_errors:
        return result

    exclusions = scope.get("exclusions", {}) or {}
    policy = _TargetPolicy(
        scope_path=canonical_scope_path,
        allowed=scope_hosts(scope, "targets"),
        excluded=scope_hosts(scope, "exclusions"),
        allowed_ip_set=target_ip_set,
        excluded_ip_set=excluded_ip_set,
        research_hosts=_research_hosts(scope),
        callback_hosts=_callback_hosts(scope),
        excluded_urls={val for val in _values(exclusions.get("urls", []))},
        excluded_paths={val for val in _values(exclusions.get("paths", []))},
    )

    explicit = normalize_target(primary_target) if primary_target else ""
    candidates = extract_target_candidates(command)
    seen: set[str] = set()
    if explicit:
        seen.add(explicit)
        policy.check_primary(explicit, result, allow_research=allow_research_primary)
    for candidate in candidates:
        if candidate not in seen:
            seen.add(candidate)
            policy.check_secondary(candidate, result)

    policy.check_command_payload(command, result)
    return result


def _command_tokens(command: str) -> list[str]:
    """Tokenize a command and nested subcommands using bashlex AST."""
    return extract_all_command_words(command)


def _parse_target_token(token: str) -> str | None:
    dev_host = _dev_network_host(token)
    if dev_host:
        return dev_host

    raw = token.strip().rstrip("/.,;)")
    if not raw:
        return None
    unbracketed = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw

    with contextlib.suppress(ValueError):
        if "/" in unbracketed:
            return str(ipaddress.ip_network(unbracketed, strict=False)).lower()
        return str(ipaddress.ip_address(unbracketed)).lower()

    with contextlib.suppress(ValueError, TypeError):
        url = URL(raw if raw.startswith("//") or "://" in raw else f"//{raw}")
        if url.host:
            with contextlib.suppress(ValueError):
                return str(ipaddress.ip_address(url.host)).lower()
            return _valid_hostname(url.host)

    return None


def _dev_network_host(token: str) -> str | None:
    normalized = token.strip("'\"(),;")
    prefix = next((item for item in _DEV_NETWORK_PREFIXES if normalized.startswith(item)), None)
    if prefix is None:
        return None
    host, separator, port = normalized.removeprefix(prefix).partition("/")
    if not separator or "/" in port or not port.isdigit() or not 0 < int(port) < 65536:
        return None
    return _parse_target_token(host)


def _valid_hostname(value: str) -> str | None:
    host = value.strip().rstrip(".").lower()
    labels = host.split(".")
    if (
        not host
        or len(host) > 253
        or len(labels) < 2
        or all(label.isdigit() for label in labels)
        or labels[-1].isdigit()
    ):
        return None
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not all(char.isascii() and (char.isalnum() or char == "-") for char in label)
        for label in labels
    ):
        return None
    return host


def _looks_like_local_path(token: str) -> bool:
    normalized = token.replace("\\", "/")
    if normalized.startswith(("/", "./", "../", "~/", "$", "%")):
        return True
    if any(normalized.lower().endswith(suffix) for suffix in KNOWN_FILE_EXTENSIONS):
        return True
    if "/" in normalized:
        first_part = normalized.split("/", 1)[0]
        return not _valid_hostname(first_part)
    return False


@lru_cache(maxsize=128)
def _read_scope_cached(resolved_path: str, mtime_ns: int, size: int) -> Any:
    """Parse one ``scope.yaml`` snapshot; any mtime/size change invalidates."""
    return yaml.safe_load(Path(resolved_path).read_text(encoding="utf-8"))


def _clear_scope_cache() -> None:
    _read_scope_cached.cache_clear()


def read_scope_yaml(path: Path) -> tuple[Any, Exception | None]:
    """Return the mtime-cached raw YAML for ``path`` and any read/parse error.

    The single scope.yaml read primitive shared by the command, guard, and
    browser scope loaders: whoever asks first parses the file, every later ask
    on unchanged content is served from cache. Callers apply their own
    mapping/validation rules and wording, so no loader re-reads the file.
    """
    try:
        st = path.stat()
        return _read_scope_cached(str(path.resolve()), st.st_mtime_ns, st.st_size), None
    except (OSError, yaml.YAMLError, UnicodeDecodeError) as exc:
        return None, exc


def _read_scope_with_error(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Parse ``scope.yaml`` once per mtime snapshot, reporting read/parse errors fail-closed."""
    if not path.exists():
        return None, None
    data, exc = read_scope_yaml(path)
    if exc is not None:
        return None, f"cannot read scope.yaml at {path}: {exc}"
    coerced = data or {}
    if not isinstance(coerced, dict):
        return None, f"scope.yaml at {path} must be a YAML mapping"
    return coerced, None


def _read_scope(path: Path) -> dict[str, Any] | None:
    """Parse ``scope.yaml`` once per mtime snapshot (any edit invalidates)."""
    data, _error = _read_scope_with_error(path)
    return data


def scope_hosts(scope: dict[str, Any], section: str = "targets") -> set[str]:
    """Return canonical hosts from one scope section.

    ``exclusions.urls`` is deliberately not harvested as host selectors: a URL
    exclusion such as ``https://host/vulnerabilities`` is a path-scoped
    directive, enforced path-wise by ``_TargetPolicy.check_command_payload``
    through ``excluded_urls``/``excluded_paths``. Promoting it to a host-level
    exclusion would make a single excluded path exclude the entire in-scope
    host and block the whole assessment.
    """
    values = scope.get(section, {}) or {}
    keys = (
        ("ip_addresses", "domains", "hostnames", "roles")
        if section == "exclusions"
        else ("ip_addresses", "in_scope_urls", "urls", "domains", "hostnames", "roles")
    )
    return {normalize_target(value) for key in keys for value in _values(values.get(key, []))}


def host_is_excluded(scope: dict[str, Any], host: str) -> bool:
    """Return True when ``host`` is explicitly listed under ``exclusions``.

    Exclusions win over inclusion, so a host that is both in scope and excluded
    is reported as excluded (a distinct, actionable diagnosis) rather than as
    merely "not present in scope.yaml". Unparseable exclusion IP/CIDR/range
    entries fail closed (treated as excluded).
    """
    if not host:
        return False
    excluded_ips, errors = _scope_ip_set_with_errors(scope, "exclusions")
    if errors:
        return True
    return matches_host(host, scope_hosts(scope, "exclusions")) or _matches_ip_set(
        host, excluded_ips
    )


_host_is_excluded = host_is_excluded


def _target_identity(value: str) -> str:
    """Return a CIDR-aware identity key for an in-scope target value.

    Two overlapping-but-distinct networks (``10.0.2.0/24`` and ``10.0.2.0/25``)
    must not collapse to the same identity. Non-network values fall back to
    ``normalize_target``.
    """
    if "/" in value:
        with contextlib.suppress(netaddr.AddrFormatError, ValueError, TypeError):
            return str(netaddr.IPNetwork(value))
    return normalize_target(value)


def host_in_scope(scope: dict[str, Any], host: str) -> bool:
    """Return True when ``host`` is a listed host, wildcard, or CIDR/range member.

    Mirrors the command-time policy: exclusions win, an address inside an
    in-scope CIDR or range is in scope even when it is not listed individually,
    and unparseable target or exclusion IP/CIDR/range entries fail closed.
    """
    if not host:
        return False
    target_ips, target_errors = _scope_ip_set_with_errors(scope, "targets")
    excluded_ips, exclusion_errors = _scope_ip_set_with_errors(scope, "exclusions")
    if target_errors or exclusion_errors:
        return False
    in_scope = matches_host(host, scope_hosts(scope)) or _matches_ip_set(host, target_ips)
    if not in_scope:
        return False
    excluded = matches_host(host, scope_hosts(scope, "exclusions")) or _matches_ip_set(
        host, excluded_ips
    )
    return not excluded


_host_in_scope_data = host_in_scope


def _scope_ip_set_with_errors(
    scope: dict[str, Any], section: str
) -> tuple[netaddr.IPSet, list[str]]:
    values = scope.get(section, {}) or {}
    ip_set = netaddr.IPSet()
    errors: list[str] = []
    for key in ("ip_addresses", "cidrs", "ranges"):
        for value in _values(values.get(key, [])):
            text = value.strip()
            if not text:
                continue
            try:
                if "-" in text and not text.startswith("-"):
                    parts = text.split("-", 1)
                    ip_set.add(netaddr.IPRange(parts[0].strip(), parts[1].strip()))
                else:
                    ip_set.add(netaddr.IPNetwork(text))
            except (netaddr.AddrFormatError, ValueError, TypeError) as exc:
                if key == "ip_addresses" and _valid_hostname(text):
                    continue
                errors.append(f"invalid {section}.{key} entry {text!r} in scope.yaml: {exc}")
    return ip_set, errors


def _values(value: Any):
    if isinstance(value, dict):
        for nested in value.values():
            yield from _values(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from _values(nested)
    elif value is not None:
        yield str(value)


def _path_matches_exclusion(candidate: str, excluded_path: str) -> bool:
    """Return True when ``candidate`` URL or absolute path falls under ``excluded_path``."""
    try:
        cand_url = URL(candidate if "://" in candidate else f"http://dummy.local{candidate}")
    except (ValueError, TypeError):
        return False
    cpath = cand_url.path
    norm_ex = excluded_path.rstrip("/")
    return cpath in (excluded_path, norm_ex) or cpath.startswith(norm_ex + "/")


def _matched_exclusions(
    candidate: str,
    excluded_urls: set[str] | list[str],
    excluded_paths: set[str] | list[str],
) -> list[tuple[str, str]]:
    """Return ``(kind, value)`` exclusions matched by ``candidate`` (at most one per kind)."""
    matched: list[tuple[str, str]] = []
    for url in excluded_urls:
        cleaned = str(url).strip()
        if cleaned and cleaned in candidate:
            matched.append(("URL", cleaned))
            break
    for path in excluded_paths:
        cleaned = str(path).strip()
        if not cleaned:
            continue
        if candidate == cleaned or (
            ("://" in candidate or candidate.startswith("/"))
            and _path_matches_exclusion(candidate, cleaned)
        ):
            matched.append(("path", cleaned))
            break
    return matched


def is_excluded_url_or_path(scope_data: dict[str, Any], candidate: str) -> bool:
    """Return True when ``candidate`` matches any excluded URL or path in ``scope_data``."""
    exclusions = scope_data.get("exclusions") or {}
    if not isinstance(exclusions, dict):
        return False
    return bool(
        _matched_exclusions(
            candidate,
            list(_values(exclusions.get("urls", []))),
            list(_values(exclusions.get("paths", []))),
        )
    )


def _matches_ip_set(candidate: str, ip_set: netaddr.IPSet) -> bool:
    if not ip_set:
        return False
    with contextlib.suppress(netaddr.AddrFormatError, ValueError, TypeError):
        if "/" in candidate:
            cand_net = netaddr.IPNetwork(candidate)
            return cand_net in ip_set or ip_set.issuperset(cand_net)
        cand_ip = netaddr.IPAddress(candidate)
        return cand_ip in ip_set
    return False


def matches_host(candidate: str, allowed: set[str]) -> bool:
    """Match an exact hostname or a scope wildcard such as ``*.example.test``."""
    if candidate in allowed:
        return True
    return any(
        pattern.startswith("*.") and candidate.endswith(pattern[1:]) and candidate != pattern[2:]
        for pattern in allowed
    )


_matches_host = matches_host


def _is_ip_network(value: str) -> bool:
    with contextlib.suppress(netaddr.AddrFormatError, ValueError, TypeError):
        netaddr.IPNetwork(value)
        return True
    return False


def _collapse_covered_networks(raw_values: list[str]) -> list[str]:
    """Drop a CIDR/range entry when a plain address it contains is also listed.

    A covering network and the address inside it are one declared target; the
    more specific plain address is kept, which is what ``resolve_target``
    returned before CIDR members were considered.
    """
    plain_addresses = [
        netaddr.IPAddress(value)
        for value in raw_values
        if "/" not in value and _is_ip_network(value)
    ]
    kept: list[str] = []
    for value in raw_values:
        if "/" in value and _is_ip_network(value):
            network = netaddr.IPNetwork(value)
            if any(address in network for address in plain_addresses):
                continue
        kept.append(value)
    return kept


def resolve_command_targets(
    command: str,
    primary_target: str | None = None,
    scope_data: dict[str, Any] | None = None,
) -> set[str]:
    """Extract and normalize candidate targets from command, primary target, or scope fallback."""
    targets = {normalize_target(candidate) for candidate in extract_target_candidates(command)}
    if primary_target:
        targets.add(normalize_target(primary_target))

    if not targets and isinstance(scope_data, dict):
        targets_sec = scope_data.get("targets", {})
        if isinstance(targets_sec, dict):
            for target_ip in targets_sec.get("ip_addresses", []) or []:
                if isinstance(target_ip, str) and target_ip.strip():
                    targets.add(normalize_target(target_ip))

    return targets


from .route_diagnostics import (  # noqa: E402
    RouteProvider,
    diagnose_callback_route,
    lookup_local_route,
)

__all__ = [
    "RouteProvider",
    "TargetCheckResult",
    "check_scope_targets",
    "diagnose_callback_route",
    "extract_target_candidates",
    "host_in_scope",
    "host_is_excluded",
    "lookup_local_route",
    "matches_host",
    "normalize_target",
    "resolve_command_targets",
    "resolve_target",
    "scope_hosts",
]
