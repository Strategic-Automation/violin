"""Declarative, fail-closed routing policy for Violin skill selection."""

from __future__ import annotations

from dataclasses import dataclass
from difflib import get_close_matches
from typing import Any

from ...core.engagement.phases import Phase, normalize_phase
from .skill_catalog import _normalize, skill_spec, validate_catalog


@dataclass(frozen=True)
class RouteDecision:
    """Deterministic skill choice plus every policy-permitted alternative."""

    phase: str
    vulnerability_class: str
    candidate_source: str
    selected: str | None
    allowed: tuple[str, ...]
    mismatch_reasons: tuple[str, ...]


_VULNERABILITY_ROUTES = {
    "default-credentials": "identity-auth",
    "mass-assignment": "api-testing",
    "missing-authentication": "identity-auth",
    "idor-access-control": "identity-auth",
    "jwt-attacks": "identity-auth",
    "workflow-state-abuse": "business-logic",
    "auth": "identity-auth",
    "authn": "identity-auth",
    "authz": "identity-auth",
    "access-control": "identity-auth",
    "auth-bypass": "identity-auth",
    "authentication": "identity-auth",
    "authorization": "identity-auth",
    "broken-access-control": "identity-auth",
    "broken-object-level-authorization": "identity-auth",
    "cors": "misconfig",
    "csrf": "identity-auth",
    "cryptographic-issues": "identity-auth",
    "idor": "identity-auth",
    "jwt": "identity-auth",
    "oauth-oidc": "identity-auth",
    "open-redirect": "identity-auth",
    "redirects-unvalidated": "identity-auth",
    "saml": "identity-auth",
    "argument-injection": "web-app",
    "command-injection": "web-app",
    "cross-site-scripting": "web-app",
    "deserialization": "web-app",
    "file-processing": "web-app",
    "input-validation": "web-app",
    "ldap-injection": "web-app",
    "nosql-injection": "web-app",
    "path-traversal": "web-app",
    "prototype-pollution": "web-app",
    "anti-automation": "pentest",
    "rate-limit": "pentest",
    "rate-limiting": "pentest",
    "supply-chain": "pentest",
    "sqli": "web-app",
    "sql-injection": "web-app",
    "ssrf": "web-app",
    "server-side-request-forgery": "web-app",
    "ssti": "web-app",
    "stored-xss": "web-app",
    "xss": "web-app",
    "xpath-injection": "web-app",
    "xxe": "web-app",
    "api-security": "api-testing",
    "graphql": "api-testing",
    "rest-api": "api-testing",
    "websocket": "api-testing",
    "websocket-security": "api-testing",
    "business-logic": "business-logic",
    "business-logic-flaw": "business-logic",
    "logic-flaw": "business-logic",
    "reward-abuse": "business-logic",
    "referral-abuse": "business-logic",
    "account-credit-abuse": "business-logic",
    "loyalty-abuse": "business-logic",
    "gift-card-abuse": "business-logic",
    "points-abuse": "business-logic",
    "coupon-abuse": "business-logic",
    "credit-abuse": "business-logic",
    "llm-prompt-injection": "llm-security",
    "prompt-injection": "llm-security",
    "json-rpc": "llm-security",
    "mcp": "llm-security",
    "mcp-api-testing": "llm-security",
    "retrieval-and-tool-authority": "llm-security",
    "cloud-policy-review": "misconfig",
    "http-cache-proxy": "misconfig",
    "kubernetes-review": "misconfig",
    "misconfiguration": "misconfig",
    "observability-failures": "misconfig",
    "security-misconfiguration": "misconfig",
    "security-through-obscurity": "misconfig",
    "common-network-protocols": "network-services",
    "network-services": "network-services",
    "service-enumeration": "network-services",
    "service-version": "network-services",
    "tls-configuration": "network-services",
    "tls-services": "network-services",
    "unknown-service": "network-services",
    "unauthenticated-service": "network-services",
    "source-analysis": "audit-context-building",
    "static-analysis": "semgrep",
    "sarif": "sarif-parsing",
    "false-positive": "fp-check",
}
_SOURCE_ROUTES = {
    "api-enumeration": "api-testing",
    "service-enumeration": "network-services",
    "network-services": "network-services",
    "network-service": "network-services",
    "service-identification": "network-services",
    "tls-services": "network-services",
    "tls": "network-services",
    "unknown-service": "network-services",
    "port-scan": "network-services",
    "smb": "network-services",
    "ssh": "network-services",
    "postgres": "network-services",
    "postgresql": "network-services",
    "redis": "network-services",
    "mysql": "network-services",
    "mssql": "network-services",
    "mongodb": "network-services",
    "rpc": "network-services",
    "ldap": "network-services",
    "snmp": "network-services",
    "domain": "domain-intel",
    "osint": "osint-investigation",
    "public-records": "osint-investigation",
    "username": "sherlock",
    "identity": "sherlock",
    "repository": "oss-forensics",
    "supply-chain": "oss-forensics",
    "codebase": "audit-context-building",
    "source": "audit-context-building",
    "semgrep": "semgrep",
    "codeql": "codeql",
    "sarif": "sarif-parsing",
    "reward": "business-logic",
    "rewards": "business-logic",
    "referral": "business-logic",
    "referrals": "business-logic",
    "account-credit": "business-logic",
    "loyalty": "business-logic",
    "gift-card": "business-logic",
    "gift-cards": "business-logic",
    "points": "business-logic",
    "coupon": "business-logic",
    "coupons": "business-logic",
    "voucher": "business-logic",
    "vouchers": "business-logic",
    "wallet": "business-logic",
}
_PHASE_DEFAULTS = {
    Phase.SCOPING: "pentest",
    Phase.RECON: "pentest",
    Phase.VULN_RESEARCH: "pentest",
    Phase.EXPLOITATION: "pentest",
    Phase.POST_EXPLOITATION: "pentest",
    Phase.PRIVESC: "pentest",
    Phase.FLAGS: "pentest",
    Phase.REPORTING: "pentest",
    Phase.RETROSPECTIVE: "pentest",
}


def _candidate_source_guidance() -> str:
    """Render the public, normalized candidate-source vocabulary and its routes."""

    return ", ".join(f"{source} -> {skill}" for source, skill in sorted(_SOURCE_ROUTES.items()))


def route_basis(decision: RouteDecision) -> str:
    """Explain the highest-priority input that selected one mandatory skill."""

    if decision.vulnerability_class in _VULNERABILITY_ROUTES:
        return (
            f"vulnerability_class {decision.vulnerability_class!r} "
            "(vulnerability routes take precedence over candidate_source)"
        )
    if decision.candidate_source in _SOURCE_ROUTES:
        return f"candidate_source {decision.candidate_source!r}"
    return f"phase {decision.phase!r} default"


_route_basis = route_basis


_VULNERABILITY_SUGGESTION_CUTOFF = 0.8
_SUGGESTION_TOKEN_ALIASES = {"authentication": "auth"}


def _suggestion_tokens(value: str) -> list[str]:
    """Split route-like suggestion text on canonical and descriptive separators."""
    return value.replace("/", "-").split("-")


def _vulnerability_class_suggestion(canonical: str) -> str | None:
    """Suggest a canonical class without changing policy.

    Prefer typo completions, aligned alias suffixes, and exact route extensions;
    ambiguous suffixes return no hint before the conservative fuzzy fallback.
    """
    routes = sorted(_VULNERABILITY_ROUTES)
    prefixes = [route for route in routes if len(canonical) >= 6 and route.startswith(canonical)]
    if prefixes:
        return min(prefixes, key=len)

    query_tokens = _suggestion_tokens(canonical)
    query_prefix_tokens = query_tokens[:-1]
    suffix = query_tokens[-1]
    suffix_matches: list[str] = []
    alias_suffix_matches: list[str] = []
    for route in routes:
        route_tokens = _suggestion_tokens(route)
        if len(route_tokens) < 2 or route_tokens[-1] != suffix:
            continue
        route_prefix_tokens = route_tokens[:-1]
        if len(route_prefix_tokens) > len(query_prefix_tokens):
            continue
        pairs = zip(route_prefix_tokens, query_prefix_tokens, strict=False)
        if all(query_token == route_token for route_token, query_token in pairs):
            suffix_matches.append(route)
            continue
        pairs = zip(route_prefix_tokens, query_prefix_tokens, strict=False)
        if all(
            _SUGGESTION_TOKEN_ALIASES.get(query_token, query_token) == route_token
            for route_token, query_token in pairs
        ):
            alias_suffix_matches.append(route)
    if len(alias_suffix_matches) == 1:
        return alias_suffix_matches[0]

    extensions = [route for route in routes if canonical.startswith(f"{route}-")]
    if extensions:
        close_route = get_close_matches(canonical, routes, n=1, cutoff=0.9)
        if close_route:
            return close_route[0]
        return max(extensions, key=len)

    if len(suffix_matches) == 1:
        return suffix_matches[0]

    shared_suffix_routes = [
        route
        for route in routes
        if len(_suggestion_tokens(route)) > 1 and _suggestion_tokens(route)[-1] == suffix
    ]
    if len(shared_suffix_routes) > 1:
        route_prefixes = [
            "-".join(_suggestion_tokens(route)[:-1]) for route in shared_suffix_routes
        ]
        query_prefix = "-".join(query_prefix_tokens)
        route_prefixes = [prefix for prefix in route_prefixes if query_prefix[:1] == prefix[:1]]
        close_prefix = get_close_matches(
            query_prefix,
            route_prefixes,
            n=1,
            cutoff=_VULNERABILITY_SUGGESTION_CUTOFF,
        )
        if not close_prefix:
            return None

    matches = get_close_matches(
        canonical,
        routes,
        n=1,
        cutoff=_VULNERABILITY_SUGGESTION_CUTOFF,
    )
    if matches:
        return matches[0]

    exact_token_matches = [route for route in routes if route in query_tokens]
    if len(exact_token_matches) == 1:
        return exact_token_matches[0]
    return None


def resolve_skill_route(
    phase: str,
    vulnerability_class: str | None = None,
    candidate_source: str | None = None,
) -> RouteDecision:
    """Resolve one policy route without consulting state or installed skills."""

    catalog_errors = validate_catalog()
    raw_vulnerability = _normalize(vulnerability_class)
    raw_source = _normalize(candidate_source)
    try:
        canonical_phase = normalize_phase(phase)
    except (AttributeError, ValueError):
        return RouteDecision(
            str(phase),
            raw_vulnerability,
            raw_source,
            None,
            (),
            (f"unknown phase: {phase}", *catalog_errors),
        )
    selected = _VULNERABILITY_ROUTES.get(raw_vulnerability)
    if selected is None:
        selected = _SOURCE_ROUTES.get(raw_source)
    if selected is None:
        selected = _PHASE_DEFAULTS[canonical_phase]
    mismatch: list[str] = list(catalog_errors)
    if raw_vulnerability and raw_vulnerability not in _VULNERABILITY_ROUTES:
        valid_classes = ", ".join(sorted(_VULNERABILITY_ROUTES.keys()))
        if skill_spec(raw_vulnerability) is not None:
            mismatch.append(
                f"'{vulnerability_class}' is a skill name, not a vulnerability class. "
                f"Set skill='{raw_vulnerability}'. Set vuln_class to an observed "
                f"class (for example: sqli, ssrf, jwt, or idor); valid classes are: "
                f"{valid_classes}"
            )
        else:
            suggestion = _vulnerability_class_suggestion(raw_vulnerability)
            message = f"unknown vulnerability class: {vulnerability_class!r}"
            if suggestion:
                message += f". Did you mean '{suggestion}'?"
                separator = " "
            else:
                separator = ". "
            mismatch.append(f"{message}{separator}Valid classes are: {valid_classes}")
    if raw_source and raw_source not in _SOURCE_ROUTES:
        # A candidate_source is a routing hint, not a policy claim: an unrecognized
        # value falls back to the phase default instead of failing the whole call.
        raw_source = ""
    allowed = () if mismatch else (selected,)
    return RouteDecision(
        canonical_phase.value, raw_vulnerability, raw_source, selected, allowed, tuple(mismatch)
    )


def routable_context(
    vulnerability_class: str | None = None, candidate_source: str | None = None
) -> tuple[str, str]:
    """Return the part of a recorded context that the router can act on.

    A hypothesis board is free text: its ``candidate_source`` may name a tool, a
    directory, or a phrase with no route. Passing such a value on to
    :func:`validate_skill_selection` adds an "unknown candidate source" mismatch
    and fails an otherwise valid call, so a *derived* hint is filtered to the
    values that map to a route while an explicit caller value stays the caller's
    responsibility.
    """

    vulnerability = _normalize(vulnerability_class)
    source = _normalize(candidate_source)
    return (
        vulnerability if vulnerability in _VULNERABILITY_ROUTES else "",
        source if source in _SOURCE_ROUTES else "",
    )


def validate_skill_selection(
    selected_skill: str,
    phase: str,
    vulnerability_class: str | None = None,
    candidate_source: str | None = None,
    *,
    rebind: bool = False,
) -> RouteDecision:
    """Resolve and add a fail-closed explanation for an LLM skill mismatch."""

    decision = resolve_skill_route(phase, vulnerability_class, candidate_source)
    selection = _normalize(selected_skill)
    reasons = list(decision.mismatch_reasons)
    if selection == "fp-check" and decision.phase == Phase.RETROSPECTIVE.value and not reasons:
        return RouteDecision(
            decision.phase,
            decision.vulnerability_class,
            decision.candidate_source,
            selection,
            (selection,),
            (),
        )
    if skill_spec(selection) is None:
        reasons.append(f"unknown or unapproved skill: {selected_skill}")
    elif decision.allowed and selection not in decision.allowed and rebind:
        # A skill name that differs from the routed one is a naming slip, not a
        # policy violation: bind what the policy already derived.
        return RouteDecision(
            decision.phase,
            decision.vulnerability_class,
            decision.candidate_source,
            decision.selected,
            (decision.selected,),
            (),
        )
    elif decision.allowed and selection not in decision.allowed:
        reasons.append(
            f"skill {selected_skill!r} is not permitted; expected {decision.selected!r} "
            f"because {_route_basis(decision)}. Set skill={decision.selected!r}."
        )
    return RouteDecision(
        decision.phase,
        decision.vulnerability_class,
        decision.candidate_source,
        decision.selected,
        decision.allowed if not reasons else (),
        tuple(reasons),
    )


_TECHNIQUE_KEYWORD_ROUTES: dict[str, str] = {
    "evil-winrm": "network-services",
    "winrm": "network-services",
    "nxc": "network-services",
    "netexec": "network-services",
    "impacket": "network-services",
    "crackmapexec": "network-services",
    "kerberoast": "network-services",
    "asreproast": "network-services",
    "bloodhound": "network-services",
    "sharphound": "network-services",
    "enum4linux": "network-services",
    "smbclient": "network-services",
    "responder": "network-services",
    "chisel": "network-services",
    "ligolo": "network-services",
    "sqlmap": "web-app",
    "dalfox": "web-app",
    "xsstrike": "web-app",
    "nikto": "web-app",
    "wpscan": "web-app",
    "wfuzz": "web-app",
    "openapi": "api-testing",
    "swagger": "api-testing",
    "soap": "api-testing",
    "rest": "api-testing",
    "arjun": "api-testing",
    "race-condition": "business-logic",
    "race": "business-logic",
    "coupon": "business-logic",
    "quota": "business-logic",
    "referral": "business-logic",
    "referral-credit": "business-logic",
    "reward": "business-logic",
    "rewards": "business-logic",
    "reward-credit": "business-logic",
    "account-credit": "business-logic",
    "store-credit": "business-logic",
    "credit-balance": "business-logic",
    "loyalty": "business-logic",
    "gift-card": "business-logic",
    "giftcard": "business-logic",
    "points": "business-logic",
    "voucher": "business-logic",
    "wallet": "business-logic",
    "promo-code": "business-logic",
    "promocode": "business-logic",
    "cashback": "business-logic",
    "rebate": "business-logic",
    "checkout": "business-logic",
    "pricing": "business-logic",
    "llm": "llm-security",
    "prompt": "llm-security",
    "rag": "llm-security",
    "kubernetes": "misconfig",
    "k8s": "misconfig",
    "kubectl": "misconfig",
    "iam": "misconfig",
    "s3": "misconfig",
    "docker": "misconfig",
    "cache-poisoning": "misconfig",
    "hydra": "identity-auth",
    "medusa": "identity-auth",
    "patator": "identity-auth",
    "password-spray": "identity-auth",
    "brute-force": "identity-auth",
    "session": "identity-auth",
    "cookie": "identity-auth",
}

_COMBINED_ADVISORY_ROUTES: tuple[tuple[str, str], ...] = tuple(
    sorted(
        {
            **_TECHNIQUE_KEYWORD_ROUTES,
            **_SOURCE_ROUTES,
            **_VULNERABILITY_ROUTES,
        }.items(),
        key=lambda item: (-len(item[0]), item[0]),
    )
)

_NON_INTERACTIVE_TOOL_ADVISORIES: dict[str, str] = {
    "evil-winrm": (
        "Interactive tool 'evil-winrm' requires an interactive TTY and is unsuitable for "
        "non-interactive violin_exec; use 'nxc winrm' / 'netexec winrm' (e.g. -x '<cmd>') "
        "or non-interactive Impacket scripts instead."
    ),
}


def _infer_skill_from_text(value: str) -> tuple[str | None, str]:
    """Infer a specialist skill from a normalized technique or free-text source hint."""
    normalized = _normalize(value)
    if not normalized:
        return None, ""
    bounded = f"-{normalized}-"
    for key, skill in _COMBINED_ADVISORY_ROUTES:
        if normalized == key or f"-{key}-" in bounded:
            return skill, key
    return None, ""


def _interactive_channel_advisory(technique: str, execution_channel: str) -> str:
    """Return non-interactive tool guidance when an interactive-only tool is requested."""
    if execution_channel != "non-interactive":
        return ""
    normalized = _normalize(technique)
    if not normalized:
        return ""
    bounded = f"-{normalized}-"
    for tool_name, guidance in _NON_INTERACTIVE_TOOL_ADVISORIES.items():
        if normalized == tool_name or f"-{tool_name}-" in bounded:
            return guidance
    return ""


def compute_routing_advisory(
    *,
    phase: str,
    active_skill: str,
    vuln_class: str = "",
    candidate_source: str = "",
    technique: str = "",
    execution_channel: str = "non-interactive",
) -> dict[str, Any] | None:
    """Compute a deterministic specialist-skill or channel pivot advisory.

    Returns ``None`` when the active binding matches the resolved route and no
    channel mismatch exists. Returns ``rebind_required=True`` when policy
    forbids the active binding for ``(phase, vuln_class, candidate_source)``,
    and ``rebind_required=False`` for advisory capability or channel pivots.
    """
    current_binding = _normalize(active_skill)
    if not current_binding:
        return None

    routable_vuln, routable_source = routable_context(vuln_class, candidate_source)
    decision = resolve_skill_route(
        phase,
        routable_vuln or None,
        routable_source or None,
    )
    if decision.selected is None:
        return None

    selection_check = validate_skill_selection(
        current_binding,
        phase,
        routable_vuln or None,
        routable_source or None,
    )
    raw_channel = _normalize(execution_channel) or "non-interactive"
    channel_note = _interactive_channel_advisory(technique, raw_channel)

    if selection_check.mismatch_reasons:
        recommended_skill = decision.selected
        basis = route_basis(decision)
        advisory = (
            f"Current skill binding {current_binding!r} is not permitted for {basis}; "
            f"rebind to {recommended_skill!r} via violin_record_ptt(skill={recommended_skill!r}) "
            "using the receipt-backed skill_view flow."
        )
        if channel_note:
            advisory = f"{advisory} {channel_note}"
        return {
            "current_binding": current_binding,
            "recommended_skill": recommended_skill,
            "routing_basis": basis,
            "rebind_required": True,
            "advisory": advisory,
        }

    pivot_skill: str | None = None
    pivot_basis = ""
    if decision.selected == "pentest":
        tech_skill, tech_key = _infer_skill_from_text(technique)
        if tech_skill and tech_skill != current_binding:
            pivot_skill = tech_skill
            pivot_basis = f"technique {technique.strip()!r} (matched {tech_key!r})"
        elif not routable_source and candidate_source.strip():
            source_skill, source_key = _infer_skill_from_text(candidate_source)
            if source_skill and source_skill != current_binding:
                pivot_skill = source_skill
                pivot_basis = (
                    f"candidate_source {candidate_source.strip()!r} (matched {source_key!r})"
                )

    if pivot_skill is not None:
        advisory = (
            f"Capability pivot detected from {pivot_basis}: consider switching from "
            f"{current_binding!r} to specialist skill {pivot_skill!r} (set hypothesis "
            "vuln_class/candidate_source if applicable, then rebind via violin_record_ptt)."
        )
        if channel_note:
            advisory = f"{advisory} {channel_note}"
        return {
            "current_binding": current_binding,
            "recommended_skill": pivot_skill,
            "routing_basis": pivot_basis,
            "rebind_required": False,
            "advisory": advisory,
        }

    if channel_note:
        return {
            "current_binding": current_binding,
            "recommended_skill": current_binding,
            "routing_basis": f"execution_channel {raw_channel!r} with interactive tool 'evil-winrm'",
            "rebind_required": False,
            "advisory": channel_note,
        }

    return None
