"""Coverage contracts for the network-services skill and dynamic per-service obligations.

``#151`` adds a network-services specialist skill plus a dynamic coverage gate:
each discovered ``(host, transport, port)`` service instance becomes a set of
``service:<host>:<transport>:<port>:<check>`` obligations the VULN_RESEARCH close
must disposition. These tests pin the skill's existence and routing, the
obligation generator (dedup, TCP/UDP, IPv6 canonicalization, unknown fallback,
gated authentication) and its wiring into ``_validate_phase_exit``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from plugins.violin_guard.core.engagement import bootstrap
from plugins.violin_guard.core.engagement.service_inventory import (
    AUTHENTICATION,
    IDENTIFICATION,
    TLS_CONFIGURATION,
    UNKNOWN_IDENTIFICATION,
    ServiceInstance,
    canonical_host,
    dedupe_instances,
    discover_service_obligations,
    parse_service_observations,
    service_checks,
    service_obligations,
)
from plugins.violin_guard.core.skills.skill_catalog import CATALOG, catalog_snapshot, skill_spec
from plugins.violin_guard.core.skills.skill_policy import resolve_skill_route
from plugins.violin_guard.handlers.ptt_gates import _validate_phase_exit

ROOT = Path(__file__).resolve().parents[3]
SKILL_DIR = ROOT / "skills" / "network-services"


# ---------------------------------------------------------------------------
# Skill existence, catalog membership, and routing
# ---------------------------------------------------------------------------


def test_network_services_skill_is_catalogued_and_shipped() -> None:
    spec = skill_spec("network-services")
    assert spec is not None, "network-services must be an approved catalog skill"
    assert spec.trust == "bundled"
    assert any(entry.name == "network-services" for entry in CATALOG)
    assert (SKILL_DIR / "SKILL.md").is_file()
    for playbook in (
        "service-enumeration",
        "common-network-protocols",
        "tls-services",
        "unknown-service",
    ):
        assert (SKILL_DIR / "playbooks" / f"{playbook}.md").is_file(), playbook


def test_network_services_snapshot_entry_matches_catalog() -> None:
    snapshot = catalog_snapshot(ROOT)
    names = {entry["name"] for entry in snapshot["skills"]}
    assert "network-services" in names


@pytest.mark.parametrize(
    ("vulnerability_class", "candidate_source"),
    [
        ("service-enumeration", None),
        ("tls-configuration", None),
        ("unknown-service", None),
        ("network-services", None),
        (None, "service-enumeration"),
        (None, "tls-services"),
        (None, "smb"),
        (None, "port-scan"),
    ],
)
def test_network_services_is_routable(
    vulnerability_class: str | None, candidate_source: str | None
) -> None:
    decision = resolve_skill_route("vuln_research", vulnerability_class, candidate_source)
    assert decision.selected == "network-services"
    assert decision.allowed == ("network-services",)
    assert not decision.mismatch_reasons


# ---------------------------------------------------------------------------
# Obligation generation: dedup, transports, IPv6
# ---------------------------------------------------------------------------


def test_duplicate_observations_collapse_to_one_obligation_set() -> None:
    text = "\n".join(
        [
            json.dumps(
                {
                    "type": "service_observation",
                    "host": "10.0.0.1",
                    "transport": "tcp",
                    "port": 22,
                    "service": "ssh",
                    "confidence": 9,
                    "source": "nmap",
                }
            ),
            json.dumps(
                {
                    "type": "service_observation",
                    "host": "10.0.0.1",
                    "transport": "tcp",
                    "port": 22,
                    "service": "ssh",
                    "product": "OpenSSH",
                    "version": "8.9",
                    "confidence": 10,
                }
            ),
        ]
    )
    instances = parse_service_observations(text)
    assert len(instances) == 2

    deduped = dedupe_instances(instances)
    assert len(deduped) == 1
    assert deduped[0].product == "OpenSSH"  # richer duplicate fields are retained

    obligations = service_obligations(instances)
    assert len([key for key in obligations if key.endswith(f":{IDENTIFICATION}")]) == 1
    # port 22 is not a TLS port, so no TLS-configuration cell appears.
    assert not any(key.endswith(f":{TLS_CONFIGURATION}") for key in obligations)


def test_distinct_hosts_keep_host_specific_checks() -> None:
    instances = [
        ServiceInstance(host="10.0.0.1", transport="tcp", port=443, service="https", tls=True),
        ServiceInstance(host="10.0.0.2", transport="tcp", port=443, service="https", tls=True),
    ]
    obligations = service_obligations(instances)
    assert "service:10.0.0.1:tcp:443:identification" in obligations
    assert "service:10.0.0.2:tcp:443:identification" in obligations
    assert f"service:10.0.0.1:tcp:443:{TLS_CONFIGURATION}" in obligations
    assert f"service:10.0.0.2:tcp:443:{TLS_CONFIGURATION}" in obligations


def test_auxiliary_listeners_collapse_per_host_but_retain_host_checks() -> None:
    first = ServiceInstance(
        host="10.0.0.1", transport="tcp", port=49152, service="rpc", auxiliary=True
    )
    second = ServiceInstance(
        host="10.0.0.1", transport="tcp", port=49153, service="rpc", auxiliary=True
    )
    other_host = ServiceInstance(
        host="10.0.0.2", transport="tcp", port=49152, service="rpc", auxiliary=True
    )
    deduped = dedupe_instances([first, second, other_host])
    assert len(deduped) == 2, "auxiliary listeners collapse per host, not globally"
    representative = {instance.host: instance.port for instance in deduped}
    assert representative == {"10.0.0.1": 49152, "10.0.0.2": 49152}

    obligations = service_obligations([first, second, other_host])
    assert "service:10.0.0.1:tcp:49152:identification" in obligations
    assert "service:10.0.0.2:tcp:49152:identification" in obligations
    # Auxiliary listeners get a bounded identification-only cell, not the full matrix.
    assert len(obligations) == 2


def test_tcp_and_udp_obligations_use_the_canonical_key() -> None:
    instances = [
        ServiceInstance(host="10.0.0.1", transport="tcp", port=53, service="domain"),
        ServiceInstance(host="10.0.0.1", transport="udp", port=53, service="domain"),
    ]
    obligations = service_obligations(instances)
    assert "service:10.0.0.1:tcp:53:identification" in obligations
    assert "service:10.0.0.1:udp:53:identification" in obligations
    # Same host/port but a different transport is a genuinely different instance.
    assert "service:10.0.0.1:tcp:53:identification" != "service:10.0.0.1:udp:53:identification"


@pytest.mark.parametrize(
    "raw",
    ["2001:db8::1", "2001:0db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001", "[2001:db8::1]"],
)
def test_ipv6_hosts_are_compressed_and_bracket_wrapped(raw: str) -> None:
    assert canonical_host(raw) == "[2001:db8::1]"


def test_ipv6_obligation_key_is_unambiguous() -> None:
    instance = ServiceInstance(
        host=canonical_host("2001:db8::1"), transport="tcp", port=443, service="https", tls=True
    )
    obligations = service_obligations([instance])
    assert "service:[2001:db8::1]:tcp:443:identification" in obligations


# ---------------------------------------------------------------------------
# Unknown / low-confidence fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "instance",
    [
        ServiceInstance(host="10.0.0.1", transport="tcp", port=12345, service="unknown"),
        ServiceInstance(host="10.0.0.1", transport="tcp", port=12345, service="tcpwrapped"),
        ServiceInstance(host="10.0.0.1", transport="tcp", port=12345, service="soap", confidence=2),
        ServiceInstance(host="10.0.0.1", transport="tcp", port=12345, service=""),
    ],
)
def test_unidentified_services_emit_single_unknown_obligation(instance: ServiceInstance) -> None:
    assert instance.is_unknown
    assert service_checks(instance) == (UNKNOWN_IDENTIFICATION,)
    obligations = service_obligations([instance])
    assert obligations == (
        f"service:{instance.host}:{instance.transport}:{instance.port}:{UNKNOWN_IDENTIFICATION}",
    )


# ---------------------------------------------------------------------------
# Dynamic-obligation close gating via _validate_phase_exit
# ---------------------------------------------------------------------------

_KNOWN_OBSERVATION = {
    "type": "service_observation",
    "host": "10.0.0.1",
    "transport": "tcp",
    "port": 5432,
    "service": "postgresql",
    "product": "PostgreSQL",
    "version": "12.3",
    "confidence": 9,
    "tls": True,
}


def _engagement(tmp_path: Path, observations: list[dict]) -> Path:
    engagement = tmp_path / "engagement"
    assert bootstrap.init_engagement(engagement, host="10.0.0.1") == 0
    scope = engagement / "scope" / "scope.yaml"
    scope.write_text(
        scope.read_text(encoding="utf-8") + "\nengagement:\n  audit_mode: true\n",
        encoding="utf-8",
    )
    inventory = engagement / "state" / "service-inventory.jsonl"
    inventory.write_text(
        "\n".join(json.dumps(observation) for observation in observations) + "\n",
        encoding="utf-8",
    )
    return engagement


def _write_matrix(engagement: Path, coverage: dict[str, dict[str, str]]) -> None:
    (engagement / "state" / "coverage-matrix.yaml").write_text(
        yaml.safe_dump({"coverage": coverage}, sort_keys=False), encoding="utf-8"
    )


def test_discovered_obligations_block_close_until_each_is_dispositioned(
    tmp_path: Path,
) -> None:
    engagement = _engagement(tmp_path, [_KNOWN_OBSERVATION])
    obligations = discover_service_obligations(engagement)
    assert obligations, "the inventory must yield dynamic obligations"

    # Only the first obligation is dispositioned; the close must fail and name the
    # rest as missing coverage-matrix cells.
    _write_matrix(
        engagement,
        {obligations[0]: {"status": "blocked", "evidence_or_reason": "guard blocked"}},
    )
    with pytest.raises(ValueError, match="no coverage-matrix cell"):
        _validate_phase_exit(engagement, "PT-030", "[x]")

    # Disposition every obligation -> close succeeds.
    _write_matrix(
        engagement,
        {
            obligation: {
                "status": "blocked",
                "evidence_or_reason": "guard blocked credential testing by RoE",
            }
            for obligation in obligations
        },
    )
    _validate_phase_exit(engagement, "PT-030", "[x]")


def test_unknown_service_stays_unresolved_until_dispositioned(tmp_path: Path) -> None:
    engagement = _engagement(
        tmp_path,
        [
            {
                "type": "service_observation",
                "host": "10.0.0.1",
                "transport": "tcp",
                "port": 12345,
                "service": "tcpwrapped",
                "confidence": 1,
            }
        ],
    )
    obligations = discover_service_obligations(engagement)
    assert obligations == ("service:10.0.0.1:tcp:12345:unknown-identification",)

    # A matrix that does not carry the fallback cell leaves the obligation unresolved.
    _write_matrix(
        engagement,
        {"unrelated-key": {"status": "blocked", "evidence_or_reason": "guard blocked"}},
    )
    with pytest.raises(ValueError, match="no coverage-matrix cell"):
        _validate_phase_exit(engagement, "PT-030", "[x]")

    _write_matrix(
        engagement,
        {
            obligations[0]: {
                "status": "tested",
                "evidence_or_reason": "evidence/recon/banner-grab.txt shows tcpwrapped frontend",
            }
        },
    )
    _validate_phase_exit(engagement, "PT-030", "[x]")


def test_authentication_obligation_is_gated_and_recordable_as_blocked(tmp_path: Path) -> None:
    instance = ServiceInstance(
        host="10.0.0.1", transport="tcp", port=5432, service="postgresql", confidence=9
    )
    assert AUTHENTICATION in service_checks(instance)

    engagement = _engagement(tmp_path, [_KNOWN_OBSERVATION])
    obligations = discover_service_obligations(engagement)
    auth_key = "service:10.0.0.1:tcp:5432:authentication"
    assert auth_key in obligations

    # A "blocked" authentication cell without a guard reference is rejected, so the
    # credential check cannot be silently skipped — even when every other cell is valid.
    coverage = {
        obligation: {
            "status": "blocked",
            "evidence_or_reason": "guard blocked credential testing by RoE",
        }
        for obligation in obligations
    }
    coverage[auth_key] = {"status": "blocked", "evidence_or_reason": "not authorized"}
    _write_matrix(engagement, coverage)
    with pytest.raises(ValueError, match="blocked without guard reference"):
        _validate_phase_exit(engagement, "PT-030", "[x]")

    # Recording the blocker with the guard named satisfies the gate.
    coverage[auth_key] = {
        "status": "blocked",
        "evidence_or_reason": "guard blocked credential testing by RoE",
    }
    _write_matrix(engagement, coverage)
    _validate_phase_exit(engagement, "PT-030", "[x]")
