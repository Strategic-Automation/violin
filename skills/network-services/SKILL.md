---
name: network-services
description: "Enumerate and assess TCP/UDP network services per host."
version: 0.1.0
author: Violin
license: MIT
platforms: [linux]
metadata:
  hermes:
    requires_toolsets: [violin_guard]
    tags: [pentest, network, services, tcp, udp, tls, enumeration, nmap]
    related_skills: [pentest, web-app, api-testing, identity-auth, misconfig]
---

# Network Services

On-demand skill for discovered TCP/UDP network services — ports, banners,
identities, and transport configuration — across one or more hosts. It turns a
port list into per-service coverage obligations and drives a bounded test of
each identified service. It does **not** re-implement the web, API, or identity
specialists: use it to identify and characterise services, then delegate the
application-layer flaw to the routed specialist.

## When to Use

- Reconnaissance or a scan surfaces open TCP or UDP ports, or services whose
  identity, product, version, or transport configuration is relevant to scope.
- A service is labelled `unknown`, `tcpwrapped`, or otherwise low-confidence and
  needs a bounded identification fallback rather than a guessed disposition.
- The engagement needs the discovered-service inventory written to
  `state/service-inventory.jsonl` so VULN_RESEARCH close requires a disposition
  for every applicable per-service check.

## When to Delegate

Network service discovery is a routing step, not a destination. After a service
is identified, load the specialist that owns the flaw class and do not duplicate
its guidance here:

| Discovered surface | Routed specialist |
|---|---|
| HTTP/HTTPS web application or API on the port | `web-app` or `api-testing` |
| Authentication, session, or directory-identity service | `identity-auth` |
| Cloud, container, or host deployment configuration | `misconfig` |
| Directory-service trust and permissions (AD/LDAP/Kerberos) | on-demand `skills/pentest/references/directory-services.md` |

## Playbook Routing

| Surface | Playbook |
|---|---|
| Full-scope service enumeration, banners, and version research | `playbooks/service-enumeration.md` |
| SMB, SSH, RDP, databases, mail, and other common protocols | `playbooks/common-network-protocols.md` |
| TLS/SSL service configuration and certificate posture | `playbooks/tls-services.md` |
| Unidentified, `tcpwrapped`, or low-confidence services | `playbooks/unknown-service.md` |

## Inventory Contract

Record every discovered service as one JSONL observation under
`$ENG_DIR/state/service-inventory.jsonl`, then let the coverage gate derive the
per-service obligations:

```json
{"type": "service_observation", "host": "10.10.10.10", "transport": "tcp", "port": 5432, "service": "postgresql", "product": "PostgreSQL", "version": "12.3", "confidence": 9, "tls": true, "source": "nmap -sV"}
```

- One record per `(host, transport, port)`; duplicates merge and dynamic/auxiliary
  listeners collapse per host while host-specific checks are retained.
- IPv6 hosts are canonicalized through `ipaddress` and bracket-wrapped; write the
  address, not a hand-built `host:port` string.
- Version research reasons about the **affected version range**, not a bare CVE
  keyword match (see `playbooks/service-enumeration.md`).

## Common Pitfalls

- Treating a service banner or product string as a confirmed vulnerability;
  identification is a candidate, not proof.
- Marking a port "done" after the scan instead of recording a disposition for
  each applicable check (identification, unauthenticated access, version
  research, protocol security, authentication).
- Assuming TCP when the service is also/only reachable over UDP.
- Skipping the authentication check silently instead of recording it as
  `blocked` when the Rules of Engagement forbid credential testing.

## Verification Checklist

- [ ] Engagement bootstrap and scope validation succeeded.
- [ ] Every in-scope host/service is recorded in `state/service-inventory.jsonl`.
- [ ] Each service has a disposition for identification, version research,
      protocol security, authentication, and (when TLS applies) TLS configuration.
- [ ] Application-layer flaws were delegated to the owning specialist.
