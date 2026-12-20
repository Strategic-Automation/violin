<p align="center">
  <img src="assets/logo.png" alt="Violin" width="256"/>
</p>

<h1 align="center">Violin — Supervised Agentic Hermes Pentest Profile</h1>

<p align="center">
  <a href="https://github.com/Strategic-Automation/violin/actions/workflows/ci.yml"><img src="https://github.com/Strategic-Automation/violin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/COMPATIBILITY.md"><img src="https://img.shields.io/badge/Compatibility-Matrix-1f6feb" alt="Compatibility matrix"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="License: MIT"></a>
  <a href="https://hermes-agent.nousresearch.com/"><img src="https://img.shields.io/badge/Hermes-%3E%3D0.21.5-FFD700" alt="Hermes >=0.21.5"></a>
  <a href="https://strategic-automation.github.io/violin/"><img src="https://img.shields.io/badge/Site-Landing%20page-FF3B4A" alt="Landing page"></a>
</p>

<p align="center">
  <b>48 playbooks · 24 references · 13 templates · required execution guard · Hermes-native</b>
</p>

Violin is a Hermes-native penetration-testing profile for **supervised,
authorised** assessments — from scoping and reconnaissance through safe exploit
validation and receipt-backed reporting. Target commands pass through the
`violin_guard` plugin boundary instead of raw shell execution. Violin stores no
credentials of its own and inherits provider and tool backends from Hermes.

## Quick start

```bash
hermes profile install https://github.com/Strategic-Automation/violin
hermes -p violin plugins disable violin_guard
hermes -p violin plugins enable violin_guard --no-allow-tool-override
hermes -p violin tools enable violin_guard
hermes -p violin
```

The disable/enable cycle forces dependency admission into the Hermes runtime
environment and drops `violin_guard` from `platform_toolsets.cli`; the trailing
`hermes -p violin tools enable violin_guard` restores it so chat sessions expose
the `violin_*` tools. Verify registration after install:

```bash
hermes -p violin plugins doctor ~/.hermes/profiles/violin/plugins/violin_guard --ci
hermes -p violin tools list
```

If a multiplexed gateway is already running when you install, restart it once so
it reloads newly admitted plugin dependencies:

```bash
hermes gateway restart
# or: systemctl --user restart hermes-gateway.service
```

Start an engagement with an authorised target and approve the generated scope
before any target-touching command runs:

```text
Run an authorized penetration test against example.com.
```

### Requirements

- [Hermes Agent](https://hermes-agent.nousresearch.com/) `>=0.21.5` (container
  build targets `v1.0.7` on Python 3.14)
- Python 3.11+ and `uv` for local development
- Kali Linux or Parrot OS for the expected CLI security tooling
- Written authorisation and an approved engagement scope

## Safety model and limitations

- **Authorised use only:** Never point Violin at targets without explicit
  written permission. Confirm scope, exclusions, and rate limits before running
  target commands.
- **No silent guarantees:** The execution guard enforces scope, phase, skill
  binding, history, signed receipts, and concurrency limits, but static URL and
  command inspection cannot replace network-level isolation (egress firewall or
  sandbox) or human review of findings.
- **Receipt authenticity ≠ claim validity:** Ed25519 receipts prove what bytes
  a recorded command produced; they do not independently prove that a finding's
  interpretation or human review is complete.
- **Browser scope:** Pre-call checks inspect supplied arguments and post-result
  checks quarantine out-of-scope outputs; renderer-level redirects require route
  interception in the browser engine itself.
- **Benchmark scope:** Hosted-target evaluations are diagnostic only and cannot
  satisfy target-isolation protocol gates. See [Benchmarks](docs/BENCHMARKS.md).

## Documentation

| Topic | Location |
|---|---|
| Guard tool reference (generated from `plugin.yaml`) | [docs/TOOL_REFERENCE.md](docs/TOOL_REFERENCE.md) |
| Versioned compatibility & release evidence matrix | [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) |
| Benchmarks and protocol limits | [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |
| Plugin catalog readiness | [docs/PLUGIN_CATALOG.md](docs/PLUGIN_CATALOG.md) |
| Release history | [CHANGELOG.md](CHANGELOG.md) |
| Security reporting | [SECURITY.md](SECURITY.md) |
| Contributing and review policy | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Landing page & reviewer kit | [strategic-automation.github.io/violin](https://strategic-automation.github.io/violin/) |

## Development

```bash
uv sync --dev
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run python scripts/violin_guard.py check-release
```

## Responsible use & license

Use Violin strictly on systems you own or have explicit written authorisation to
assess. Report vulnerabilities in Violin itself through
[SECURITY.md](SECURITY.md), not public issues. Released under the
[MIT License](LICENSE).
