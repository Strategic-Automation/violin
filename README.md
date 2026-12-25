<p align="center">
  <img src="assets/logo.png" alt="Violin" width="220"/>
</p>

<h1 align="center">Violin</h1>

<p align="center">
  <a href="https://github.com/Strategic-Automation/violin/actions/workflows/ci.yml"><img src="https://github.com/Strategic-Automation/violin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/COMPATIBILITY.md"><img src="https://img.shields.io/badge/Compatibility-Matrix-1f6feb" alt="Compatibility matrix"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="License: MIT"></a>
  <a href="https://hermes-agent.nousresearch.com/"><img src="https://img.shields.io/badge/Hermes-%3E%3D0.21.5%20%7C%20v1.0.7-FFD700" alt="Hermes >=0.21.5 | v1.0.7"></a>
  <a href="https://strategic-automation.github.io/violin/"><img src="https://img.shields.io/badge/Docs-Site-FF3B4A" alt="Docs site"></a>
</p>

<p align="center">
  <b>48 playbooks · 24 references · 13 templates · required execution guard · Hermes-native</b>
</p>

Violin is a penetration-testing profile for [Hermes Agent](https://hermes-agent.nousresearch.com/). It routes target commands through `violin_guard` to check scope, phase, skill binding, history, and concurrency, and writes Ed25519-signed execution receipts. Violin stores no credentials of its own; providers and tool backends come from Hermes.

## Quick start

```bash
hermes profile install https://github.com/Strategic-Automation/violin
hermes -p violin plugins disable violin_guard
hermes -p violin plugins enable violin_guard --no-allow-tool-override
hermes -p violin tools enable violin_guard
hermes -p violin
```

The disable/enable step admits plugin dependencies into Hermes and clears `violin_guard` from `platform_toolsets.cli`; `tools enable violin_guard` puts the `violin_*` tools back into chat sessions. Check registration:

```bash
hermes -p violin plugins doctor ~/.hermes/profiles/violin/plugins/violin_guard --ci
hermes -p violin tools list
```

If a gateway is already running, restart it once (`hermes gateway restart` or `systemctl --user restart hermes-gateway.service`). Then start an engagement and approve the generated scope before target traffic runs:

```text
Run an authorized penetration test against example.com.
```

## Requirements

- Hermes Agent `>=0.21.5` (container build pins `v1.0.7` on Python 3.14)
- Python 3.11+ and `uv` for local development
- Kali Linux or Parrot OS for CLI security tools
- Written authorization and an approved engagement scope

## Limits

Use Violin only on systems you own or have written permission to test. Static command and URL inspection does not replace network egress controls or human review. Ed25519 receipts prove which bytes a command produced; they do not verify a finding's impact or sign-off. Browser scope checks inspect tool arguments before calls and quarantine out-of-scope outputs afterward, while renderer-level redirects require interception inside the browser engine. Hosted benchmark scores are diagnostic only; see [Benchmarks](docs/BENCHMARKS.md).

## Documentation

| Topic | Path |
|---|---|
| Tool reference (generated from `plugin.yaml`) | [docs/TOOL_REFERENCE.md](docs/TOOL_REFERENCE.md) |
| Compatibility and release evidence | [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) |
| Benchmarks and protocol limits | [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |
| Browser scope enforcement | [docs/BROWSER_SCOPE.md](docs/BROWSER_SCOPE.md) |
| Offline report export and verification | [docs/REPORT_EXPORT.md](docs/REPORT_EXPORT.md) |
| Plugin catalog readiness | [docs/PLUGIN_CATALOG.md](docs/PLUGIN_CATALOG.md) |
| Changes | [CHANGELOG.md](CHANGELOG.md) |
| Security reporting | [SECURITY.md](SECURITY.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Site and reviewer kit | [strategic-automation.github.io/violin](https://strategic-automation.github.io/violin/) |

## Development

```bash
uv sync --dev
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run python scripts/violin_guard.py check-release
```

Report vulnerabilities in Violin through [SECURITY.md](SECURITY.md), not public issues. Licensed under [MIT](LICENSE).
