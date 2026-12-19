<p align="center">
  <img src="assets/logo.png" alt="Violin" width="256"/>
</p>

<h1 align="center">Violin ☤ — Supervised Agentic Hermes Pentest Profile</h1>

<p align="center">
  <a href="https://github.com/Strategic-Automation/violin/actions/workflows/ci.yml"><img src="https://github.com/Strategic-Automation/violin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/COMPATIBILITY.md"><img src="https://img.shields.io/badge/Compatibility-evidence-2ea44f?style=for-the-badge" alt="Compatibility and release evidence"></a>
  <a href="https://github.com/Strategic-Automation/violin/blob/master/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License: MIT"></a>
  <a href="https://hermes-agent.nousresearch.com/"><img src="https://img.shields.io/badge/Hermes-%3E%3D0.21.5-FFD700?style=for-the-badge" alt="Hermes >=0.21.5"></a>
  <a href="https://strategic-automation.github.io/violin/"><img src="https://img.shields.io/badge/Site-Landing%20page-FF3B4A?style=for-the-badge" alt="Landing page"></a>
</p>

<p align="center">
  <b>48 playbooks · 23 references · 13 templates · required execution guard · Hermes-native</b>
</p>

Violin is a **Hermes-native agentic pentest profile** for supervised, authorised
penetration tests — reconnaissance, safe exploit validation, and reporting. It
uses Hermes' built-in toolsets, eight routed skills, and the required
`violin_guard` plugin at the target-execution boundary. Violin adds no
profile-specific credentials and inherits the provider and tool backends already
configured in Hermes. The standalone CLI supports release checks, diagnostics,
and administrative recovery; target commands run through the plugin.

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#safety-model">Safety</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#development">Development</a>
</p>

## Quick start

### Install the profile

```bash
hermes profile install https://github.com/Strategic-Automation/violin
hermes -p violin plugins disable violin_guard
hermes -p violin plugins enable violin_guard --no-allow-tool-override
hermes -p violin tools enable violin_guard
hermes -p violin
```

Guard dependencies are declared in `plugins/violin_guard/plugin.yaml`. The
disable/enable cycle forces dependency admission even when the profile already
enables the plugin, but it drops `violin_guard` from `platform_toolsets.cli`, so
the trailing `tools enable violin_guard` restores the toolset and exposes the
`violin_*` tools. Verify registration after installation:

```bash
hermes -p violin plugins doctor ~/.hermes/profiles/violin/plugins/violin_guard --ci
hermes -p violin tools list
```

Restart Hermes after installation before starting an engagement. If a
multiplexed gateway is already running, restart it so its daemon reloads the
newly admitted dependencies:

```bash
hermes gateway restart
# or restart the service managing the gateway, e.g.:
systemctl --user restart hermes-gateway.service
```

Then start with an authorized target and let Violin collect the scope before any
target interaction:

```text
Run an authorized penetration test against example.com.
```

### Prerequisites

- [Hermes Agent](https://hermes-agent.nousresearch.com/) 0.21.5 or newer (the
  container pins `v1.0.7` on Python 3.14)
- Python 3.11–3.14 (default 3.11) and `uv` for local development
- Kali Linux or Parrot OS for the expected security-tool environment
- Written authorization and an approved scope

Violin does not select a model or provider — configure those in Hermes.

## Safety model

```mermaid
flowchart LR
    A[Written authorization] --> B[Approved scope]
    B --> C[Active phase task]
    C --> D[Skill and hypothesis gates]
    D --> E[Guarded execution]
    E --> F[Evidence receipt]
    F --> G[Batch review]
```

- No target interaction before scope approval and bootstrap validation.
- No raw shell execution for target commands; there are no per-tool execution
  adapters or binary allowlists.
- No destructive, disruptive, credential, persistence, stealth, or third-party
  action without explicit written authorization.
- Raw evidence stays under `$ENG_DIR/evidence/<phase>/`; secrets, dumps, and
  proof output stay out of `$ENG_DIR/state/`.
- Context compression resumes from engagement files in the current Hermes
  conversation.

The raw-terminal hook is a best-effort safety net, **not** network containment.
Use `terminal` only for host-local preparation and administration. The detailed
policy is
[`skills/pentest/references/standards.md`](skills/pentest/references/standards.md).

## Limitations

Violin is honest about what it does not give you:

- **The guard is not a sandbox.** Scope, phase, and policy gates reduce risk;
  they do not isolate the host or the network. Enforcement depends on the
  approved scope and the operator.
- **Authorization is the operator's responsibility.** Violin cannot verify that
  you may test a target.
- **By default it targets a Kali/Parrot host.** Windows support covers bootstrap,
  scope, and target resolution; skill delivery and target execution require
  Hermes.
- **Benchmarks are calibration, not proof of live capability.** The shipped
  scorer fixtures prove the scorer handles known-good and known-bad inputs; they
  do not establish live-agent recall, workflow completion, or report quality.
- **Model quality is inherited.** Violin does not choose or tune a model.

## Documentation

The authoritative sources for each surface:

- [Tool reference](docs/TOOL_REFERENCE.md) — every registered `violin_*` tool,
  generated from `plugins/violin_guard/plugin.yaml`.
- [Compatibility and release evidence](docs/COMPATIBILITY.md) — the versioned
  matrix of what has been verified for each release.
- [Benchmark methodology](docs/BENCHMARKS.md) — proof, reproducibility, and
  disclosure rules for a credible score.
- [Plugin catalog](docs/PLUGIN_CATALOG.md) — manifest and public-surface
  readiness for catalog submission.
- [Changelog](CHANGELOG.md) — released and unreleased changes.
- [Security policy](SECURITY.md) — private vulnerability reporting.
- [Contributing](CONTRIBUTING.md) — contribution rules and maintainer review.

The complete phase model is scoping → recon → vuln research → exploitation →
post-exploitation/privesc/flags → reporting → retrospective. Starting work in a
new phase requires a PTT task under that phase; existing tasks are not moved
between phase sections. The operating guide lives on the
[landing page](https://strategic-automation.github.io/violin/).

## Development

```bash
uv sync --dev
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run python scripts/violin_guard.py check-release
```

The release gate checks version surfaces, isolated plugin import, registered
tools, generated schemas, skill snapshots, documentation contracts, Ruff, and
the full test suite. `scripts/check_tool_inventory.py --check` verifies the tool
reference matches the manifest, and `scripts/test_categories.py` reports the
behavioural/release-contract split of the suite.

Platform smoke tests: `scripts/smoke-test.sh` (Linux and Kali/Parrot) and
`scripts/smoke-test.ps1` (Windows bootstrap, scope, and target resolution).

## Responsible use

Violin is for authorized security assessment. Operators are responsible for
scope, approvals, target ownership, data handling, and local law.

## Support

Violin is maintained by Strategic Automation Ltd. If it is useful to you or your
organisation, you can
[sponsor Violin on GitHub](https://github.com/sponsors/Strategic-Automation).
Sponsorship remains optional, grants no feature priority or influence over
security policy, and is described in the
[sponsorship policy](SPONSORSHIP.md).

## License

MIT — see [LICENSE](LICENSE).
