<p align="center">
  <img src="assets/logo.png" alt="Violin" width="256"/>
</p>

<h1 align="center">Violin ☤ — Supervised Agentic Hermes Pentest Profile</h1>

<p align="center">
  <a href="https://github.com/Strategic-Automation/violin"><img src="https://img.shields.io/badge/Status-Release%20Ready-2ea44f?style=for-the-badge" alt="Release Ready"></a>
  <a href="https://github.com/Strategic-Automation/violin/blob/master/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License: MIT"></a>
  <a href="https://hermes-agent.nousresearch.com/"><img src="https://img.shields.io/badge/Hermes-%3E%3D0.21.5-FFD700?style=for-the-badge" alt="Hermes >=0.21.5"></a>
  <a href="https://www.kali.org/"><img src="https://img.shields.io/badge/Kali%20Linux-557C94?style=for-the-badge&logo=kali-linux&logoColor=white" alt="Kali Linux"></a>
  <a href="https://www.parrotsec.org/"><img src="https://img.shields.io/badge/Parrot%20OS-2E8B57?style=for-the-badge" alt="Parrot OS"></a>
  <a href="https://strategic-automation.github.io/violin/"><img src="https://img.shields.io/badge/Site-Landing%20page-FF3B4A?style=for-the-badge" alt="Landing page"></a>
  <a href="https://github.com/Strategic-Automation/violin/stargazers"><img src="https://img.shields.io/github/stars/Strategic-Automation/violin?style=for-the-badge&color=FFD166" alt="GitHub stars"></a>
</p>

<p align="center">
  <b>48 playbooks · 24 references · 13 templates · required execution guard · Hermes-native</b>
</p>

Violin is a **Hermes-native agentic pentest profile** for supervised, authorised penetration tests — from reconnaissance through safe exploit validation to reporting. It uses Hermes' built-in toolsets, eight routed skills, and the required `violin_guard` plugin at the target-execution boundary. The standalone CLI supports release checks, diagnostics, and administrative recovery; target commands run through the plugin. Violin adds no profile-specific credentials and inherits the provider and tool backends already configured in Hermes.

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#engagement-lifecycle">Workflow</a> ·
  <a href="#guard-tools">Guard tools</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="https://strategic-automation.github.io/violin/">Landing page</a> ·
  <a href="https://github.com/Strategic-Automation/violin/discussions">Discussions</a> ·
  <a href="#development">Development</a> ·
  <a href="#support-violin">Sponsor</a>
</p>

<p align="center">
  <strong>Following Violin?</strong>
  <a href="https://github.com/Strategic-Automation/violin/stargazers">Star the repository</a>
  to keep it easy to find and help other security engineers discover supervised agentic pentesting.
</p>

### Community discovery

Violin is listed in community-curated collections including
[awesome-ai-security](https://github.com/gmh5225/awesome-ai-security),
[awesome-hermes-skills](https://github.com/ZeroPointRepo/awesome-hermes-skills),
[awesome-hermes-agent](https://github.com/Anil-matcha/awesome-hermes-agent), and
[awesome-infosec](https://github.com/onlurking/awesome-infosec).

Third-party coverage:
[Starlog technical analysis](https://starlog.is/articles/cybersecurity/strategic-automation-violin) and
[“Violin: Supervised Agentic Penetration Testing Profile for Hermes Agent”](https://hamradio.my/violin-supervised-agentic-pentest-profile-hermes/).

For independent evaluation, use the
[reviewer kit](https://strategic-automation.github.io/violin/review.html), which
collects the benchmark path, known limits, review context, and a factual
comparison with autonomous pentest-agent designs.

---

<table>
<tr><td width="240"><strong>Guarded target execution</strong></td><td>Scope, phase, PTT, skill, hypothesis, history, and synchronization checks run before a target command starts.</td></tr>
<tr><td><strong>Persistent engagement state</strong></td><td>PTT tasks, hypotheses, command history, checkpoints, evidence, and reports survive context compression.</td></tr>
<tr><td><strong>Evidence-backed findings</strong></td><td>A typed submission binds each validated finding to authenticated execution receipts.</td></tr>
<tr><td><strong>Routed methodology</strong></td><td>A pentest orchestrator selects focused web, identity, API, business-logic, LLM-security, misconfiguration, and network-service playbooks.</td></tr>
<tr><td><strong>Bounded execution</strong></td><td>Single commands, command bursts, background processes, batch review, heartbeat checks, and cancellation share one state model.</td></tr>
<tr><td><strong>Verifiable releases</strong></td><td>Plugin registration, schemas, skill snapshots, documentation contracts, lint, formatting, and the full test suite are release-gated.</td></tr>
</table>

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
plugin name, directory, and enabled configuration all use `violin_guard`, so
Hermes can resolve its dependencies without a directory workaround. Installing
dependencies into the development `.venv` does not install them into Hermes.
The disable/enable cycle above forces dependency admission even when the profile
configuration already enables the plugin, but it also drops `violin_guard` from
`platform_toolsets.cli` — the trailing `tools enable violin_guard` restores the
toolset so chat sessions expose the `violin_*` tools. Verify registration after
installation:

```bash
hermes -p violin plugins doctor ~/.hermes/profiles/violin/plugins/violin_guard --ci
hermes -p violin tools list
```

Plugin Doctor should report 21 tools and 9 hooks, and `violin_guard` should appear
as an enabled toolset. Restart Hermes after installation before starting an
engagement. Reinstall the profile to migrate an older `violin-guard` installation.

If a multiplexed gateway is already running when the profile is installed, its
daemon process keeps the dependency environment it booted with and cannot see the
newly admitted `violin_guard` dependencies, logging
`Failed to load plugin 'violin_guard': No module named 'bashlex'` until it
restarts. Restart it once after installation so the daemon loads them:

```bash
hermes gateway restart
# or restart the service managing the gateway, e.g.:
systemctl --user restart hermes-gateway.service
```

Then start with an authorized target and let Violin collect the scope before
any target interaction:

```text
Run an authorized penetration test against example.com.
```

### Requirements

- [Hermes Agent](https://hermes-agent.nousresearch.com/) 0.21.5 or newer (container pins `v1.0.7` on Python 3.14)
- Python 3.11–3.14 (default 3.11) and `uv` for local development
- Kali Linux or Parrot OS for the expected security-tool environment
- Written authorization and an approved scope

Violin does not select a model or provider. Configure those in Hermes. For a
capable default, use **Qwen3.8 27B** locally or **DeepSeek V4 Flash** through a
hosted provider.

## Engagement lifecycle

```mermaid
flowchart LR
    S[Scope] --> R[Recon]
    R --> V[Vulnerability research]
    V --> E[Exploit validation]
    E --> P[Reporting]
    P --> X[Retrospective]

    G[Violin Guard] -. validates .-> R
    G -. validates .-> V
    G -. validates .-> E
```

1. Initialize the engagement and approve `scope/scope.yaml`.
2. Select one active PTT task and its routed skill with
   `violin_record_ptt`.
3. Run target commands with `violin_exec` or `violin_exec_burst`.
4. Update hypotheses as evidence changes their status.
5. Review each bounded command batch with `violin_review_batch`.
6. Submit validated findings and generate the final report.
7. Complete the retrospective.

The complete phase model is:

```text
SCOPING → RECON → VULN_RESEARCH → EXPLOITATION
         → POST_EXPLOITATION / PRIVESC / FLAGS
         → REPORTING → RETROSPECTIVE
```

Starting work in a new phase requires a PTT task under that phase. Existing
tasks are not moved between phase sections.

## Guard tools

The plugin registers 21 Hermes tools from one typed registry:

| Tool | Purpose |
|---|---|
| `violin_record_ptt` | Create, start, refresh, close, or cancel a PTT task |
| `violin_record_hypothesis` | Create or update a scoped hypothesis |
| `violin_record_board_log` | Record Observations, Research Log, and Decoy Trail entries |
| `violin_record_dispositions` | Record coverage and methodology dispositions |
| `violin_submit_finding` | Submit a validated finding bound to its signed execution receipts |
| `violin_exec` | Execute one guarded command |
| `violin_exec_burst` | Execute a bounded command file |
| `violin_exec_status` | Read background execution status |
| `violin_exec_cancel` | Cancel tracked background execution |
| `violin_review_batch` | Review a completed batch and settle state |
| `violin_rebind_pending_batch` | Rebind a pending batch after confirmation |
| `violin_heartbeat_done` | Clear a completed heartbeat review |
| `violin_target` | Resolve the approved assessment target |
| `violin_status` | Explain current tasks, skills, and blockers |
| `violin_record_checkpoint` | Persist a continuity checkpoint and phase summary |
| `violin_manage_deferred` | Track, reactivate, block, or resolve deferred tests |
| `violin_worker_spawn` | Spawn a guarded async worker |
| `violin_worker_status` | Inspect guarded async worker status |
| `violin_worker_steer` | Steer a running guarded async worker |
| `violin_worker_cancel` | Cancel a guarded async worker |
| `violin_worker_collect` | Collect a completed worker's result |

`violin_exec` is the generic target-command boundary. There are no
tool-specific execution adapters or binary allowlists. Installed
non-interactive tools may run only after the engagement gates pass.

The raw-terminal hook is a best-effort safety net, not network containment.
Use `terminal` only for host-local preparation and administration.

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
- No raw shell execution for target commands.
- No destructive, disruptive, credential, persistence, stealth, or
  third-party action without explicit written authorization.
- Raw evidence stays under `$ENG_DIR/evidence/<phase>/`.
- Secrets, dumps, and proof output stay out of `$ENG_DIR/state/`.
- Context compression resumes from engagement files in the current Hermes
  conversation.

The detailed policy is
[`skills/pentest/references/standards.md`](skills/pentest/references/standards.md).

## Engagement state

`init-engagement` creates the canonical working structure:

```text
$ENG_DIR/
├── scope/
│   └── scope.yaml
├── state/
│   ├── ptt.md
│   ├── history.md
│   └── checkpoint.json
├── hypotheses.md
├── evidence/
├── reporting/
└── retrospective/
```

### Upgrading from Violin 3.3

Violin 4.0 stores executor state in `state/runtime.json` and does not migrate
the 3.3 `sync.json`, `counts.json`, or `heartbeat.json` files. Start a new
engagement in a new directory; keep the 3.3 directory as a historical record.
Reusing its directory leaves the legacy state files in place, so Violin 4.0
will reject it.

### Skill delivery

Skills are loaded on demand. The first `violin_record_ptt` call for a routed
skill may return `skill_prepared` without changing the PTT. After Hermes
delivers the skill content, repeat the transition to bind the receipt and apply
the task change. `violin_status` reports the exact recovery action.

Marker files such as `.skill-loaded-*` do not prove skill delivery.

## Routed skills

| Skill | Coverage |
|---|---|
| `pentest` | Scope, lifecycle, recon, exploitation, reporting, closeout |
| `web-app` | Injection, SSRF, traversal, deserialization, client-side flaws |
| `identity-auth` | Authentication, authorization, IDOR, JWT, CSRF, cryptography |
| `api-testing` | REST, SOAP, GraphQL, WebSocket |
| `business-logic` | Workflow, pricing, coupon, quota, referral, race conditions |
| `llm-security` | Prompt injection, MCP, JSON-RPC |
| `misconfig` | Deployment, error handling, observability, obscurity |
| `network-services` | TCP/UDP service enumeration, versions, TLS/protocol configuration, unknown services |

Additional OAuth/OIDC, SAML, file-processing, WebSocket, cache/proxy, and
configuration review playbooks are loaded only when their corresponding
authorized surface is discovered. Framework, directory-service, and Firebase
references are similarly on-demand; they do not add runtime tools or scope.

The orchestrator loads only the phase material and specialist playbook needed
for the current task.

## Administrative CLI

The CLI does not replace guarded target execution.

```bash
python scripts/violin_guard.py --help
python scripts/violin_guard.py init-engagement engagements/example --host example.com
python scripts/violin_guard.py check-bootstrap --eng-dir engagements/example
python scripts/violin_guard.py status --eng-dir engagements/example
python scripts/violin_guard.py generate-closeout --eng-dir engagements/example
python scripts/violin_guard.py check-release
```

`check-command` exposes admission checks for diagnostics and does not execute
the supplied command.

## Architecture

```text
plugins/violin_guard/
├── core/
│   ├── commands/   shell parsing, targets, HTTP proof
│   ├── engagement/ state, PTT, phases, hypotheses, bootstrap
│   ├── evidence/   findings, history, receipts, redaction
│   └── skills/     skill policy and receipts
├── gates/          command, scope, hypothesis, terminal policies
├── engine/         execution, runtime backend, code audit, release checks
├── handlers/       public Hermes tool handlers
├── hooks.py        Hermes lifecycle hooks
└── registry.py     registered tool definitions

skills/             orchestrator, routed skills, playbooks, references
benchmark/          runner, scorer, proof checks, calibration fixtures
scripts/            administrative CLI and platform smoke tests
tests/              runtime, integration, documentation, release tests
```

## Benchmarks

The repository includes the Escape Duck Store definition plus known-good and
known-bad scorer fixtures. Calibration proves that the scorer handles those
fixtures; it does not establish live-agent recall, workflow completion, or
report quality.

```bash
uv run python -m benchmark.score --calibrate known-good
uv run python -m benchmark.score --calibrate known-bad
uv run python -m benchmark.run \
  --target http://localhost:<published-port> \
  --provider <provider> \
  --api-base <openai-compatible-base-url> \
  --model <model-id> \
  --target-isolation-id escape-duck-store-2026-04:<image-digest-or-reset-id>
```

Read the [benchmark methodology](docs/BENCHMARKS.md) before publishing a score.
It defines the proof, reproducibility, private evaluation, and disclosure
requirements for a credible result.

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
the full test suite.

Platform smoke tests:

- `scripts/smoke-test.sh` — Linux and Kali/Parrot release smoke
- `scripts/smoke-test.ps1` — Windows bootstrap, scope, and target-resolution
  smoke; skill delivery and target execution require Hermes

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules and
[SECURITY.md](SECURITY.md) for private vulnerability reporting.

## Responsible use

Violin is for authorized security assessment. Operators are responsible for
scope, approvals, target ownership, data handling, and local law.

## Support Violin

Violin is an open-source project maintained by Strategic Automation Ltd.
If Violin is useful to you or your organisation, you can
[sponsor Violin on GitHub](https://github.com/sponsors/Strategic-Automation).

Sponsorship helps sustain maintenance, testing, documentation, compatibility
work, issue triage, and dependable releases. Monthly, custom-amount, and
one-time support are described in the
[sponsorship policy and FAQ](SPONSORSHIP.md), the public source of truth for
sponsorship and opt-in recognition.

Violin remains available under the [MIT licence](LICENSE). Sponsorship does
not include guaranteed support, feature priority, or influence over security
policy. Sponsors may remain private.

## License

MIT — see [LICENSE](LICENSE).
