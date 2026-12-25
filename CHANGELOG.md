# Changelog

## 4.3.0

### Added

- Key engagement association on the conversation ID so concurrent or switched conversations resolve to the right engagement state (`#405`).
- Deepen the `deep` assessment-depth profile with generic `depth:input:parameter-injection-matrix`, `depth:logic:business-rule-abuse`, and `depth:client:stored-sink-verification` obligations (with matching rules-of-engagement forbidden-action mappings), and add `--assessment-depth` to the benchmark harness (`#390`).
- Record run token usage in the benchmark runner and report `tokens_per_confirmed_finding` per finding (`#389`).
- Add guarded async worker tools (`violin_worker_spawn`, `violin_worker_status`, `violin_worker_steer`, `violin_worker_cancel`, `violin_worker_collect`), parent/child session lineage tracking via subagent hooks, lane-partitioned runtime sync state and PTT tasks, per-session skill delivery contexts in `skills.json`, and orchestrator-file write protection for delegated children.
- Add background and bounded-parallel `violin_exec_burst` execution and engagement-wide target concurrency limits.
- Add a generic OWASP attack-class depth checklist to `VULN_RESEARCH`, deterministic finding fingerprinting, release packaging (`scripts/package_release.py`), offline report-package export (`scripts/export_report_package.py`) with a read-only report viewer, versioned compatibility matrix (`docs/COMPATIBILITY.md`), and standardized tool-inventory checks (`scripts/check_tool_inventory.py`).

### Security

- Enforce turn binding and fail-closed scope/quarantine checks across all built-in, MCP-namespaced (`mcp__*__browser_*`), and unlisted `browser_*` tools plus Hermes `desktop_preview`, `drive_preview`, and `computer_use`; inspect `code`, `script`, `js`, `expression`, and `function` payloads across all browser/preview tools; quarantine out-of-scope URLs nested inside Hermes `v1.0.7` `browser_exec` (`output`), `browser_cdp` (`result`), and MCP `list`/JSON-array payloads (failing closed on excessive nesting); ignore caller-supplied `args.session_id` when hook `session_id` is absent; and fail closed on malformed URLs across all browser scope helpers.
- Harden secret redaction for underscore-prefixed credential keys (`client_secret`, `db_password`, `session_token`, `aws_secret_access_key`), short/quoted/colon-containing `Bearer` tokens, `Authorization: token`, URL credentials, `x-api-key`, `sk-ant-`, `github_pat_`, and AWS `AKIA`/`ASIA` keys.
- Harden raw `terminal` policy against obfuscated IPv4s (including scheme-less `/path` forms), dynamic `$VAR`/backtick expansion in network commands even alongside known-source URLs, `python* -c` subprocess/exec wrappers, and Python heredocs invoking network or subprocess primitives.

### Fixed

- Remove `platforms: [linux]` from all eight bundled skills so discovery works across supported hosts, tighten `pentest` and `misconfig` descriptions within `skills.index_desc_limit` (`#393`), and require the `violin_guard` toolset in bundled skill front matter.
- Block malformed `write_file` calls and undecodable task-tree overwrites in `state_write_guard`, and recognize state file aliases via `os.path.normcase` and path resolution (including symlinks).
- Tighten `docs/BENCHMARKS.md` comparison protocol and token-cost reporting guidance.
- Keep `plugins/violin_guard/plugin.yaml` dependency pins synchronized with `pyproject.toml`.
- Align Violin with Hermes Agent `v1.0.7` (`364f6582025d`, Python `3.14`): sync Hermes in `Dockerfile` via `uv sync --frozen --no-dev --extra ddgs --python 3.14` and constrain Violin's plugin deps against Hermes's frozen pins, widen `requires-python` to `>=3.11,<3.15` (and add Python `3.14` to CI), replace retired `web_search.provider: duckduckgo` with `web.search_backend: ddgs`, keep `violin_guard` tools eager (`tools.tool_search.enabled: "off"`), fix `authorization:` redaction across newlines, provision transient profile provider config on oneshot runs, drop `/goal` prefix from benchmark runner invocations, and disable the 17 new non-pentest bundled skills in `config.yaml`.
- Return deliberate handler `ValueError` policy refusals as structured `{"status": "refused"}` JSON instead of failed-tool exceptions, export `additionalProperties: true` on object tool schemas so unknown keys receive actionable validation errors, and resolve blind-close / hypothesis-binding / evidence-derivation tool-UX issues.
- Fix benchmark evaluator gaps across burst status parsing, runtime-assembled and file-sourced `alg=none` JWT provenance, `SQL_ERROR_DISCLOSURE` / `FILTER_RESULT_BYPASS` SQLi proofs, `totp-bypass` replay, negative `shipping_cost`, authenticated IDOR vs unauthenticated testimonial modification, and extend the known-good calibration fixture to 25 cases.

### Changed

- Declare Hermes `0.21.5`–`1.0.7`-compatible specifier ranges (`cryptography>=50.0.0,<52`, `filelock>=4.3.0,<5`, `pyyaml>=6.0,<7`, `markdown-it-py>=3.0,<5`) in `pyproject.toml` and `plugins/violin_guard/plugin.yaml` (preserving `CVE-2026-69247` and POSIX lock-race fix floors) and refresh `uv.lock` for `>=3.11,<3.15` (`cryptography` `51.0.1`, `filelock` `4.6.2`, `pyyaml` `6.0.5`, `markdown-it-py` `4.4.0`, dev `ruff` `0.17.8`).
- Trim and humanize `README.md`, documentation pages, and landing page typography; regenerate `docs/TOOL_REFERENCE.md` for the 21 registered tools; and enforce standardized branch naming in `pr-verify.yml`.

## 4.2.0

### Added

- Add cohesive engagement record tools and batch workflows: batch hypothesis creation and updates in `violin_record_hypothesis` (`#239`), `violin_record_board_log` for structured `Observations`, `Decoy Trail`, and `Research Log` entries (`#243`), `violin_record_dispositions` for batch coverage and WSTG methodology dispositions (`#241`), `violin_record_checkpoint` for continuity snapshots (`#242`), and standardized engagement-record contract alignment with an overhead benchmark (`#240`).
- Add structured on-demand tool selection via `tool-registry.yaml`, `violin_guard.py select-tool`, and `violin_status` (`#150`), and deterministic streaming/XML/JSONL scanner output reducers via `violin_guard.py reduce-evidence` (`#154`).
- Add first-class deferred testing (`violin_manage_deferred`) with explicit reactivation conditions (`#153`), Quick/Standard/Deep assessment-depth coverage profiles (`#149`), explicit scenario handoffs with parent/child PTT return paths (`#152`), negative-result confidence gates for coverage and batch review (`#148`), deduplicated specialist-skill pivot advisories and WinRM channel documentation (`#16`), and scope-supplied credential, reward-routing, and stored-XSS sink obligations (`#368`).
- Add runtime preflight and callback diagnostics: route-aware callback diagnostics in `violin_target` and `violin_status` (`#10`), bounded read-only environment/tooling preflight diagnostics in `violin_status` (`#15`), and bounded background process startup readiness and bind-failure diagnostics (`#14`).
- Add a reproducible end-to-end local demo (`scripts/run_demo.py`), browser-playable asciinema cast and web player (`docs/demo.html`, `docs/assets/demo.cast`), sanitized closeout report (`docs/demo-report.md`), and provenance manifest (`docs/demo-manifest.json`, `#155`).

### Security

- Quarantine out-of-scope browser tool results via the `transform_tool_result` hook, align browser scope and vault arguments with current Hermes browser tools, and block unguarded `patch` edits (including Hermes V4A `Move File` and spaceless headers) to `hypotheses.md` and `state/ptt.md` (`#374`, `#375`, `#376`).

### Fixed

- Report unproduced declared `evidence_outputs` files per batch in execution diagnostics (`#268`).
- Consolidate runtime profile instructions into `SOUL.md`, split dev pytest configuration into `pytest.ini`, and enforce `plugin.yaml` dependency floors (including `duckduckgo-search>=6.0.0`) in `Dockerfile` (`#372`, `#379`).
- Fix `warn` helper definition in `scripts/smoke-test.sh`, issue-hygiene regex escaping and conventional prefix detection in CI, and inventory counts, sitemap, and security scope documentation parity (`#369`, `#370`, `#371`).
- Name every missing coverage key in the `VULN_RESEARCH` close error instead of a three-entry sample, so the required `state/coverage-matrix.yaml` keys can be satisfied in one pass rather than by guessing one failed close at a time (`#383`), and accept the `phase` argument on `violin_review_batch` for parity with the execution tools instead of failing it as `extra_forbidden` (`#384`).
- Accept the `<!DOCTYPE nmaprun>` declaration that Nmap writes into its own `-oX` output, so `reduce_output=True` can reduce real Nmap XML instead of failing every scan; the `<!ENTITY>`, external-identifier, and internal-subset vectors stay refused (`#385`).
- Reword the negative-confidence diagnostic so a mixed batch that produced positive findings is disposed `positive` or `inconclusive` with the negative sub-result recorded, instead of pushing the operator to restate the batch outcome to clear the warning (`#386`).

### Changed

- Migrate `plugins/violin_guard/plugin.yaml` to Hermes Manifest v2 (`manifest_version: 2`, `provides_hooks`), remove private core deadline imports in favor of `HERMES_CONCURRENT_TOOL_TIMEOUT_S`, and add `docs/PLUGIN_CATALOG.md` readiness notes and catalog template (`#377`, `#365`).
- Tighten `config.yaml` defaults for prompt caching, nudges, approval, and privacy platform comments (`#381`).

## 4.1.0

### Added

- Add a routed `network-services` specialist skill and deterministic per-service coverage obligations (TCP/UDP, IPv6, deduplication, unknown-service fallback, auth gating) so service enumeration produces dispositioned route obligations.
- Add an independent Photoview 2.4.0 comparison benchmark workflow so Violin's result can be reproduced against a second target family instead of a single target.
- Add `docs/llms.txt`, a single index for agentic crawlers, stating what the guard enforces and what it deliberately does not.

### Security

- Enforce browser scope fail-closed before and after every browser call: redirects, subresources, form submissions, JavaScript navigation, history changes, and WebSockets that leave the engagement scope are denied and reported.
- Provision a private mode-0600 Ed25519 receipt signing key for native Hermes profiles, require Ed25519 when a key is loaded, fail fast on malformed keys, and surface per-file stale evidence in `violin_submit_finding` and `generate-closeout`.
- Enforce stored-finding provenance caps (`receipt_paths` <= 8, `evidence_paths` <= 16) for new and updated records while keeping legacy pre-cap records readable for reporting, and pin uncited-receipt rejection.
- Add an AST remote-shell deny check that blocks denied remote execution shapes without blocking tool discovery.

### Fixed

- Stop treating URL path segments as foreign engagement directories, so cross-engagement detection only fires on real engagement paths.
- Align the two skill-binding session checks and stop trusting caller-supplied `session_id`.
- Align required engagement state with initialization and diagnose non-canonical hypotheses so a hand-written `hypotheses.md` parses to records instead of reporting "no hypothesis".
- Admit short-lived local lookups whose arguments contain `server` or `watch` without relaxing the long-running-service policy.
- Clarify short credential masking in native tool display and distinguish secret masking from report changes.
- Keep the live benchmark runtime container attached to the target network and document local lookups and display masking.
- Sanitize inherited foreign `PYTHONPATH` in the Violin CLI and re-enable the `violin_guard` CLI toolset after plugin dependency admission.
- Replace the unsupported `display.tool_progress` value with a supported mode.
- Replace `term.isupper()` benchmark sentinel routing with an explicit registry so uppercase literals match case-insensitively, and preserve stdout consumers in `http_proof` with nested-span safety.
- Score the coverage dimension against the same obligation set the close gate enforces, so discovered per-service obligations no longer count as unrecognised matrix keys.
- Raise the `filelock` floor past the open security advisories.

### Changed

- Remove the phantom `tirith` dependency, redundant `guard-check`/`lint` workflows, and dead runtime code, and regenerate `uv.lock`.
- Remove orphaned skill files, align skill routing with canonical `vuln_class` routes, and deduplicate repeated rate-limit and PTAI rules.
- Restore area labelling for same-repository pull requests and automatic issue closure from trusted `dev` pushes.
- Resolve Vite build dependency advisories in the documentation site and align navigation, sitemap, and styling across pages.
- Launch the Violin sponsorship programme with a dedicated sponsor page and README entry.

## 4.0.1

### Added

- Add 9 specialist playbooks and supporting references across existing skills: OAuth/OIDC, SAML, shell-free argument injection, upload processing and retrieval authorization, WebSocket security, bounded HTTP cache/forwarding-header trust, AWS IAM and storage policy review, Kubernetes workload/policy review, and LLM retrieval isolation and tool authority.
- Add on-demand references for version-aware Next.js and Django trust boundaries, CI workflow and runner trust, directory services, Firebase managed-backend authorization, and verified upstream provenance (`source-provenance.md` with WSTG v4.2 and ASVS v5.0.0 mappings).
- Synchronize README inventory badges, landing/coverage site pages, and CI inventory assertions for the 44-playbook catalog.

### Fixed

- Distinguish status-only HTTP proof output from missing-header output in finding warnings and clarify shell HTTP client normalization versus arbitrary script probes.
- Clarify PTT lifecycle contracts in schemas, error diagnostics, and docs: `[~]` start vs `[!]` review/close statuses, close-only-active rules, required `skill`/`technique` fields, and `hypothesis_id` binding across research task start, update, and close transitions.
- Name missing hypothesis `phase` and `target` bindings in command denials and schemas, clarify `violin_status(eng_dir=...)` invocation, and document process isolation and per-command receipt pairing for burst execution.
- Clarify audited execution header causes, required methodology-gate categories, negative-result/applicability closeout semantics, and clean zero-finding closeout steps.
- Replace unsafe or inconclusive SQL injection, GraphQL, race-condition, and reconnaissance recipes with bounded, non-destructive paired controls, authoritative state checks, and terminal-policy-aligned public research fallbacks.
- Share dependency-exit diagnostics helper and expand CLI surface test coverage.

## 4.0.0

### Breaking changes

- Require Hermes 0.21.5 or later. The container pins Hermes v2026.9.24 to commit f97608f178d1ffeca59860195ab7da295f7c8e5f and runs it in a supported Python 3.13 environment.
- Version engagement runtime state and bind loaded skills to their delivered content. Start a new engagement when moving from Violin 3.3; existing engagement state is not migrated.

### Fixed

- Distinguish receipt authenticity from demonstrated vulnerability proof and require claim-to-evidence review before reporting.

- Burst responses report pending workflow review from persisted batch state and identify the batch required by PTT updates.
- Target commands now reject paths into another engagement through the normal single-command and burst guard.
- PTT task updates no longer advertise ignored review fields; record execution outcomes with `violin_review_batch`. The ignored `research_attempted` batch-review input is removed, while hypothesis research recording remains available.
- Execution accounting tests and smoke checks use the same retry-safe state transition as the runtime; obsolete state helpers are removed.
- Preserve canonical hypothesis and PTT sections during Markdown updates, normalize hypothesis arguments and vulnerability classes, and explain valid skill choices.
- Finalize execution receipts safely on retries, keep captured HTTP response bodies intact, and apply a consistent secret-redaction contract.
- Clarify closeout sequencing, local administrative command admission, and coverage/methodology disposition rules.
- Reorganize guard code by commands, engagement state, evidence, and skills; avoid repeating heavy release checks after CI runs them separately.
- Authenticate saved finding proof with explicitly cited receipts, scope each command receipt to its own outputs, and preserve authentication for identical-byte rewrites.
- Keep burst review and bootstrap state updates atomic, explain denied burst slot accounting, and allow an exact repeat after a failed execution.
- Provision research and discovery tools in the container, resolve the Kali httpx command correctly, and avoid requiring the optional SecLists archive.
- Bound coverage-close diagnostics while retaining actionable status, evidence, and key guidance.
- Explain semantic no-progress warnings and distinguish advisory pivots from active-lock recovery.
- Bound foreground execution to Hermes deadlines and report commands skipped after a burst stops.
- Reject malformed task and hypothesis bindings before mutation, preserve inline hypothesis placeholders, and reset no-progress streaks after productive reviews.
- Keep proof preflight consistent with execution normalization and explain coverage and scope-denial remedies.

- Initialize the documented reconnaissance technology evidence directory before benchmark execution.

### Changed

- Open saved evidence before batch review and claim promotion, including relevant sections omitted from a truncated view.

- Pin benchmark source and runtime metadata, pass provider selection explicitly to Hermes, and keep the persisted Hermes model/provider defaults intact.
- Require at least 15 of 20 confirmed findings together with complete coverage, methodology, and a comparable benchmark protocol.
- Defer container browser provisioning until redirect and subresource scope enforcement is available.
- Remove obsolete accounting paths and split runtime, skill-receipt, and test modules into cohesive units.
- Run benchmark validation and calibration in Docker, keep the evaluator outside the agent image, and publish sanitized aggregate summaries.
- Support Violin 4.x; end maintenance of the 3.x release line.

## 3.3.4

### Fixed

- Reporting close: a command whose receipt authenticates the submitted findings satisfies the close even when it ran under `VULN_RESEARCH`, and the refusal names the exact command that would satisfy it.
- Evidence identity: a saved evidence file cited by more than one receipt stays verifiable while it holds a version that some signed receipt recorded, and a genuine authentication failure names both conflicting citations with a remedy. Submission and the close now share one rule instead of two independent checks.
- Hypothesis-to-finding check requires overlap with a finding's authenticated proof rather than a strict subset, so a hypothesis that records everything it investigated no longer blocks its own close.
- Report rendering lists declared evidence paths alongside receipt-authenticated proof, so the reported evidence matches what the finding declared.
- Hypothesis board: rewrites are confined to the records they own, so an update can no longer duplicate records or drop the template's field-format comment, and the integrity retry says which record and phase failed.
- Phase gate: a hypothesis recorded without an explicit phase is evaluated against the phase in effect on every path, rather than only when it is explicitly linked to a task.
- Task preconditions: the active-task requirement applies to target-touching execution only, so host-local analysis and verification still run after the last task closes, and the refusal names the remedy.
- Host-local guards: DOM-API-shaped text in a locally executed script is no longer read as a target literal, the heuristic that blocked local scripts for containing words such as `probe` is gone, and the guard's own read-only diagnostics are reachable from the raw terminal.
- Coverage: scoping bootstrap pre-keys the coverage matrix from the engagement's declared obligations, and the close gate and that seeding share one key validator, so a close no longer demands obligation keys the agent had to invent.
- Bursts: a malformed command list is rejected before admission and leaves no receipt behind.
- Guard friction rows are written to their own file, so a guard block can no longer invalidate a queued edit to the agent-maintained feedback table.
- The semantic anti-stuck lock keys on evidence novelty rather than the presence of cited evidence, so reviews that produce fresh findings no longer hold a lock.
- Findings: resubmitting the same vulnerability updates one record, folding in the union of receipts and evidence paths, and the read path applies the same identity rule.
- Tool arguments: the record tools accept a numeric confidence or port and normalise variant vulnerability-class spellings, and an unknown class is rejected with the accepted values listed.
- Messages and contracts: a proof without literal HTTP response bytes states that the finding still counts and how to remedy it; an execution record keeps the command the caller requested and notes an injected status-capture flag; the exec-burst description documents the session-binding rule and where the id is read; the skill-bind payload states when a repeat call is required.
- The tool registry serialises its argument-error payload instead of raising when a validator reports a value error.

## 3.3.3

### Added

- Close issues automatically when a pull request that claims them merges into `dev`: the merge-time workflow comments with the merge commit and closes each claimed issue as completed, and refuses to act on unmerged pull requests.
- `check-release` gate for release pull requests, so every issue claimed by the pull requests in a release is either already closed or listed with a closing keyword before the release merges.
- Structured GitHub issue templates (bug report, feature request, task) with documented title and body standards, plus validation tests for them.

### Changed

- Consolidate guard result handling, the standalone CLI virtualenv bootstrap, and review helpers to remove duplicated code paths.
- Narrow the guard's bash parse fallback instead of treating every unparsed command as unsafe.
- Handle automated dependency pull requests in CI, and bump `filelock`.
- Documentation: reviewer kit for independent evaluation, strengthened discovery and conversion positioning, and manual dispatch for the post-release `dev` sync.

## 3.3.2

### Changed

- Upgrade `actions/setup-python` to `@v7` across all workflows, completing repo-wide action v7 modernization.
- Upgrade `softprops/action-gh-release` to `@v3` in release workflow.
- Update Dependabot configuration to bundle major version updates alongside minor/patch into weekly groups to eliminate unbundled PR noise.

## 3.3.1

### Changed

- Upgrade GitHub Actions workflows to v7 (`actions/checkout@v7`, `actions/setup-node@v7`, `actions/labeler@v7`, `actions/upload-artifact@v7`, and `astral-sh/setup-uv@v7`).
- Upgrade dependencies including `psutil` (7.2.2) and dev dependencies including `ruff` (0.16.7).
- Migrate `Phase` enumeration in `plugins/violin_guard/core/engagement/phases.py` to native Python 3.11 `StrEnum`.
- Configure Dependabot to target `dev` branch for all future dependency and action updates.

## 3.3.0

### Added

- Practitioner landing page covering how the guard works, an engagement walkthrough, an approach
  comparison, coverage, honest limits, and the questions testers ask; built with Vite and verified by a
  website workflow.
- Operator articles under `docs/articles/` on guardrails for agentic pentesting, coverage discipline for
  agent-assisted work, and how to evaluate an agentic pentest tool.
- GitHub Discussions as the community surface, GitHub Sponsors, and a repository social preview card.
- Benchmark aggregation that reports per-run distributions and pass@k across repeated runs.
- Structured HTTP observation parsing, so a saved batch probe supplies method, url, and status without
  prose inference.
- CI automation for pull request titles and descriptions, path-based area labels, weekly grouped
  Dependabot updates, and fast-forwarding `dev` after a release.

### Changed

- Saved evidence files must be declared through `violin_exec` and authenticated by the cited signed
  receipts before findings or benchmark scoring accept them; HTTP probes are rewritten safely before
  execution (curl gains `-i`, wget `-S`) so evidence always carries a literal status line.
- Benchmark runner children start with an isolated environment, so unrelated API keys and secrets are
  never inherited, and zero-finding runs are aggregated instead of rejected.
- Execute-code results are stored as a bounded, redacted representation; results that cannot be parsed
  are recorded as completed-with-error rather than dropped.
- Recency hints are suppressed during burst execution and active bounded batches, advisory hints no
  longer require `HERMES_YOLO_MODE`, and operational checks can bind an optional hypothesis during
  exploitation.
- CLI closeout generation discovers the project virtual environment dynamically, and missing CLI
  dependencies are reported with recovery commands.
- CI tests the supported Python 3.11 on Linux and Windows only.
- The container image installs Hermes into an isolated uv-managed Python 3.13 environment and copies a
  runtime whitelist instead of the whole checkout; `docs/` and `.github/` are no longer
  distribution-owned paths.

### Fixed

- Restore negative benchmark calibration and preserve per-command HTTP methods in compound probes.
- Keep host evaluator files out of every agent image layer; the golden fixture remains public
  for reproducibility and is not a secret holdout set.
- Require validated hypotheses to have findings with authenticated runtime evidence before reporting closes.
- Accept authenticated completed-with-error receipts for review without treating an execution error as proof.
- Include structured advisory hints, shared secret redaction, and guard improvements from PR #102.
- Hostname scope diagnostics state which setting to correct instead of restating the symptom.
- The landing page renders all 35 playbooks on load, its category and search filters work, and the guard
  simulator quotes the receipt fields and status vocabulary the guard actually seals.
- README registered-tool list includes `violin_submit_finding` and states the correct count of twelve.
- Corrected the README playbook, reference, and template counts to match the repository contents.
- Response header values in saved evidence (`Content-Length: 200`, `Retry-After: 429`) are no longer read
  as observed HTTP statuses.

### Removed

- The unused benchmark judge and indexer helpers, and the standalone `finding-FIND-NNN.md` template
  superseded by the findings store.

## 3.2.1

### Fixed

- Prevented phase validation failures from mutating PTT state.
- Made targeted hypothesis validation fail closed when scope is missing or malformed.
- Repaired Windows smoke coverage for bootstrap, scope, and target resolution.

### Changed

- Removed stale facades, dead helpers, unused telemetry, and the obsolete `search-exploit` CLI path.
- Removed the profile-level model and provider selection; Hermes now uses the operator's configuration.
- Simplified guard imports and internal call paths without changing the registered Hermes tool surface.
- Reworked the README and operator documentation around the current runtime, release gates, and benchmark limits.

## 3.2.0

### Maintenance

- Removed stale package facades, dead helper paths, and local skill-usage telemetry.
- Aligned operator documentation with the registered tools, package layout, PTT phase behavior, and benchmark verification limits.

### Core Architecture & Tool Consolidation
- **11 Core Tools**: Consolidated registered tool surface (17 -> 11 tools) by pruning 6 thin-proxy wrappers (`violin_httpx`, `violin_nuclei`, `violin_ffuf`, `violin_listener`, `violin_search_exploit`, `violin_check_command`) in favor of direct, unified `violin_exec`.
- **Subpackage Architecture**: Modularized `plugins/violin_guard` into direct subpackages (`core`, `gates`, `engine`, `handlers`) with explicit `__all__` exports and clean dependency isolation.

### Skills & Methodology Framework
- **7 Domain Skills**: Reorganized and routed pentest methodology across 7 distinct skill packages (`pentest`, `web-app`, `identity-auth`, `api-testing`, `business-logic`, `misconfig`, `llm-security`).
- **Coverage Matrix**: Automated bootstrap generation of coverage matrix from scope obligations with strict schema validation.
- **WSTG Methodology Gates**: Enforced methodology disposition checks before phase transitions and standardized canonical `FIND-NNN.md` schemas and templates.
- **Evidence & Discipline**: Documented two-step skill binding mechanics, evidence redaction patterns, and decisive raw response byte capture.

### Performance, Ergonomics & Concurrency Safety
- **AST Scope & Backend Caching**: LRU and TTL caching for AST scope parsing (`bashlex` + `yarl` + `netaddr`) and container probing.
- **Adaptive Poll Throttling**: Jittered backoff during long-running execution checks to eliminate CPU spin.
- **Robust Hypothesis Parsing**: Tolerates variable heading depths (`#`, `##`, `###`, bare) and parenthetical/confidence annotations without dropping validated records.
- **Process Safety**: Removed global environment mutations (`os.environ["ENG_DIR"]`), eliminated dynamic module inspection, and added advisory `filelock` protection on state/feedback logs.

### Code Quality & Maintenance
- Fix relative-path resolution in `abandon_execution` history tracking (`.resolve()`).
- Release sync-credit reservations via `try/finally` on mid-burst process kill.
- Validate listener port presence before integer coercion.
- Normalize command history with `splitlines()` (handles legacy CR line breaks).
- Use `hashlib.file_digest()` for single-pass SHA-256 in `receipt_integrity.py`.
- Automated GitHub release and tagging workflow (`.github/workflows/release.yml`) on push to `master`.

## 3.1.0

### Benchmark & Evaluation Framework
- **Automated Benchmark Runner (`benchmark/run.py`)**: End-to-end evaluation harness supporting automated multi-turn execution, OpenRouter provider integration, Docker containerization, and soft-timeout closeout handling.
- **Evidence-Gated Scorer & Proof Evaluator (`benchmark/score.py`, `proof.py`)**: Unified Technical-Proof Recall scoring with `require`/`require_any` sentinels, absence-proof verification for rate-limiting challenges, decisive payload matching, and reverse hypothesis-to-finding validation.
- **Automated AI Judge & Indexer (`benchmark/ai_judge.py`, `indexer.py`)**: Heuristic proof auditing, quality verification, and bounded artifact indexing for large engagements.
- **Calibration Suite**: 100% pass baseline on the 20-challenge Escape Duck Store reference suite (`--calibrate known-good` and `known-bad`).
- **Canonical Closeout Synthesis**: `generate-closeout` derives `findings.yaml` and executive `report.md` exclusively from verified `FIND-NNN.md` artifacts.

### Guard & Scope Policy
- **AST Scope Parser Rewrite**: `targets.py` scope checks rewritten using `bashlex` AST tokenization and `yarl` URL parsing, eliminating benign-command false positives while independently verifying pipelines, subshells, and compound commands.
- **Actionable Remediation Guidance**: Denials explicitly provide exact typed tool signatures and parameter templates (`violin_record_hypothesis`, `violin_record_ptt`, `violin_exec`) to eliminate turn-budget waste across models.
- **Record-As-You-Go Recency Gates**: Prevents deferred state writes, auto-logs friction events at block time, and resolves hypothesis disposition deadlocks.
- **Receipt Integrity & Parser Hardening**: Fail-closed state parsers, receipt integrity verifier, and single-approval bounded command batches (`violin_exec_burst`).

### Methodology & Playbooks
- **Consolidated 31 Playbooks, 17 References, 12 Templates**: Cleanly routed across the `pentest` orchestrator, `web-attacks` (5 playbooks), and `access-control` (3 playbooks) skills with single-source vulnerability routing.
- **Parallel Reconnaissance**: Mandated multi-agent parallel discovery patterns in `/goal` prompts and `SKILL.md §3` for high-throughput asset mapping.
- **Small Model Grounding & Worked Examples**: Added §7b worked tool-call parameter templates in `SKILL.md` to ensure seamless execution for open-weight models (Qwen 3.5/3.8, DeepSeek) without guard friction.
- **Single-Step Win Formalization**: Immediate hypothesis validation (`Validated`) coupled with atomic `FIND-NNN.md` evidence bundling upon decisive technical proof capture.

## 3.0.1

- Aligned workflow instructions in `.hermes.md`, `SKILL.md`, and `playbooks/recon.md` with Hermes v3 runtime tool contracts.
- Added cross-cutting evidence & verification discipline guidance (`references/evidence-and-verification-discipline.md`).
- Added authorized flag-capture (FLAGS) mode for lab/CTF engagements (`references/flags-mode.md`, `templates/flag-capture-register.md`).
- Enforced per-hypothesis discipline fields (`Confidence`, `Timebox`, `Cheapest test`, `Kill criteria`) and `Decoy Trail` logging.
- Fixed hypothesis board rewriter in `plugins/violin_guard/hypotheses.py` to preserve structural sections (`## Observations`, `## Decoy Trail`, `## Research Log`, `## Resolved Theories`).
- Updated `RecordHypothesisArgsModel` in `schemas.py` to expose discipline fields in tool parameters.
- Standardized workspace `AGENTS.md` to follow industry AI developer guidance best practices.

## 3.0.0

- Made the Windows workflow smoke harness use the repository virtual-environment runtime when available, avoiding false failures from a dependency-free system Python.
- Made background execution restart-safe by recording PID creation times and deadlines, refusing to signal reused PIDs, recovering matching processes, and marking missing processes as lost; new pending batches now use collision-resistant UUIDs.
- Made burst execution atomic at admission: every command is preflighted before launch, required sync credit is reserved under one lock, and unused reservations are returned after partial batches.
- Fixed target extraction for dotted identifiers and direct `/dev/tcp`/`/dev/udp` redirections, and prevented network-capable local-looking commands from bypassing execution accounting.
- Made interrupted skill preparation recoverable with expiring reservations and stale-owner protection; batch review now remains tied to the delivered execution receipt.
- Stabilized the core engagement workflow: domain/URL-only scopes now validate, runtime execution cannot substitute another scope file, PTT/review CLI contracts carry skill metadata, and review reuses the active delivered binding.
- Added receipt-backed skill routing, delivery, task binding, browser enforcement, Kali auto-backend selection, proof-based finding review, and semantic anti-stuck enforcement.
- Replaced marker-file authorization with two-turn skill preparation and receipt diagnostics; legacy markers can only infer a unique session ID during migration.
- Allowed direct host-local `init-engagement --host` bootstrapping, persisted runtime session identity before skill delivery, and blocked shell-indirection workarounds.
- Scoped skill cooldowns to Hermes model API requests so the next tool-loop continuation unlocks automatically, while batch review no longer replaces the active execution-skill binding.
- Migrated guard tool schemas and parameter validation to Pydantic v2.
- Replaced platform-specific process termination with cross-platform `psutil` process tree traversal and cleanup.
- Upgraded target IP/CIDR scope policy arithmetic to `netaddr.IPSet` and RFC 3986 URL parsing to `yarl`.
- Replaced shell regexes in terminal policy with `bashlex` AST tokenization and command parsing.

## 2.0.8

- Expanded Duck Store benchmark challenges from 14 to 20 article-parity vulnerabilities, matching Redpick's verified findings across 7 categories with correct severity distribution.
- Renamed benchmark engagement prompt from `anti-walkthrough.md` to `engage.md` and added a post-engagement `report.md` prompt that runs the scorer and generates a comprehensive benchmark report.

## 2.0.7

- Added a Duck Store benchmark harness: 4-file suite (`score.py`, `challenges.json`, `scope.yaml`, `engage.md`) to evaluate Violin against escape.tech's Duck Store with repeatable, evidence-gated scoring.
- Rewrote `score.py` with 8 evidence-gated fixes from the first benchmark run: corrected PTT path (`state/ptt.md`), hypothesis status per-block parsing, word-boundary pattern matching, HTTP proof-signature quality gate, auditable per-challenge output, honest compliance reporting (empty history reports UNKNOWN), calibration dry-run mode, and coverage-vs-quality split in output.
- Added explicit model section to `config.yaml`; profiles do not inherit the default model configuration.

## 2.0.6

- Resolved the current CodeQL standard quality findings by making intentional exception fallbacks explicit and removing unused test and hypothesis variables.

## 2.0.5

- Restored exact-repeat detection for execution history entries with receipt paths and added unambiguous command-length metadata while retaining compatibility with existing history files.

## 2.0.4

- Hard-blocked callback and research endpoints when supplied as primary assessment targets while preserving their approved secondary-only use, including burst execution.

## 2.0.3

- Fixed raw-terminal compound-command classification so every pipeline, logical, semicolon, and newline segment is checked independently, and package/source exemptions require every URL in the segment to use an approved source host.

## 2.0.2

- Restricted all GitHub Actions workflow tokens to read-only repository contents, resolving the three least-privilege code-scanning alerts without changing workflow behavior.

## 2.0.1

- Upgraded the pytest development dependency to 9.0.3 or later to address CVE-2025-71176 insecure temporary-directory handling.

## 2.0.0

- Added model-visible `violin_status` diagnostics, phase-aware 10/20-command sync windows, a 350-iteration profile budget, and atomic `violin_review_batch` reconciliation with optional receipt-backed finding output.
- Fixed explicit PTT task creation so the requested phase controls the row's actual table placement, and unified CLI/plugin PTT review state.
- Removed message-count heartbeat locks; executed-command heartbeat checks remain phase-aware and are suppressed during exploit-heavy phases.
- Made the existing `violin_exec` contract explicit for every installed non-interactive Kali/Parrot CLI tool, and removed the partial target-tool name list from raw-terminal classification in favor of generic target-literal detection.
- Reorganised the guard into focused top-level modules under `plugins/violin_guard/`, with separate history, result, execution, state, target, and service responsibilities.
- Split web-injection and access-control playbooks into the on-demand `web-attacks` and `access-control` skills while keeping `pentest` as the engagement orchestrator.
- Required an explicit primary target at the command boundary and added operator-approved callback hosts that cannot be promoted to assessment targets.
- Added guarded listener execution and audited pending-batch rebinding without weakening the required PTT review and synchronization checkpoint.
- Added engagement-bound audit receipts for Hermes `execute_code` calls, while documenting terminal detection as best-effort rather than scope enforcement.
- Replaced regex-based target parsing with Python standard-library shell, URL, IP/CIDR, and MIME parsers; this keeps scope enforcement dependency-free while reducing parser ambiguity.
- Kept target parsing and target-scope enforcement in `plugins/violin_guard/targets.py`, leaving `command.py` focused on policy orchestration.
- Allowed `violin_record_ptt` to start one untouched phase-bound task, removing the initial active-task deadlock while retaining fail-closed batch reviews.
- Made hypothesis parsing field-order independent and fixed template rewrites so recorded hypotheses are never written inside the template comment.
- Clarified typed nmap all-port input: use `ports: "1-65535"`, not the `-p-` flag form.
- Bootstrap engagement-local `exploits/` and phase evidence directories, and direct local scripts and output away from `/tmp` while preserving explicitly labelled remote-target `/tmp` payloads.
- Fixed target extraction so local dotted output/script names are not treated as hosts, and Bash `/dev/tcp` or `/dev/udp` endpoints retain their full host and port boundary.
- Canonicalized hypothesis IDs supplied as `H-001`, removed malformed duplicate headings on rewrite, and compare scoped hypothesis targets correctly when they include a URL or port.
- Kept review binding fail-closed while removing the need to manually copy an opaque pending batch ID into every PTT note.

## 1.3.1

- Enforced scope authorization, exclusions, phase-aligned PTT tasks, and relevant hypotheses at the execution boundary.
- Made synchronization credits apply to all target-touching commands and bound reviewed batches to their captured PTT task.
- Serialized guard state transitions, fixed isolated plugin imports, and made release and PowerShell smoke checks fail reliably.

## 1.3.0

- Consolidated Violin Guard into a Hermes-native plugin.
- Made command history executor-owned and PTT review explicit.
