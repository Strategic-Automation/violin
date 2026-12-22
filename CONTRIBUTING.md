# Contributing to Violin

Thanks for your interest in Violin — the supervised agentic Hermes pentest profile.

## How to Contribute

### Creating Issues

Use the repository's structured issue forms:

- **Bug Report** for reproducible defects.
- **Feature Request** for new capabilities or workflow behaviour.
- **Engineering Task** for refactors, research, maintenance, documentation, CI, or testing work.

Before opening an issue, search open and closed issues and open pull requests for overlapping
work. Keep one independently reviewable concern per issue.

Issue titles should be clean, descriptive summaries. Do not add priority, order, type, or
status prefixes. Use GitHub-native issue types, project fields, dependencies, sub-issues,
milestones, and area labels where available.

See [the issue standards](.github/ISSUE_STANDARDS.md) for the canonical structure and metadata
rules. Security vulnerabilities in Violin itself must be reported through
[SECURITY.md](SECURITY.md), not a public issue.

### Submitting Changes

1. Fork the repo and create a branch from `dev` named
   `<type>/<lowercase-slug>`, matching standard branch prefixes:
   `feat`, `feature`, `fix`, `bug`, `hotfix`, `refactor`, `perf`, `test`,
   `docs`, `chore`, `ci`, `style`, `revert`, `build`, or `release`
   (for example `fix/state-file-writes`, `feat/async-workers`,
   `bug/token-attribution`, or `release/v4.3.0-prep`). Use lowercase letters,
   digits, dots, underscores, or hyphens in the slug; do not use tool or agent
   prefixes such as `codex/`. CI checks branch names on PRs targeting `dev`
   (Dependabot PRs are exempt; release PRs to `master` must come from `dev`).
2. Follow the existing file structure and conventions:
   - Engagement phases and shared vulnerability playbooks go in `skills/pentest/playbooks/`
   - Injection/client-side web playbooks go in `skills/web-app/playbooks/`
   - Identity, authentication, authorization, and session playbooks go in `skills/identity-auth/playbooks/`
   - API protocol playbooks go in `skills/api-testing/playbooks/`
   - Workflow, pricing, and state-transition playbooks go in `skills/business-logic/playbooks/`
   - LLM prompt-injection and MCP playbooks go in `skills/llm-security/playbooks/`
   - Deployment, configuration, and observability playbooks go in `skills/misconfig/playbooks/`
   - Network-service, port, TLS, and directory-service playbooks go in `skills/network-services/playbooks/`
   - Shared references and templates stay in `skills/pentest/references/` and `skills/pentest/templates/`
   - Hermes guard implementation belongs in `plugins/violin_guard/`; `scripts/` contains CLI and smoke helpers
   - A new routed skill requires its own `skills/<name>/SKILL.md` and an update to the pentest orchestrator and README layout
3. If adding a new playbook, ensure it has `## Evidence`, `## Stop Conditions`, and `## Blocked Actions` sections
4. Run the required verification commands before opening a PR:

   ```bash
   uv run pytest
   uv run ruff check .
   uv run ruff format --check .
   uv run python scripts/violin_guard.py check-release
   ```
5. Open a pull request against `dev`:
   - Title: Conventional Commits format — `type(scope): lowercase summary` with
     no trailing period. Types: `feat fix refactor perf test docs chore ci style
     revert build release`. CI checks every title.
   - Description: fill in `PULL_REQUEST_TEMPLATE.md` (Summary and Verification
     are required; CI checks this too). Link the issue you close with
     `Fixes #123` on its own line: merging into `dev` closes it (see below).
   - Area labels (guard, playbooks, benchmark, docs, ci, tests, packaging) are
     applied automatically to same-repository PRs except Dependabot PRs.
     Maintainers can add area labels manually to fork and Dependabot PRs.
   - Feature branches are squash-merged; release PRs merge with a merge commit.

### Maintainer Review for Substantial Changes

Substantial changes must be reviewed and approved by a maintainer who did not
author them before they merge. Treat a change as substantial when it:

- touches multiple modules or skills;
- changes the guard, security policy, scope handling, or the execute-and-record
  boundary;
- ships a release (the `dev` → `master` pull request); or
- is large enough that a reviewer cannot hold the whole diff in one pass.

The reviewer records, in the pull request:

- **who** reviewed — the approving maintainer's handle;
- **what** was checked — the guard paths, schemas, or surfaces exercised, and the
  commands run; and
- any **exception** — when a change merges without an independent reviewer (for
  example an urgent security fix or a solo-maintainer window), the pull request
  states why and which follow-up review is owed.

Automated checks (CI, `check-release`, lint, and the test suite) support this
review; they do not replace it. A green pipeline is necessary, not sufficient.

### Issue Closure

GitHub closes an issue from `Fixes`/`Closes`/`Resolves` only when those keywords
reach the **default branch**, which is `master` here. Feature pull requests
target `dev`, so GitHub's own closing never applies to them. Violin covers both
ends of the flow:

- **On merge into `dev`** — `.github/workflows/close-merged-issues.yml` runs on
  protected `dev` pushes. It matches pushed commits to merged pull requests
  using GitHub metadata, then closes the open issues they claim with a comment
  naming the pull request and merge commit.
- **On release (`dev` → `master`)** — the release pull request must claim every
  issue the work it ships claims, because that merge is the one place GitHub's
  own keywords take effect. The `release-issues` check in
  `.github/workflows/pr-verify.yml` fails the release PR when one is missing,
  prints the `Closes #...` line to add, and ignores issues that the merge-time
  pass already closed.

`References #123` never closes anything in either place, so an issue that is only
mentioned stays open as intended.

### Playbook Standards

All vulnerability-class playbooks must:

- Reference the OWASP/PTES/CWE mapping in the title
- Include detection methods with concrete tool commands
- Specify safe PoC techniques (no destructive payloads)
- Define evidence file paths using `$ENG_DIR/evidence/exploitation/<playbook-name>/`
- List stop conditions and blocked actions
- Gracefully degrade if recommended tools are unavailable

### Code Style

- Python: Ruff-formatted, Pydantic v2 models for public tool schemas, and type
  hints where they clarify a contract
- Shell: `bash` with `set -euo pipefail`, POSIX-compatible where possible
- Markdown: standard GFM, 80-char soft wrap for prose
- YAML: valid, safely parseable YAML; preserve the existing schema's key style (for example `rules_of_engagement` and `allowed_actions`)
- Documentation: describe behavior enforced by the current code; avoid
  marketing claims, repeated warnings, speculative features, and stale command
  examples

## Code of Conduct

Be respectful, constructive, and assume good faith. This is a security tool — our goal is safer systems, not causing harm.
