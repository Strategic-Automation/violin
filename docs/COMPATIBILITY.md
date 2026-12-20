# Compatibility and release evidence

This file records what was actually verified for each release and what was not. A check gets a result only when a run produced one; everything else stays `skipped`, `unavailable`, `failed`, or `unknown`.

Candidate releases remain marked candidate (unreleased) until the release gate passes on the release commit.

## Outcomes and check types

| Outcome | Meaning |
|---|---|
| `pass` | Ran on the recorded revision and environment and succeeded. |
| `fail` | Ran and failed. |
| `skipped` | Intentionally not run for this release. |
| `unavailable` | Cannot run in this environment (for example a live target). |
| `unknown` | No recorded result; do not treat as verified. |
| `partial` | Only a subset ran; the rest is `unknown`. |

| Check type | Meaning |
|---|---|
| `release_contract` | Checks versions, manifest, packaging, generated files, or docs. |
| `behavioural` | Exercises the guard, handlers, or CLI at runtime. |
| `benchmark` | A benchmark run or scorer calibration. |
| `manual` | Human review. |

## Release 4.3.0 (candidate, unreleased)

- Status: candidate, release gate not yet recorded.
- Revision: `55abb88f11aa4c3f6e4428e63124aac48fc9b9fc` (branch `release/v4.3.0-prep`).
- Target Hermes: `v1.0.7` (container commit `364f6582025d4c9c85690e1030924699f175b02d`).
- Python: `3.11` for development; `3.14` in the container.
- OS: Kali Linux / Parrot OS for target execution; Windows 11 for bootstrap and local development.

Rows below apply to `55abb88f` unless the Record column names another run.

| Check | Type | Hermes | Python | OS | Outcome | Evaluator / source | Record |
|---|---|---|---|---|---|---|---|
| Version-surface parity (`pyproject.toml`, `distribution.yaml`, `plugin.yaml`, `CHANGELOG.md`) | release_contract | n/a | 3.11 | Windows 11 | `unknown` | release gate `check-release` | pending CI run |
| Isolated plugin import, registered tools, and declared hooks | release_contract | v1.0.7 | 3.14 | Kali | `unknown` | release gate `check-release` | pending CI run |
| Generated schemas and skill-snapshot parity | release_contract | n/a | 3.11 | Windows 11 | `unknown` | release gate `check-release` | pending CI run |
| Full `pytest` suite | behavioural | n/a | 3.11 | Windows 11 | `partial` | local developer subset run | see Recorded runs |
| Documentation contracts (README inventory, landing page) | release_contract | n/a | 3.11 | Windows 11 | `pass` | local developer subset run | see Recorded runs |
| Tool-reference / manifest parity (`test_tool_inventory.py`) | release_contract | n/a | 3.11 | Windows 11 | `pass` | local developer subset run | see Recorded runs |
| Test-category classifier (`test_test_categories.py`) | release_contract | n/a | 3.11 | Windows 11 | `pass` | local developer subset run | see Recorded runs |
| Ruff lint and format | release_contract | n/a | 3.11 | Windows 11 | `unknown` | release gate | pending CI run |
| Dockerfile Hermes environment dependency floors | release_contract | v1.0.7 | 3.14 | Windows 11 | `unknown` | `tests/test_dockerfile_deps.py` | pending CI run |
| Tracked YAML and packaging contracts | release_contract | n/a | 3.11 | Windows 11 | `unknown` | `tests/test_yaml_contracts.py` | pending CI run |
| Hermes plugin validation (`hermes plugins validate`) | release_contract | v1.0.7 | 3.14 | Kali | `unknown` | catalog readiness | see `docs/PLUGIN_CATALOG.md` |
| Benchmark scorer calibration (known-good / known-bad) | benchmark | n/a | 3.11 | Windows 11 | `unknown` | `benchmark.score --calibrate` | pending run |
| Live Duck Store benchmark | benchmark | unknown | unknown | Kali | `unavailable` | live agent + isolated target + provider | requires operator |

## Recorded runs

### Local developer subset (Windows 11)

- Revision: `55abb88f11aa4c3f6e4428e63124aac48fc9b9fc`
- Environment: Python 3.11.15 (CPython), `Windows-10-10.0.26300-SP0`.
- Command:

  ```bash
  PYTHONPATH= uv run --no-sync pytest \
    tests/test_tool_inventory.py tests/test_test_categories.py \
    tests/test_readme_inventory.py tests/test_landing_page.py -q
  ```

- Outcome: `pass` (33 passed).
- Scope: subset only. This does not cover isolated plugin import, generated schemas, the container build, or Kali/Parrot target execution.

## Benchmark numbers

Per-run scores and cumulative numbers stay separate. One run measures one target, model, and provider; see [docs/BENCHMARKS.md](BENCHMARKS.md) before quoting a cumulative figure.

- Per-run scores for 4.3.0: none recorded here yet.
- Cumulative figures for 4.3.0: none recorded here yet.

## Updating this file

1. Add a `## Release <version>` section when cutting a release and keep older sections for history.
2. Record only outcomes a run actually produced. Leave everything else `unknown`.
3. Include the revision, Hermes version, Python, OS, evaluator, and a link or command for the record.
4. Keep per-run benchmark numbers separate from cumulative figures.
