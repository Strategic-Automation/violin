# Compatibility and release evidence

This file records, per release, what was actually verified — and what was not.
A value is only recorded when a run produced it. Anything else is shown as
`skipped`, `unavailable`, `failed`, or `unknown`, so the gaps are visible rather
than implied by silence.

Do not mark a release as released here until its release gate has run green on
the release commit. Candidate releases stay marked **candidate (unreleased)**.

## Outcome and type vocabulary

| Outcome | Meaning |
|---|---|
| `pass` | The check ran on the recorded revision and environment and succeeded. |
| `fail` | The check ran and failed. |
| `skipped` | The check was intentionally not run for this release. |
| `unavailable` | The check cannot run in this environment (for example a live target). |
| `unknown` | No result has been recorded; do not treat the surface as verified. |
| `partial` | Only a subset was run; the rest is `unknown`. |

| Check type | Meaning |
|---|---|
| `release_contract` | Asserts on a release surface: versions, manifest, packaging, generated documents, or docs. |
| `behavioural` | Exercises runtime behaviour of the guard, handlers, or CLI. |
| `benchmark` | A benchmark run or scorer calibration. |
| `manual` | A human review step. |

## Release 4.3.0 — candidate (unreleased)

- **Status:** candidate — release gate not yet recorded.
- **Revision:** `55abb88f11aa4c3f6e4428e63124aac48fc9b9fc` (branch `release/v4.3.0-prep`).
- **Target Hermes:** `v1.0.7` (container commit `364f6582025d4c9c85690e1030924699f175b02d`).
- **Python:** `3.11` for development; `3.14` in the container.
- **OS:** Kali Linux / Parrot OS for target execution; Windows 11 for bootstrap
  and local development.

Every row below is for revision `55abb88f` unless its **Record** names a
different run.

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

### Local developer subset — Windows 11

- **Revision:** `55abb88f11aa4c3f6e4428e63124aac48fc9b9fc`
- **Environment:** Python 3.11.15 (CPython), `Windows-10-10.0.26300-SP0`.
- **Command:**

  ```bash
  PYTHONPATH= uv run --no-sync pytest \
    tests/test_tool_inventory.py tests/test_test_categories.py \
    tests/test_readme_inventory.py tests/test_landing_page.py -q
  ```

- **Outcome:** `pass` — 33 passed.
- **Scope:** A subset of the suite only. This is **not** the release gate; it
  does not cover isolated plugin import, generated schemas, the container, or
  Kali/Parrot target execution. Those remain `unknown` above.

## Benchmark numbers

Per-run figures and cumulative figures are kept separate. A single run is an
observation on one target, agent, model, and provider; it must never be merged
into a cumulative number without the disclosure rules in
[docs/BENCHMARKS.md](BENCHMARKS.md).

- **Per-run scores for 4.3.0:** none recorded.
- **Cumulative figures for 4.3.0:** none recorded. No cumulative figure may be
  published until at least one qualifying run is recorded and disclosed.

## Updating this file

1. Add a new `## Release <version>` section when a release is cut; keep the
   previous ones as history.
2. Record only outcomes a run produced. Leave the rest `unknown`.
3. Always include the exact revision, Hermes version, Python, OS, evaluator or
   source, and a supporting record (CI run URL, artifact, or command).
4. Keep per-run benchmark numbers apart from cumulative figures.
