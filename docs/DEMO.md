# Violin Reproducible End-to-End Demo

This guide reproduces the public Violin Guard demonstration against an isolated local
loopback HTTP fixture (`violin-demo-fixture/1.0.0`, revision `2026-12-08-r1`).

> This deterministic run verifies Violin Guard's scope gates, receipt-backed skill
> binding, signed execution receipts, disposition closeout, and continuity checkpoints
> end to end. It is not a statistical capability benchmark score; see
> [docs/BENCHMARKS.md](BENCHMARKS.md) for multi-run benchmark methodology.

## Regenerate Locally

```bash
uv run python scripts/run_demo.py
```

The script starts an in-process `http.server` on `127.0.0.1:0` (no external network
required), runs a temporary engagement directory through all nine guard steps, verifies
the HMAC-SHA256 execution receipt, and emits:

- [`docs/assets/demo.cast`](assets/demo.cast): asciinema v2 terminal recording
- [`docs/demo-report.md`](demo-report.md): sanitized closeout report generated via `generate-closeout`
- [`docs/demo-manifest.json`](demo-manifest.json): provenance manifest with SHA-256 checksums
- [`docs/DEMO.md`](DEMO.md): this reproduction guide

Current Violin contract version: `4.3.0`.

## Walkthrough Steps

### 1. Initialize and validate scope

```text
uv run python scripts/violin_guard.py validate-scope --scope $ENG_DIR/scope/scope.yaml
```

Confirm approved loopback target, assessment_depth=standard, and exclusions.

### 2. Bind skill receipt and activate PTT task

```text
violin_record_ptt(id='PT-035', status='[~]', skill='misconfig', hypothesis_id='H-001')
```

Single-call skill delivery and binding transition (`ok` with delivered skill content; same-turn target execution blocked until the next continuation).

### 3. Run guarded probe and review batch

```text
violin_exec(phase='VULN_RESEARCH', target='127.0.0.1', command='curl -sS -i -o evidence/vuln-research/debug-config-probe.txt http://127.0.0.1:18080/api/v1/debug/config', evidence_outputs=['evidence/vuln-research/debug-config-probe.txt'])
```

Execute probe against fixture, update hypothesis H-001, and settle batch via violin_review_batch.

### 4. Verify fail-closed guard refusal

```text
violin_exec(phase='VULN_RESEARCH', target='127.0.0.1', command='curl -sS -i http://127.0.0.1:18080/admin/internal')
```

Confirm the guard refuses excluded path /admin/internal before process creation.

### 5. Verify HMAC-SHA256 execution receipt

```text
verify_runtime_receipt(receipt, eng_dir)
```

Authenticate receipt_hmac_sha256 signature and evidence_sha256 file digests.

### 6. Close coverage and methodology dispositions

```text
violin_record_dispositions(document='coverage'|'methodology', entries=[...])
```

Record coverage matrix and all 10 standard-depth WSTG methodology gates before closing VULN_RESEARCH.

### 7. Submit receipt-backed finding

```text
violin_submit_finding(title='Unauthenticated Debug Configuration Exposure (/api/v1/debug/config)', severity='Medium', receipt_paths=[...], evidence_paths=['evidence/vuln-research/debug-config-probe.txt'])
```

Bind FIND-001 to the authenticated execution receipt and decisive HTTP response bytes.

### 8. Generate closeout report

```text
uv run python scripts/violin_guard.py generate-closeout --eng-dir $ENG_DIR --target http://127.0.0.1:18080 --force
```

Render findings.yaml and reporting/report.md from typed findings and coverage provenance.

### 9. Checkpoint and verify resumable status

```text
uv run python scripts/violin_guard.py status --eng-dir $ENG_DIR
```

Record continuity checkpoint v2 and confirm zero blockers on resume.
