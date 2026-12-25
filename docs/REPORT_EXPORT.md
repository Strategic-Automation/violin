# Offline report package export and verification

`scripts/export_report_package.py` packages a finished report for offline review without workspace access.

- `export` builds a ZIP archive (or directory) containing the report, attachments you list explicitly, and a `manifest.json` with each file's `sha256` and `size_bytes`.
- `verify` checks an archive in place without extracting it, enforces size and path limits, and recomputes every digest. It reports `internal_consistency` and `sender_digest` as two separate results.

## Design rules

- A valid receipt does not imply approval. `human_review_status` defaults to `unknown` and changes only when you pass `--review-status`.
- Attachments are bundled only when listed with `--attachment` (repeatable). The exporter never globs directories, avoiding accidental export of raw engagement trees.
- Input files are read only. Redaction and link rewriting apply only to the copy written into the package.
- Symlinks, reparse points, `..` traversal, absolute paths, directories, and sensitive filenames (`.env`, `auth.json`, `id_rsa`, `*.pem`, `*.key`, `*.pfx`, `*.p12`) are rejected.
- Relative attachment links in the report are rewritten to `attachments/<name>` so links resolve inside the package.
- `verify` caps archive size, entry count, expanded size, manifest size, and manifest JSON depth. It rejects ZIP64, duplicate members, symlink members, traversal paths, and files absent from the manifest.

## Verification limits

Each manifest embeds `verification_limits` stating what offline verification does and does not show:

- It proves every bundled file matches its `manifest.json` digest since export.
- It does not prove findings are true, evidence is authentic, or a human reviewed the report.
- It does not prove the archive came from the expected sender unless you pass `--sha256` obtained out of band. Without it, a replaced archive with a consistent manifest still passes `internal_consistency`.
- Redaction strips known credential and absolute local path patterns on a best-effort basis; review the output before sharing.

## Export

```bash
python scripts/export_report_package.py export \
  --report docs/demo-report.md \
  --attachment evidence/vuln-research/debug-config-probe.txt \
  --output demo-package.zip \
  --redact \
  --review-status pending \
  --receipt-authenticity verified \
  --evidence-completeness partial
```

| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--report` | path | required | Report file to include. |
| `--attachment` | path (repeatable) | none | Explicitly selected sanitized attachment. |
| `--output` | path | required | `*.zip` for an archive, otherwise a directory. |
| `--review-status` | `unknown`/`pending`/`approved`/`rejected` | `unknown` | Human review status. |
| `--receipt-authenticity` | `verified`/`unverified`/`unknown` | `unknown` | Receipt authenticity status. |
| `--evidence-completeness` | `complete`/`partial`/`unknown` | `unknown` | Evidence completeness status. |
| `--redact` | flag | off | Strip known credentials, tokens, and local absolute paths. |

`--redact` reuses the patterns in `plugins/violin_guard/core/evidence/redaction.py` and replaces absolute paths such as `C:\Users\...`, `/Users/...`, `/home/...`, and `/root/...` with `[REDACTED_PATH]`.

## Manifest

```json
{
  "schema_version": 1,
  "created_at": "2026-12-19T14:26:13.499292+00:00",
  "human_review_status": "pending",
  "receipt_authenticity": "verified",
  "evidence_completeness": "partial",
  "verification_limits": ["..."],
  "files": [
    {"archive_path": "demo-report.md", "role": "report", "sha256": "…", "size_bytes": 5787},
    {"archive_path": "attachments/debug-config-probe.txt", "role": "attachment", "sha256": "…", "size_bytes": 512}
  ]
}
```

The three status fields stay independent: receipt authenticity does not imply human approval, and neither implies complete evidence.

## Verify

```bash
# Internal consistency only.
python scripts/export_report_package.py verify demo-package.zip

# Compare against an out-of-band archive digest.
python scripts/export_report_package.py verify demo-package.zip --sha256 "$SENDER_SHA256"

# Machine-readable output.
python scripts/export_report_package.py verify demo-package.zip --json
```

```text
internal_consistency: pass
sender_digest: absent
  No --sha256 supplied. Absence cannot prove completeness: a replacement archive with a coherent internal manifest would pass internal_consistency.
```

`verify` exits `0` when `internal_consistency` passes and `1` when it fails, listing every `missing`, `altered`, and `extra` file.

## Demo fixture

The reports in `docs/` are sanitized public artifacts:

```bash
python scripts/export_report_package.py export \
  --report docs/demo-report.md \
  --output /tmp/demo-package.zip \
  --redact

python scripts/export_report_package.py verify /tmp/demo-package.zip --json
```

The viewer copy lives at `docs/report-viewer/demo-data.json` for `docs/report-viewer/index.html`.
