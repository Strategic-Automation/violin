# Offline Report Package Export & Verification

`scripts/export_report_package.py` ships a report as a **self-contained, redacted,
self-verifying package** so a recipient can review it offline with zero workspace
access. It mirrors the two-phase split of ARTEX's `artex-evidence-verify`:

* **`export`** builds a portable ZIP (or directory) holding the approved report,
  the attachments you *explicitly* select, and a `manifest.json` recording each
  file's `sha256` and `size_bytes`.
* **`verify`** reads an archive **in place** (no extraction), enforces strict
  safety bounds, and recomputes every digest. It reports two **independent** axes
  — `internal_consistency` and `sender_digest` — never blending them.

## Design rules

* **A valid receipt never implies approval.** `human_review_status` defaults to
  `unknown` and is only set from an explicit `--review-status` argument. There is
  no code path that turns a verified receipt into an `approved` finding.
* **Selected, never swept.** Attachments are bundled only when named with
  `--attachment` (repeatable). The exporter never globs a directory, so a raw
  engagement tree cannot be exported by accident.
* **Read-only on inputs.** The original report and evidence files are only ever
  read. Redaction and link rewriting happen on the *copy* written into the
  package.
* **Refused inputs.** Symlinks/reparse points, path traversal (`..`), absolute
  archive paths, directories (raw engagement trees), and sensitive names
  (`.env`, `auth.json`, `id_rsa`, `*.pem`/`*.key`/`*.pfx`/`*.p12`) are rejected.
* **Offline links resolve.** Relative attachment links in the report are
  rewritten to `attachments/<name>` so every bundled file resolves inside the
  package.
* **Bounded verification.** `verify` caps archive size, entry count, expanded
  size, manifest size, and manifest JSON depth, and rejects ZIP64, duplicate
  members, symlink members, traversal, and any member not listed in the manifest.

## What offline verification does and does NOT prove

The exact limits are baked into every manifest's `verification_limits`:

* It **does** prove the package is internally complete and unaltered *since
  export* — every bundled file matches the digest in `manifest.json`.
* It does **NOT** prove the findings are true, the evidence is authentic, or
  that a human reviewed the report.
* It does **NOT** prove the archive is what the sender produced unless an
  out-of-band SHA-256 of the archive is supplied via `--sha256` and matches.
  An absent digest cannot prove completeness: a replacement archive with a
  coherent internal manifest would still pass `internal_consistency`.
* Redaction removes known credential and absolute-local-path patterns. It is a
  best-effort filter, **not** a guarantee that nothing sensitive remains.

## Export

```bash
# Redacted ZIP with an explicitly selected attachment.
python scripts/export_report_package.py export \
  --report docs/demo-report.md \
  --attachment evidence/vuln-research/debug-config-probe.txt \
  --output demo-package.zip \
  --redact \
  --review-status pending \
  --receipt-authenticity verified \
  --evidence-completeness partial
```

Flags:

| Flag | Values | Default | Meaning |
|------|--------|---------|---------|
| `--report` | path | required | The approved report file. |
| `--attachment` | path (repeatable) | none | Explicitly selected, sanitized attachments. |
| `--output` | path | required | `*.zip` for an archive, otherwise a directory. |
| `--review-status` | `unknown`/`pending`/`approved`/`rejected` | `unknown` | Human review axis. |
| `--receipt-authenticity` | `verified`/`unverified`/`unknown` | `unknown` | Receipt authenticity axis. |
| `--evidence-completeness` | `complete`/`partial`/`unknown` | `unknown` | Evidence completeness axis. |
| `--redact` | flag | off | Strip credentials/tokens/secrets and absolute local paths. |

`--redact` reuses the credential patterns from
`plugins/violin_guard/core/evidence/redaction.py` and additionally strips absolute
paths such as `C:\Users\...`, `/Users/...`, `/home/...`, and `/root/...` to
`[REDACTED_PATH]`.

## The manifest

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

The three status axes are deliberately separate: a verified receipt
(`receipt_authenticity: verified`) says nothing about whether a human signed off
(`human_review_status`), and neither says whether the evidence is complete.

## Verify

```bash
# Internal consistency only.
python scripts/export_report_package.py verify demo-package.zip

# Optionally compare against a digest the sender shared out of band.
python scripts/export_report_package.py verify demo-package.zip --sha256 "$SENDER_SHA256"

# Machine-readable output.
python scripts/export_report_package.py verify demo-package.zip --json
```

Human output reports the two axes distinctly:

```
internal_consistency: pass
sender_digest: absent
  No --sha256 supplied. Absence cannot prove completeness: a replacement archive with a coherent internal manifest would pass internal_consistency.
```

`verify` exits `0` when `internal_consistency` is `pass` and `1` when it is
`fail`, naming every `missing`, `altered`, and `extra` file.

## The demo fixture

The reports under `docs/` are sanitized public artifacts. To export and verify
them without committing binary blobs:

```bash
python scripts/export_report_package.py export \
  --report docs/demo-report.md \
  --output /tmp/demo-package.zip \
  --redact

python scripts/export_report_package.py verify /tmp/demo-package.zip --json
```

The dashboard-friendly rendering of the same demo lives in
`docs/report-viewer/demo-data.json`; see `docs/report-viewer/index.html`.
