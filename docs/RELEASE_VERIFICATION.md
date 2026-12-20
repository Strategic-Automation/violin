# Release Verification

Every published Violin release attaches three verifiable artifacts generated
from the exact release commit by `.github/workflows/release.yml`:

- `violin-<version>.tar.gz` — deterministic profile archive containing only the
  runtime distribution surface (no tests, engagements, private golden data,
  credentials, or caches).
- `SHA256SUMS.txt` — SHA-256 digests for the archive and inventory files.
- `sbom.cdx.json` — CycloneDX 1.5 JSON dependency inventory derived from
  `uv.lock`, `plugins/violin_guard/plugin.yaml`, and `pyproject.toml`.

## Verify Checksums and Archive Integrity

Download the three assets from the GitHub release page, then run:

```bash
sha256sum -c SHA256SUMS.txt
uv run python scripts/package_release.py \
  --verify violin-<version>.tar.gz \
  --checksums SHA256SUMS.txt
```

`package_release.py --verify` fails closed with a non-zero exit code if the
archive digest does not match `SHA256SUMS.txt`, if the archive is missing, if a
forbidden file (such as `.env`, `auth.json`, or `benchmark/private/*`) is
present, or if any member uses symlinks, absolute paths, or path traversal.

### Negative control (tampered fixture)

To confirm verification rejects modifications, append a byte to a copy of the
archive and re-run `--verify` against the original `SHA256SUMS.txt`:

```bash
cp violin-<version>.tar.gz tampered.tar.gz
printf '\n' >> tampered.tar.gz
uv run python scripts/package_release.py \
  --verify tampered.tar.gz \
  --checksums SHA256SUMS.txt
# Expected: non-zero exit code reporting SHA-256 mismatch
```

## Verify GitHub Build Provenance Attestation

Releases published by `.github/workflows/release.yml` include GitHub build
provenance attestations created with `actions/attest-build-provenance@v2`.
Verify them with the GitHub CLI:

```bash
gh attestation verify violin-<version>.tar.gz \
  --repo Strategic-Automation/violin
gh attestation verify SHA256SUMS.txt \
  --repo Strategic-Automation/violin
gh attestation verify sbom.cdx.json \
  --repo Strategic-Automation/violin
```

The attestation binds each artifact digest to the source commit SHA and the
`.github/workflows/release.yml` workflow invocation.

## Dry-Run Packaging Locally

To build and validate the exact release archive layout without tagging or
publishing:

```bash
uv run python scripts/package_release.py \
  --revision HEAD \
  --output-dir dist \
  --dry-run
```

In GitHub Actions, trigger **Release → Run workflow** with `dry_run: true`.
A failed validation step stops publication before any tag or release is created.
If a release run fails after creating the tag or uploading a subset of assets,
re-running the workflow checks existing assets on the release and uploads only
the missing files without overwriting already published artifacts.

## What These Checks Do Not Prove

- Checksums and attestations confirm artifact integrity and build origin from
  this repository's workflow, not absence of logic or security defects.
- A dependency inventory (`sbom.cdx.json`) records declared and locked packages;
  evaluate advisories separately against the target runtime environment.
