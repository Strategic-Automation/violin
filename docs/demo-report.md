# Security Assessment Report — http://127.0.0.1:18080

- **Engagement:** demo-engagement
- **Target:** http://127.0.0.1:18080
- **Assessment Depth:** `standard`
- **Findings:** 1

## Executive Summary

This supervised assessment evaluated the pinned local loopback fixture `violin-demo-fixture/1.0.0` (revision `2026-12-08-r1`) at `http://127.0.0.1:18080` under `standard` assessment depth. One confirmed Medium-severity security misconfiguration (`FIND-001`) was validated with an HMAC-SHA256 signed execution receipt and sealed HTTP response bytes, while unauthenticated private-note access on `GET /api/v1/notes?id=2` was tested and confirmed enforced (`HTTP 403 Forbidden`). All coverage obligations and WSTG methodology gates were dispositioned prior to closeout.


## Coverage & Obligation Provenance

- **Assessment Depth:** `standard`
- **Independent Negative Corroboration Required:** `False`
- **Coverage Obligations Total:** 2 (blocked by scope/ROE guard: 0)
- **Methodology Gates Total:** 10

| Provenance Source | Obligation Count |
|-------------------|------------------|
| `client_scope` | 2 |
| `discovered_surface` | 0 |
| `baseline_methodology` | 10 |
| `depth_profile` | 0 |

## Severity Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 0 |
| Medium | 1 |
| Low | 0 |
| Info | 0 |

## FIND-001: Unauthenticated Debug Configuration Exposure (/api/v1/debug/config)

- **Severity:** Medium

An unauthenticated GET request to `/api/v1/debug/config` on the pinned fixture (`violin-demo-fixture/1.0.0`) returned `HTTP 200 OK` exposing runtime debug configuration (`debug_mode: true`, `strict_auth: false`, `allowed_origins: ["*"]`, `synthetic_marker: "DEMO_DEBUG_CONFIG_EXPOSED"`). Remediation: remove or restrict `/api/v1/debug/config` behind administrative authentication and disable debug diagnostics in runtime builds.

### Evidence

**Authenticating receipts (signed execution receipts):**

- `evidence/executions/2026-12-08T200337-dccd755a-debug-config-probe.json`

**Declared evidence (decisive response bytes):**

- `evidence/vuln-research/debug-config-probe.txt`

> The declared evidence and the authenticating receipts are distinct sets: the receipts prove the command executed, while the declared evidence holds the decisive response bytes.

## Scope & Limitations

- **Authorized Target:** `127.0.0.1` (`http://127.0.0.1:18080`)
- **Assessment Depth:** `standard` (`standard-pentest`, `black-box`)
- **Excluded Paths:** `/admin/internal` (enforced fail-closed by guard)
- **Limitations:** Isolated single-host loopback HTTP fixture (`no external network`); this deterministic demonstration exercises the Violin Guard evidence and closeout pipeline and is not a statistical benchmark score (see `docs/BENCHMARKS.md`).

## Methodology & Dispositions

All ten standard-depth OWASP WSTG methodology categories were dispositioned via `violin_record_dispositions` before closing `VULN_RESEARCH`:

| Methodology Gate | Status | Evidence / Reason |
|------------------|--------|-------------------|
| `information-gathering` | `tested` | evidence/vuln-research/debug-config-probe.txt (H-001 validated) |
| `configuration-deployment` | `tested` | evidence/vuln-research/debug-config-probe.txt (H-001 validated) |
| `authentication-session` | `not_applicable` | evidence/vuln-research/debug-config-probe.txt (surface outside fixture scope) |
| `authorization` | `tested` | evidence/recon/notes-authz-probe.txt (HTTP 403 enforced) |
| `input-validation` | `not_applicable` | evidence/vuln-research/debug-config-probe.txt (surface outside fixture scope) |
| `error-handling` | `not_applicable` | evidence/vuln-research/debug-config-probe.txt (surface outside fixture scope) |
| `cryptography` | `not_applicable` | evidence/vuln-research/debug-config-probe.txt (surface outside fixture scope) |
| `business-logic` | `not_applicable` | evidence/vuln-research/debug-config-probe.txt (surface outside fixture scope) |
| `client-side` | `not_applicable` | evidence/vuln-research/debug-config-probe.txt (surface outside fixture scope) |
| `api-testing` | `tested` | evidence/vuln-research/debug-config-probe.txt (H-001 validated) |

### Coverage Obligations

| Obligation | Status | Disposition | Evidence / Reason |
|------------|--------|-------------|-------------------|
| `get /api/v1/debug/config` | `tested` | `positive` | evidence/vuln-research/debug-config-probe.txt (H-001: HTTP 200 unauthenticated debug config) |
| `get /api/v1/notes` | `tested` | `negative` | evidence/recon/notes-authz-probe.txt (HTTP 403 Forbidden enforced) |

## Remediation

For `FIND-001` (`GET /api/v1/debug/config`):

1. Disable or remove `/api/v1/debug/config` from unauthenticated runtime routes.
2. Enforce explicit authentication and administrative role authorization before exposing runtime diagnostics.
3. Restrict CORS (`allowed_origins`) to trusted origins and enable `strict_auth: true` outside local sandboxes.

## Important Negative Results

- **Unauthenticated private note access (`GET /api/v1/notes?id=2`):** Tested via guarded execution (`evidence/recon/notes-authz-probe.txt`). Server returned `HTTP/1.0 403 Forbidden` with `private note access requires an authenticated session`; dispositioned as `tested` / `negative` with `manual-probe` confidence validation.
- **Guard fail-closed boundary (`GET /admin/internal`):** Guard rejected the excluded-path probe before process creation (`status: denied`, `executed: false`).

## Fixture & Verification Provenance

- **Pinned Fixture:** `violin-demo-fixture/1.0.0` (revision `2026-12-08-r1`)
- **Verified Execution Receipt:** `evidence/executions/2026-12-08T200337-dccd755a-debug-config-probe.json` (`receipt_validation=verified`)
- **Continuity Checkpoint:** Revision `1` (`state/checkpoint.json`)
