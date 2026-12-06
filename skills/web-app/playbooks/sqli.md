# SQL Injection (SQLi)

## Scope and classification

SQL injection occurs when input changes the structure or behavior of a database
operation. Map the test to OWASP WSTG v4.2 procedure IDs and ASVS 5.0.0
requirements where applicable; see `skills/pentest/references/source-provenance.md`.
This playbook is bounded to non-destructive validation on explicitly authorized
inputs. Database enumeration, data extraction, writes, stacked statements,
operating-system interaction, and blind extraction are out of scope unless the
Rules of Engagement explicitly authorize the exact action and data boundary.

## Validation

1. Confirm the endpoint, parameter, identity, and allowed request budget.
2. Capture a benign baseline with stable input and preserve status, relevant
   response content, and timing.
3. Use one minimal, inert input variation and a paired control. Keep the request
   shape, identity, and application state constant.
4. Repeat only as needed within the authorized budget. A database error, status
   code, response length, timing change, or scanner alert alone is not proof.
   Corroborate a repeatable application-visible behavior change that is
   specific to the paired condition and does not expose unrelated data.
5. If authorized source is supplied, trace input through parsing and query
   construction to the handler, then compare sibling routes. Source review guides
   the hypothesis; observed guarded behavior establishes a finding.

Do not use automated tools with extraction, mutation, shell, file, or bypass
features. Do not assume a low tool risk setting (`--risk`/`--level`) guarantees
compliance with the engagement's rules. Prefer a manual, minimal control pair
when a tool cannot guarantee the requested non-destructive boundary; if
`sqlmap` is explicitly authorized by ROE, restrict it to the permitted
`--technique=` subset and bounded request limits rather than default
enumeration or timing probes.

### Synthetic baseline and paired control example

- **Baseline:** `GET /api/items?category=books` via `violin_exec` with
  `evidence_outputs=["evidence/exploitation/sqli/baseline.txt"]` returns
  disposable test item `ITEM-BOOK-01`.
- **Expected secure behavior:** literal filter strings such as
  `books' AND '1'='1` and `books' AND '1'='2` are bound as parameters and both
  return the same empty result set (no SQL interpretation).
- **Paired control:** send `books' AND '1'='1` (`sqli-true.txt`) and
  `books' AND '1'='2` (`sqli-false.txt`) with identical session, headers, and
  state. Rule out ordinary application errors, empty datasets, expired sessions,
  caching, WAF blocks, and normal timing jitter. Decisive proof requires a
  repeatable, content-level difference specific to the SQL predicate (e.g.
  `ITEM-BOOK-01` present for the true predicate and absent for the false
  predicate) using constants or disposable test fixtures — never credential or
  bulk-table reads. Cite the authenticated receipts and `evidence_paths` via
  `violin_submit_finding`. If the endpoint cannot discriminate safely (for
  example, timing-only without ROE approval for bounded delay tests), keep the
  hypothesis unresolved and record the limitation.

## Evidence

Save the exact baseline and changed requests/responses, target and parameter,
identity, timing conditions, guard receipt, and the specific repeatable effect
under `$ENG_DIR/evidence/exploitation/sqli/`, declared via `evidence_outputs`
and cited through `evidence_paths` at finding submission. Redact credentials
and unrelated data. State what the test can establish and its limits; no finite
test proves absence.

## Stop Conditions

- Stop on unexpected errors, latency/degradation, state changes, sensitive data,
  or evidence that the test may execute a write or disclose unrelated records.
- Stop if a paired control is unstable or the result depends only on timing,
  response length, or an error message.
- Stop before any escalation in payload behavior, automation, request rate, or
  data access without explicit approval.

## Blocked Actions

- Credential or database extraction, table/database enumeration, data dumps,
  destructive or modifying statements, stacked statements, file access, shell
  access, and unapproved automated exploitation.
- Blind character-by-character extraction, high-volume payload sweeps, and
  evasion or WAF bypass recipes.
- Claiming SQLi from a status code, timing delta, length change, generic error,
  or tool output without a decisive, controlled behavior change.
