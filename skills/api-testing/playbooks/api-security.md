# API Security Testing

Target-touching requests must use registered `violin_*` tools with scope,
phase, and approval gates. Map procedures to versioned OWASP references in
`skills/pentest/references/source-provenance.md`. HTTP status, schema visibility,
or a tool alert alone is not a confirmed vulnerability.

## Authorization and object access

Use two explicitly provisioned synthetic principals and known-owned fixtures.
For each endpoint, record route, method, caller role, object/tenant, operation,
and response content or effect. Compare an owner's allowed operation with a
non-owner's request for that same object. Use disposable fixtures for mutation
tests and restore them within the approved workflow. A low-privilege `200` is
not sufficient without protected content or an unauthorized effect.

For property-level authorization, submit only a harmless, reversible field on
a synthetic account. Compare the before/after state through an authoritative
read. Do not change roles, balances, ownership, or real user records as proof.
For excessive response data, identify the specific sensitive field, its owner,
why the caller cannot access it, and the response evidence; redact the value.

## GraphQL

Test authorization at the root and nested resolver for an owned fixture using
the same query as a non-owner. Preserve the query, roles, object ownership, and
relevant returned content. Introspection visibility, batching support, or HTTP
200 alone is not a finding. Test aliases, batching, subscriptions, persisted
queries, or federation only when the discovered surface actually supports them,
and only within the authorized request budget to compare per-operation
authorization. Avoid deep or recursive load queries. Record whether optional
features were absent, unsupported, or left untested and why.

Synthetic root-vs-nested resolver control (executed via `violin_exec` with
`evidence_outputs` and paired receipt):

- **Prerequisites:** synthetic principal A owns `invoice-A1` (containing inert
  canary `CANARY_A1`); synthetic principal B has no access to `invoice-A1`.
- **Owner control (A):** `POST /graphql` querying `project(id:"P1"){ invoices { id note } }`
  returns `invoice-A1` with `CANARY_A1`.
- **Cross-principal probe (B):** send the identical query as B. Expected secure
  behavior: `invoices` is denied or omits `invoice-A1`. Decisive impact: B's
  authenticated response body contains `invoice-A1` / `CANARY_A1`, saved to
  `$ENG_DIR/evidence/exploitation/api-security/gql-nested-b.txt` and cited with
  its authenticating receipt.

## Rate limits and resource controls

Follow the canonical bounded, authorized sampling rules in `skills/pentest/references/standards.md` §1.3 and `skills/pentest/playbooks/anti-automation.md`: stop on throttle, obtain approval before increasing rate, do not evade controls, and treat a bounded sample without throttling as a scoped observation rather than proof of universal absence.

## Endpoint and source reconciliation

When schemas or source are supplied, map `route × role × object/tenant ×
operation`; include source artifact path and revision, auth and tenant selection,
and the compared sibling handler family. Use this to identify test candidates,
then prove any issue with a guarded request and protected object/effect. Source
is not required for black-box coverage; record unavailable source as a limit,
not a failed test.

## Evidence

Save exact paired requests/responses, synthetic principal roles, fixture setup
and ownership, guard receipts, and authoritative state reads under
`$ENG_DIR/evidence/exploitation/api-security/`. Redact credentials and unrelated
data. State the tested operation, control, observed effect, request budget, and
limits of inference.

## Stop Conditions

- Stop on scope uncertainty, rate controls, unexpected state, service
  degradation, or exposure of real sensitive data.
- Stop before increasing concurrency, request rate, query cost, or mutation scope
  without approval.
- Stop if synthetic principals or known-owned fixtures are unavailable for an
  authorization claim.

## Blocked Actions

- Unbounded fuzzing, credential attacks, resource-exhaustion queries, real-user
  mutations, role/balance changes, and testing with data outside scope.
- Treating HTTP 200, introspection, a status-only response, or source-only
  evidence as proof of unauthorized access.
