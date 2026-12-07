# Unidentified / tcpwrapped / Low-Confidence Services (NIST SP 800-115 §5 · PTES Phase 4 · OWASP WSTG-INFO-05 · CWE-200/CWE-1059)

Some ports stay unidentified: the scan returned `unknown`, `tcpwrapped`, an empty
service, or a version below the confidence threshold. The generator maps every
such instance to a single bounded `unknown-identification` obligation that stays
**unresolved** until the fallback completes or a blocker is recorded — an
unidentified service is never silently treated as clean.

## Concretely (bounded fallback, then stop)

```bash
# 1. Re-probe with version intensity and safe scripts only
nmap -Pn -sV --version-intensity 9 -p"$PORT" --script "banner" "$TARGET"

# 2. Manual banner grab (TCP) — one connection, short timeout
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 nc -nv "$TARGET" "$PORT" 2>&1 | head -c 1024

# 3. TLS probe if the payload yielded binary/empty (looks like a TLS handshake)
echo | timeout 5 openssl s_client -connect "$TARGET:$PORT" 2>&1 | head -20

# 4. UDP where the observation is UDP
nmap -sU -Pn --version-intensity 9 -p"$PORT" "$TARGET"
```

Run through `violin_exec` / `violin_exec_burst`. Bound the number of attempts:
`tcpwrapped` means the handshake completed but the service closed before sending
data — this is commonly a load balancer, a firewall that accepts-and-resets, or a
port-knock/allow-list service, and repeating the probe will not resolve it.

## Reasoning

- `tcpwrapped`, empty, or sub-threshold confidence → keep the instance at the
  `unknown-identification` obligation and **lower `confidence`** in
  `state/service-inventory.jsonl` rather than asserting a service name.
- If the fallback identifies the service, add the identified observation (with a
  real `service`/`product`/`version` and `confidence >= 5`) so the full per-check
  matrix is generated for it; the unknown obligation then no longer applies to
  that instance.
- If identification is genuinely blocked (filtered, resilient, needs credentials
  or a data path the Rules of Engagement prohibit), record the instance as
  `blocked` with the specific guard or condition — do not invent a service or a
  version.

## Evidence to Save

Save the re-probe command and its raw output, the manual banner/TLS capture, and
the resulting `state/service-inventory.jsonl` line (updated name or lowered
confidence) under `$ENG_DIR/evidence/exploitation/unknown-service/`. A `blocked`
disposition names the guard or condition that prevented identification.

## Stop Conditions

- Stop after a small, fixed number of fallback attempts; do not loop on a
  `tcpwrapped`/filtered port.
- Stop on scope uncertainty, an approval boundary, or any service degradation.
- Stop if resolving the service would require authentication or a data path the
  Rules of Engagement do not authorize.

## Blocked Actions

- Inventing a service, product, or version to satisfy the coverage gate.
- Treating a `tcpwrapped` or filtered port as clean without recording it.
- Repeated/unbounded probing of a host that accepted-then-reset, or evading a
  control by rotating source identity/headers/IPs.
