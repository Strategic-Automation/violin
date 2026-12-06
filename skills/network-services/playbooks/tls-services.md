# TLS/SSL Service Configuration (NIST SP 800-52r2 · OWASP WSTG-CRYP-01 · CWE-327/CWE-326/CWE-295/CWE-298)

Transport-configuration checks for services that speak TLS/SSL, whether the port
is conventionally TLS (443, 8443, 636, 993, 995, 5671, 5986, 6443, 8883, …) or a
service where the scan flagged TLS. The applicable obligation is
`tls-configuration`; record the observation with `"tls": true` so the coverage
gate includes it.

## Concretely

```bash
# Primary: testssl.sh (no target credentials needed)
testssl.sh --quiet --color 0 "$TARGET:$PORT" > "$ENG_DIR/evidence/exploitation/tls-services/testssl-$PORT.txt"
# Fallback: sslscan
sslscan --no-color "$TARGET:$PORT" > "$ENG_DIR/evidence/exploitation/tls-services/sslscan-$PORT.txt"
# Fallback: OpenSSL s_client (single handshake, saved)
echo | openssl s_client -connect "$TARGET:$PORT" -servername "$HOST" 2>&1 \
  | tee "$ENG_DIR/evidence/exploitation/tls-services/s_client-$PORT.txt" | head -40
# Fallback: nmap when the above are absent
nmap -Pn -p"$PORT" --script ssl-enum-ciphers,ssl-cert "$TARGET"
```

Run through `violin_exec` / `violin_exec_burst` so scope and approval gates
apply; host-local file analysis may use `terminal`.

## Version-range reasoning (not bare CVE keyword matching)

TLS posture is reasoned about by **negotiated protocol/cipher, not a CVE string**:

1. Record the negotiated protocol versions (TLS 1.0/1.1 deprecated per
   NIST SP 800-52r2 and RFC 8996; 1.2 acceptable; 1.3 preferred) and whether
   weak ciphers (RC4, 3DES, NULL, export, CBC-only) are offered.
2. For protocol-library CVEs (OpenSSL, GnuTLS, matrixssl), compare the observed
   library version against the advisory's affected range before treating it as a
   candidate; a deprecated protocol version is a configuration finding in its own
   right, independent of any library CVE.
3. Certificates: reason about expiry, hostname/SNI coverage, chain of trust, and
   key/signature strength (CWE-295/CWE-298) from the parsed certificate, not from
   a keyword.
4. A weak-cipher or legacy-protocol result is a candidate only when corroborated
   by a successful handshake captured in the saved output.

## Delegation

This playbook covers **transport** configuration only. Once the TLS endpoint
resolves to an HTTP(S) application, delegate the application flaw (auth, access
control, injection) to `web-app` or `api-testing`; do not duplicate their
methods here.

## Evidence to Save

Save the full `testssl.sh`/`sslscan`/`s_client` output (or the `nmap` script
output), the parsed protocol/cipher lines, the certificate dump, and the
version-range comparison where a library CVE is claimed, under
`$ENG_DIR/evidence/exploitation/tls-services/`.

## Stop Conditions

- Stop on scope uncertainty, an approval boundary, or throttling; many servers
  rate-limit repeated handshakes.
- Stop before cipher enumeration loops that could exhaust a fragile service;
  bound the number of handshakes.
- Stop claiming a library CVE once the observed version is outside the advisory
  range or cannot be recovered.

## Blocked Actions

- Reporting a missing/weak cipher or an old protocol from a tool summary alone
  without the captured handshake that demonstrates it.
- Naming a CVE from a keyword or banner match without an in-range version.
- Re-testing the HTTP application surface owned by `web-app`/`api-testing`.
