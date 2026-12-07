# Service Enumeration & Version Research (NIST SP 800-115 §4-5 · PTES Phase 4 · OWASP WSTG-INFO · CWE-200/CWE-1059)

Discovery, service identification, and vulnerability analysis are complementary
technical activities (NIST SP 800-115). A port that responds is not a finding:
identification produces a *candidate*, and only a bounded, evidence-backed test
promotes it. Record every host/service in `state/service-inventory.jsonl` so the
VULN_RESEARCH close gate derives a disposition for every applicable check.

## Concretely

TCP and UDP are separate surfaces; scan and record both when the Rules of
Engagement allow it. Prefer one tool, then use a fallback if it is missing.

```bash
# Primary: Nmap service/version detection (TCP top ports, then full range)
nmap -sS -sV -Pn --version-intensity 7 -oA "$ENG_DIR/evidence/recon/active/nmap-tcp" "$TARGET"
nmap -p- --min-rate 1000 -oA "$ENG_DIR/evidence/recon/active/nmap-allports" "$TARGET"
nmap -sU --top-ports 200 -oA "$ENG_DIR/evidence/recon/active/nmap-udp" "$TARGET"

# Fallback when nmap is absent (netcat banner grab, bounded)
for p in 22 80 443 445 3306 5432 6379; do
  printf '' | nc -nv -w2 "$TARGET" "$p" 2>&1 | head -c 512
done

# Fallback when nc is absent: bash /dev/tcp (single port, no version detection)
timeout 3 bash -c "exec 3<>/dev/tcp/$TARGET/443" && echo "open 443"
```

Route each scan through `violin_exec` / `violin_exec_burst` so scope, phase, and
approval gates apply; save `-oA` output under
`$ENG_DIR/evidence/exploitation/service-enumeration/` for the per-service
obligations that follow. Host-local preparation may use `terminal`.

## Version-resolution reasoning (not bare CVE keyword matching)

When a product/version banner is recovered, resolve exposure by **affected
version range**, not by grepping a CVE feed for the product name:

1. Capture the exact product and version string from `nmap -sV`
   (`product`/`version`/`extrainfo`).
2. For each candidate advisory, decide whether the observed version falls inside
   the advisory's `affected` range (compare using the vendor's version scheme,
   including pre-release and backport suffixes — distro backports may carry the
   fix without a version bump).
3. Only a version inside the affected range, corroborated by an authoritative
   advisory, is a candidate; a banner that merely names the product is not.
4. Where the version string is ambiguous or truncated, record it as
   low-confidence and follow `playbooks/unknown-service.md` rather than guessing.

Record the observed version, the advisory source URL and its affected range, and
the range comparison. Bare CVE keyword matches are blocked (see below).

## Delegation

Enumeration stops at characterisation. Once a service is identified, hand the
application-layer flaw to its owner: HTTP/HTTPS to `web-app`/`api-testing`,
authentication or directory identity to `identity-auth`, and cloud/container/host
configuration to `misconfig`. Do not repeat those specialists' techniques here.

## Evidence to Save

Save raw scanner output (`nmap -oA`), the banner captures, the parsed version
strings, the advisory URL and the affected-range comparison, and the
`state/service-inventory.jsonl` observations under
`$ENG_DIR/evidence/exploitation/service-enumeration/`. Each obligation's
disposition cites the exact artifact and the range reasoning.

## Stop Conditions

- Stop on scope uncertainty, an approval boundary, throttling, or service
  degradation; record the blocker and ask the operator.
- Stop before widening the port range, increasing `--min-rate`, or moving to
  intrusive scripts beyond the written rules.
- Stop promoting a service to a finding once the observed version is outside the
  advisory range or the version string is ambiguous.

## Blocked Actions

- Blanket vulnerability scans, full-range sweeps, or exploit modules outside the
  approved scope and rate.
- Turning a host-local fallback (raw `nc`, `/dev/tcp`) into an unbounded scanner.
- Reporting a CVE from a keyword/text match without an in-range version.
- Re-deriving web/API/identity findings already owned by another specialist.
