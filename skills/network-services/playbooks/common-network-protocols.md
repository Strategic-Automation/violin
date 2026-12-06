# Common Network Protocol Services (NIST SP 800-115 §5 · PTES Phase 4/5 · OWASP WSTG · CWE-1392/CWE-287/CWE-306)

Protocol-specific service checks for the services most often exposed: file,
remote-admin, mail, and database listeners. Each check is bounded and paired with
a control where a positive is claimed. Record one `state/service-inventory.jsonl`
observation per `(host, transport, port)` before running the check.

## SMB / NetBIOS (445/139) — CWE-200/CWE-306

```bash
# Primary: netexec (successor to crackmapexec)
nxc smb "$TARGET" --shares --sessions -u '' -p ''
# Fallback: enum4linux-ng
enum4linux-ng -A "$TARGET" -oJ "$ENG_DIR/evidence/exploitation/common-network-protocols/smb.json"
# Fallback: smbclient (null session)
smbclient -N -L "//$TARGET"
```

A null/guest session that lists real shares or sessions is the candidate; a
failed anonymous bind is a bounded negative. Directory-service trust and
permissions delegate to `identity-auth` and
`skills/pentest/references/directory-services.md`.

## SSH (22) — CWE-287/CWE-521

```bash
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o PreferredAuthentications=none "$TARGET"
ssh-audit "$TARGET"   # algorithm/cipher posture; fallback: nmap --script ssh2-enum-algos
```

Assess offered auth methods and weak algorithms. Never submit username/password
guesses here: credential testing is gated and must be recorded as `blocked` when
not authorized (see Stop Conditions).

## RDP (3389) — CWE-287/CWE-306

```bash
nmap -Pn -p3389 --script rdp-enum-encryption,rdp-ntlm-info "$TARGET"
xfreerdp /v:"$TARGET" /cert:ignore +auth-only 2>&1 | head   # fallback probe
```

NLA/encryption findings are candidates; interactive or credential work is out of
this playbook.

## Databases — PostgreSQL (5432), MySQL (3306), MSSQL (1433), MongoDB (27017), Redis (6379), Elasticsearch (9200)

```bash
# Redis: is auth enforced? (INFO works only when unauthenticated)
redis-cli -h "$TARGET" INFO server 2>&1 | head
nmap -Pn -p5432,3306,1433,27017,6379,9200 --script "pgsql-brute,mysql-info,mongodb-info,http-title" "$TARGET"
# Fallback for pg when nmap scripts are unavailable:
psql "host=$TARGET port=5432 connect_timeout=3" -c 'select 1' 2>&1 | head
```

Unauthenticated `INFO`/version output from Redis, Elasticsearch, or MongoDB is a
real candidate. Unauthenticated admin reachability of PostgreSQL/MySQL/MSSQL is a
candidate only with a demonstrated protected effect, not a bare `200`/banner.

## Mail — SMTP (25/587), IMAP (143), POP3 (110)

```bash
nmap -Pn -p25,587,143,110 --script "smtp-open-relay,smtp-enum-users,imap-capabilities,pop3-capabilities" "$TARGET"
```

Open relay and user-enumeration results are candidates; user enumeration that
enumerates real accounts needs a control (a known-nonexistent user) to be
decisive.

## Evidence to Save

Save exact commands, raw tool output, the paired control, and the derived
`state/service-inventory.jsonl` observations under
`$ENG_DIR/evidence/exploitation/common-network-protocols/`. For any candidate,
cite the auth context (anonymous vs authenticated) and the observed effect.

## Stop Conditions

- Stop on scope uncertainty, an approval boundary, lockout, throttling, or any
  service degradation; record the blocker.
- Stop before any credential, spray, or lockout-sensitive action that the Rules
  of Engagement do not explicitly authorize.
- Stop when a candidate depends on naming a real account, share, or database
  whose ownership/authorization is unknown.

## Blocked Actions

- Password guessing, brute force, or spray against any protocol (hydra, medusa,
  `*-brute` NSE) unless the Rules of Engagement explicitly authorize it.
- Destructive database operations, `FLUSHALL`, or writing to a target store.
- Reporting an unauthenticated banner or `200` as a finding without a
  demonstrated protected effect.
