# Security Misconfiguration — Playbook

## Vulnerability Description

**OWASP:** A05:2021 — Security Misconfiguration
**CWE:** CWE-16 (Configuration)

Security misconfiguration covers a wide range of flaws arising from improper system, application, or framework configuration. This includes missing security headers, debug/error exposure, deprecated endpoints left active, default configurations not hardened, unnecessary features enabled, and overly permissive cross-origin settings.
---

## Types

| Type | Description | Indicators |
|------|-------------|------------|
| **Missing Security Headers** | CSP, HSTS, X-Frame-Options, Permissions-Policy not set | Response header scan shows gaps |
| **Error Handling Over-Exposure** | Stack traces, debug info, or detailed error messages revealed | 500 errors with stack traces, verbose SQL errors |
| **Deprecated Interfaces** | Old API versions, debug endpoints, or legacy modules left accessible | `/api/v1/`, `/old/`, `/debug/`, `/test/` |
| **Default Configurations** | Default credentials, sample files, default settings unchanged | `/admin` with default creds, sample pages |
| **Directory Listing** | Server directory listing enabled | Index of / shown for directories without index.html |
| **Cross-Site Imaging (SVG Injection)** | SVG upload allowed without CSP or sandbox restriction | User-uploaded SVGs execute scripts in other users' browsers |
| **Unnecessary Features Enabled** | WebDAV, TRACE method, PUT method, or unused modules | `OPTIONS *` shows unnecessary HTTP methods |
| **Information Leakage via Headers** | Server version, framework version, tech stack in headers | `X-Powered-By: Express`, `Server: Apache/2.4.49` |
| **Unvalidated Redirects** | User-controlled redirect target not validated against an allowlist | `?redirect=http://evil.com`, `?next=//evil.com`, `Location: http://external` |

> **Open redirect testing lives in `skills/identity-auth/playbooks/redirects-unvalidated.md`** — open it
> via `skill_view(name="identity-auth")` whenever a redirect target is reachable. Any route that accepts
> a URL-ish parameter (`redirect`, `next`, `url`, `return`, `callback`, `dest`) is
> a candidate; the decisive proof is a `3xx` response with a `Location:` header
> whose host is outside the target's domain.

---

## Detection

### Security Headers Audit

```bash
# Security header check
curl -sI "https://target.com" | grep -iE "^(
  content-security-policy|
  strict-transport-security|
  x-frame-options|
  x-content-type-options|
  referrer-policy|
  permissions-policy|
  x-xss-protection|
  feature-policy|
  access-control-allow-origin|
  set-cookie
)" | sort

# Missing headers check
echo "Expected headers:"
for h in "content-security-policy" "strict-transport-security" "x-frame-options" \
  "x-content-type-options" "referrer-policy" "permissions-policy"; do
  if curl -sI "https://target.com" | grep -qi "$h"; then
    echo "  ✅ $h"
  else
    echo "  ❌ $h — MISSING"
  fi
done
```

### Deprecated Interface Discovery

```bash
# Common deprecated/legacy path patterns
for path in /api/v1 /api/v2 /old /legacy /deprecated /debug /test /sandbox \
  /beta /alpha /staging /dev /console /phpinfo.php /info.php /server-status; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com$path")
  echo "$path → $code"
done

# HTTP method discovery — check for enabled methods
curl -s -X OPTIONS "https://target.com/" -I | grep -i "allow:"
# Check for PUT, DELETE, PATCH, TRACE, CONNECT
```

### Error Handling Analysis

```bash
# Trigger errors at various endpoints
# Malformed JSON
curl -s "https://target.com/api/Products" -H "Content-Type: application/json" -d '{bad}'

# Invalid ID formats
curl -s "https://target.com/api/Products/abc"
curl -s "https://target.com/api/Products/../../../etc/passwd"

# Type mismatch
curl -s "https://target.com/api/Products?q[]=test"

# Missing parameters
curl -s "https://target.com/api/Products?id="
```

### Cross-Site Imaging (SVG)

```bash
# Test SVG upload
echo '<svg xmlns="http://www.w3.org/2000/svg">
  <script>alert(document.domain)</script>
</svg>' > test.svg

curl -X POST "https://target.com/api/files/upload" \
  -F "file=@test.svg" -w "\nHTTP: %{http_code}"

# Check if SVG is served with correct Content-Type
curl -sI "https://target.com/assets/uploads/test.svg" | grep -i "content-type"
```

---

## Tools

| Tool | Usage | Notes |
|------|-------|-------|
| **curl** | Manual header/endpoint testing | Primary tool |
| **nmap http-headers** | `nmap --script=http-headers target` | Batch header scan |
| **nmap http-methods** | `nmap --script=http-methods target` | HTTP method discovery |
| **nuclei** | `nuclei -t misconfiguration/` vs target | Automated misconfig scanning |
| **testssl.sh** | TLS/SSL configuration audit | TLS misconfiguration scan |

---

## Safe Proof of Concept

```bash
# Safe: Show missing security headers
curl -sI "https://target.com" | grep -iE "(content-security-policy|strict-transport-security)"
# Report which headers are missing — no exploitation needed

# Safe: Show directory listing
curl -s "https://target.com/ftp/" | grep -oE 'href="[^"]+"' | head -10
```

---

## Evidence

```
**Vulnerability:** Security Misconfiguration — Missing Content-Security-Policy Header
**URL:** https://target.com/
**Severity:** Medium

**Response Headers:**
  HTTP/1.1 200 OK
  X-Frame-Options: SAMEORIGIN
  X-Content-Type-Options: nosniff
  [Content-Security-Policy: MISSING]
  [Strict-Transport-Security: MISSING]
  [Referrer-Policy: MISSING]

**Impact:** XSS mitigation weakened, protocol downgrade possible, referrer leakage.
**Remediation:** Implement CSP, HSTS, Referrer-Policy, and Permissions-Policy headers.
```

## Evidence to Save

- Tool output → `$ENG_DIR/evidence/exploitation/security-misconfiguration/<finding>.*`
- Screenshots (if applicable) → `$ENG_DIR/evidence/exploitation/screenshots/`
- Request/response pairs → `$ENG_DIR/evidence/exploitation/http/`

---

## Stop Conditions
- Generic baseline — see `skills/pentest/references/shared-safety.md` §Generic Stop Conditions (pause on unexpected behavior, scope breach, or WAF/IDS trip).

## Blocked Actions
- Generic baseline — see `SOUL.md` §Session Continuity & Boundaries — Prohibited (destructive DB ops, exfiltration beyond PoC, persistence, lateral movement all prohibited there).

## Remediation

| Measure | Description |
|---------|-------------|
| **Security headers** | Implement CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **Disable directory listing** | Set `options -Indexes` (Apache) or disable `autoindex` (Nginx) |
| **Remove deprecated endpoints** | Decommission old API versions — do not leave accessible |
| **Disable debug in production** | Set `NODE_ENV=production`, `DEBUG=`, `app.debug=False` |
| **Custom error pages** | Replace stack traces with generic error messages (500, 404) |
| **Least privilege HTTP methods** | Disable PUT, DELETE, TRACE unless explicitly needed |
| **Regular configuration audits** | Automate security header and endpoint scanning in CI/CD |

---
