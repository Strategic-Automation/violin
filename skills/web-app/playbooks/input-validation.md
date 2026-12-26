# Improper Input Validation — Playbook

## Vulnerability Description

**OWASP:** A03:2021 — Injection (input validation as root cause)
**CWE:** CWE-20 (Improper Input Validation), CWE-1287 (Improper Validation of Specified Type of Input)

Improper input validation encompasses a wide range of flaws where the application fails to validate user-supplied input for correctness, type, range, format, or boundary limits. This includes file upload flaws, boundary value issues, missing encoding validation, and type coercion bugs.
---

## Types

| Type | Description | Examples |
|------|-------------|----------|
| **Upload Size Bypass** | Application enforces file size limit client-side but not server-side | Intercept upload, modify Content-Length or chunk size |
| **Upload Type Bypass** | File extension/MIME check is done client-side or via weak server regex | Double extension, magic byte mismatch, MIME type override |
| **Missing Encoding** | Application accepts dangerous encodings (UTF-7, UTF-16, malformed UTF-8) | UTF-7 XSS (`+ADw-script+AD4-`), overlong UTF-8 sequences |
| **Boundary/Bounds Errors** | No validation on numeric ranges (min/max) | Zero stars (0 rating), negative quantity, overflow values |
| **Type Coercion** | Weak typing allows unexpected input types | String where number expected (SQLi/NoSQLi), array where string expected |
| **Empty/Null Input** | Missing validation on required fields | Empty username/password accepted, null values bypassing checks |
| **Repeated Registration** | Same data can be registered multiple times | Duplicate email/username allowed, parallel registration |
| **Clock Manipulation** | Application uses client-supplied timestamps | Expired coupons usable by manipulating system clock |

---

## Detection

### Upload Size Bypass

```bash
# 1. Check if file size is validated server-side
# Create a file just under the limit, then modify Content-Length
dd if=/dev/zero bs=1024 count=200 > payload.bin  # 200KB

# Upload normally first
curl -X POST "https://target.com/api/files/upload" \
  -F "file=@payload.bin"

# 2. Bypass client-side size limit by sending chunked/truncated upload
# Intercept with proxy and modify Content-Length to smaller value

# 3. Try uploading empty file
touch empty.txt
curl -X POST "https://target.com/api/files/upload" \
  -F "file=@empty.txt"
```

### Upload Type Bypass

```bash
# 1. Double extension bypass
echo 'test' > test.txt
curl -X POST "https://target.com/api/files/upload" -F "file=@test.txt;filename=test.txt.html"

# 2. Magic byte trick — prepend valid bytes to exploit file
printf '\x89PNG\r\n\x1a\n' > payload.html  # PNG magic header
echo '<script>alert(1)</script>' >> payload.html
curl -X POST "https://target.com/api/files/upload" -F "file=@payload.html"

# 3. MIME type override — modify Content-Type header
curl -X POST "https://target.com/api/files/upload" \
  -H "Content-Type: image/png" \
  --data-binary '@exploit.php'

# 4. Null byte in filename
curl -X POST "https://target.com/api/files/upload" \
  -F "file=@test.txt;filename=exploit.php%00.txt"
```

### Boundary / Bounds Testing

```bash
# Test numeric fields at boundaries
# Rating: 0 (minimum boundary)
curl -X POST "https://target.com/api/feedbacks" \
  -H "Content-Type: application/json" \
  -d '{"comment":"test","rating":0}'

# Rating: 6+ (over maximum)
curl -X POST "https://target.com/api/feedbacks" \
  -H "Content-Type: application/json" \
  -d '{"comment":"test","rating":999}'

# Quantity: negative
curl -X POST "https://target.com/api/basket/add" \
  -H "Content-Type: application/json" \
  -d '{"productId":1,"quantity":-1}'

# Quantity: overflow
curl -X POST "https://target.com/api/basket/add" \
  -H "Content-Type: application/json" \
  -d '{"productId":1,"quantity":9999999999}'
```

### Empty / Null Input Testing

```bash
# Empty required fields
curl -X POST "https://target.com/api/Users" \
  -H "Content-Type: application/json" \
  -d '{"email":"","password":"","passwordRepeat":""}'

# NULL values
curl -X POST "https://target.com/api/Users" \
  -H "Content-Type: application/json" \
  -d '{"email":null,"password":null,"passwordRepeat":null}'

# Missing fields
curl -X POST "https://target.com/api/Users" \
  -H "Content-Type: application/json" \
  -d '{}'
```

### Clock Manipulation

```bash
# Test if server uses client-supplied timestamps for expiry decisions
# 1. Try using an expired coupon with modified timestamp
curl -X POST "https://target.com/api/coupon/apply" \
  -H "Content-Type: application/json" \
  -d '{"coupon":"EXPIRED2023","timestamp":1893456000}'  # Future unix timestamp

# 2. Check if expiry check uses server time (should) or client-provided time (vulnerable)
# Submit request with and without timestamp parameter
```

---

## Safe Proof of Concept

```bash
# Safe: Demonstrate rating boundary bypass
curl -X POST "https://target.com/api/feedbacks" \
  -H "Content-Type: application/json" \
  -d '{"comment":"Boundary PoC - rating 0","rating":0}' -w "\nHTTP: %{http_code}"
# If 201 Created and rating shows 0 → boundary validation missing

# Safe: Demonstrate upload type bypass with benign file
printf '\x89PNG\r\n\x1a\n<html>' > benign_poc.html
curl -X POST "https://target.com/api/files/upload" \
  -F "file=@benign_poc.html" -w "\nHTTP: %{http_code}"
```

**Safe PoC rules:** Upload only benign test files. Do not upload malicious scripts. Revert any state changes (delete uploaded test files).

---

## Evidence

```
**Vulnerability:** Improper Input Validation — Upload Size Bypass
**URL:** https://target.com/api/files/upload
**Type:** File Size Limit Not Enforced Server-Side

**Request:** POST /api/files/upload with 200KB file (stated limit: 100KB)
**Response:** 201 Created — file accepted
**Proof:** File larger than limit was stored on server

**Remediation:** Enforce file size limits server-side. Validate before processing.
```

---

## Evidence to Save

- Tool output → `$ENG_DIR/evidence/exploitation/input-validation/<finding>.*`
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
| **Server-side validation** | Never trust client-side validation — enforce all limits server-side |
| **Whitelist file types** | Reject by extension whitelist, not MIME-type blacklist |
| **Validate all boundaries** | Check min/max for all numeric fields (ratings 1-5, quantities ≥ 1) |
| **Reject empty/null input** | Validate required fields before processing |
| **Use server time for expiry** | Always use server timestamp for expiry/validity checks — ignore client-supplied timestamps |
| **Canonicalize filenames** | Resolve `..`, null bytes, and alternate encodings before validation |

---
