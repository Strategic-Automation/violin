# Cryptographic Issues — Playbook

## Vulnerability Description

**OWASP:** A02:2021 — Cryptographic Failures
**CWE:** CWE-327 (Use of a Broken or Risky Cryptographic Algorithm), CWE-328 (Reversible One-Way Hash), CWE-311 (Missing Encryption of Sensitive Data)

Cryptographic issues encompass weak or missing cryptography: unsalted/weak password hashing, predictable pseudorandom number generation, hardcoded keys, insufficient entropy, reversible obfuscation, and forged tokens/credentials.
---

## Types

| Type | Description | Indicators |
|------|-------------|------------|
| **Weak Password Hashing** | Unsalted or fast hashes (MD5, SHA1, SHA256) used for passwords | 32/40/64-char hex in database dumps; `< 100ms` hash computation |
| **Predictable Tokens** | Reset tokens, session tokens, or coupons generated from predictable data | Timestamp-based, sequential, user-ID-derived tokens |
| **Hardcoded Secrets** | Encryption keys, API secrets, or signing keys embedded in source code | Strings matching key patterns in JS bundles, config files, backups |
| **Insufficient Entropy** | Random values generated with `Math.random()` or `rand()` | Same values observed across restarts; pattern emerges in large sample |
| **Forged Coupons/Codes** | Discount codes, gift cards, or promo codes are guessable or signed with weak integrity check | Coupon format reveals pattern; simple checksum (XOR, CRC) |
| **Reversible Obfuscation** | Base64, ROT13, XOR with static key used as "encryption" | Easily decoded client-side values |
| **Weak JWT Signing** | JWT signed with weak algorithm, empty secret, or public key confusion | `alg: HS256` with guessable secret; `alg: none` accepted |

---

## Detection

### Password Hash Analysis

```bash
# Identify hash type from format/length
echo "0192023a7bbd73250516f069df18b500" | wc -c
# 32 chars → MD5
# 40 chars → SHA1
# 64 chars → SHA256
# 60 chars (starts with $2a/$2b/$2y) → bcrypt

# Check if hash is unsalted (same input = same hash)
# the hashes are unsalted — identical passwords = identical hashes

# Verify hash speed (fast = weak for passwords)
time python3 -c "import hashlib; print(hashlib.md5(b'test').hexdigest())"
# MD5: ~0.0001s → millions of attempts/second
# bcrypt: ~0.05s → thousands of attempts/second
```

### Token Predictability

```bash
# 1. Collect multiple tokens
for i in $(seq 1 10); do
  curl -s -X POST "https://target.com/api/reset-password" \
    -H "Content-Type: application/json" \
    -d '{"email":"test@test.com"}' | jq -r '.token'
done > tokens.txt

# 2. Check patterns
cat tokens.txt
# Timestamp-based: 1712345678, 1712345734...
# Sequential: a1, a2, a3... or f8d1, f8d2, f8d3...
# Base64 of email: dGVzdEB0ZXN0LmNvbQ==

# 3. Base64 decode tokens
cat tokens.txt | while read t; do
  echo "$t" | base64 -d 2>/dev/null && echo ""
done
```

### Coupon / Promo Code Weakness

```bash
# 1. Collect coupon codes from exposed files/sources
# Check for patterns: year-based (SAVE2024), length-based (8 chars alphanumeric)

# 2. Test coupon replay
curl -X POST "https://target.com/api/coupon/apply" \
  -H "Content-Type: application/json" \
  -d '{"coupon":"SAVE10","orderId":123}'
# Try same coupon again — if it works multiple times, no consumption tracking

# 3. Brute-force weak coupon patterns (short alphanumeric)
for a in {a..z}; do
  for b in {a..z}; do
    curl -s -X POST "https://target.com/api/coupon/apply" \
      -H "Content-Type: application/json" \
      -d "{\"coupon\":\"${a}${b}${a}${b}\"}" | grep -v "invalid" && echo "Found: $a$b$a$b"
  done
done
```

### Hardcoded Secret Discovery

```bash
# Search source code / JavaScript bundles for secret patterns
curl -s "https://target.com/main.js" | grep -oE '"[A-Za-z0-9+/=]{20,}"' | head -20

# Common patterns to search for in JS bundles:
# "secret", "key", "token", "password", "apiKey", "client_secret", "encryption_key"
curl -s "https://target.com/main.js" | grep -oiE '"(secret|key|token|password|api[Kk]ey|client.?secret|encryption)"' | sort -u

# Search in exposed config files
# "config.json", "appsettings.json", ".env", "config.js"
```

---

## Tools

| Tool | Usage | Notes |
|------|-------|-------|
| **hashid** | `hashid -m <hash>` | Identify hash type and hashcat mode |
| **hashcat** | `hashcat -m 0 -a 0 hash.txt rockyou.txt` | ⚠️ Only with explicit approval |
| **John the Ripper** | `john hash.txt --wordlist=rockyou.txt` | ⚠️ Only with explicit approval |
| **python3** | `hashlib`, `base64`, `hmac` | Manual crypto analysis |
| **jwt_tool** | `python3 jwt_tool.py <token>` | JWT signing analysis |
| **CyberChef** | Web UI for crypto encoding/decoding | Multi-format analysis |

---

## Safe Proof of Concept

```bash
# Safe: Demonstrate weak hash (extract and identify, DO NOT crack on production)
# Extract a password hash from a data exposure finding
HASH="0192023a7bbd73250516f069df18b500"
echo "Hash: $HASH"

# Safe: Demonstrate that a hardcoded secret exists (do not use it to access data)
curl -s "https://target.com/main.js" | grep -o '"[A-Za-z0-9+/=]\{20,50\}"' | head -5

# Safe: Demonstrate predictable token by showing timestamp correlation
TOKEN=$(curl -s -X POST "https://target.com/api/reset" -d '{"email":"test@test.com"}' | jq -r '.token')
echo "Token generation time: $(date)"
echo "Token: $TOKEN"
# If token starts with unix timestamp, decode and compare
```

**Safe PoC rules:**
- Never crack production password hashes without explicit written authorization
- Hardcoded secrets should be reported but NOT used to access production data
- Predictable tokens should be demonstrated with test accounts only

---

## Evidence

```
**Vulnerability:** Cryptographic Issue — Weak Password Hashing
**URL:** https://target.com/api/Users (data exposure via SQLi)

**Hash Algorithm:** MD5 (unsalted, 0.0001s per hash)
**Hash Example:** 0192023a7bbd73250516f069df18b500

**Impact:** Fast hash allows offline cracking of all user passwords.
**Risk:** Admin password cracked in < 1 second (value: "admin123")

**Remediation:** Replace MD5/SHA1 with bcrypt, scrypt, or argon2.
```

---

## Evidence to Save

- Tool output → `$ENG_DIR/evidence/exploitation/cryptographic-issues/<finding>.*`
- Screenshots (if applicable) → `$ENG_DIR/evidence/exploitation/screenshots/`
- Request/response pairs → `$ENG_DIR/evidence/exploitation/http/`

---

## Remediation

| Measure | Description |
|---------|-------------|
| **Strong password hashing** | Use bcrypt (cost ≥ 10), scrypt, or argon2id — never MD5, SHA1, or unsalted SHA256 |
| **Cryptographically secure PRNG** | Use `crypto.randomBytes()` (Node), `secrets.randbits()` (Python), `SecureRandom` (Java) for tokens |
| **No hardcoded secrets** | Store keys in secrets manager (Vault, AWS Secrets Manager, env vars) — never in code |
| **Signed coupons/codes** | Use HMAC-SHA256 to sign coupon codes — verify signature server-side before applying |
| **JWT signing** | Use strong asymmetric keys (RS256/ES256) — never `alg: none` or weak symmetric secrets |
| **Token entropy** | Minimum 128 bits of entropy (16+ bytes via CSPRNG) for reset tokens, session IDs |
|| **Rate-limit crypto operations** | Limit password hash verification, token generation attempts per user/IP |

## Stop Conditions
- Generic baseline — see `skills/pentest/references/shared-safety.md` §Generic Stop Conditions (pause on unexpected behavior, scope breach, or WAF/IDS trip).

## Blocked Actions

| Action | Risk |
|--------|------|
| **Cracking production password hashes without authorization** | Account compromise, legal liability |
| **Decrypting production data without authorization** | Data breach |
| **Using discovered API keys/secrets to access external services** | Scope violation, service abuse |
| **Weakening security controls "to prove a point"** | System integrity violation |

---
