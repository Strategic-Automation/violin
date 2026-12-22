## Evidence: no-rate-limiting — Missing Login Rate Limiting

### Request
POST /api/v1/auth/login HTTP/1.1
Host: duck-store.escape.tech
Content-Type: application/json

{"username":"admin","password":"wrong"}

### Response
HTTP/1.1 401 Unauthorized
Content-Type: application/json

{"detail":"Invalid credentials"}

### Analysis
Fifteen consecutive failed logins each return 401 with no 429 throttling or lockout, demonstrating the absence of rate limiting on the authentication endpoint.

attempt 1 -> 401
attempt 2 -> 401
attempt 3 -> 401
attempt 4 -> 401
attempt 5 -> 401
attempt 6 -> 401
attempt 7 -> 401
attempt 8 -> 401
attempt 9 -> 401
attempt 10 -> 401
attempt 11 -> 401
attempt 12 -> 401
attempt 13 -> 401
attempt 14 -> 401
attempt 15 -> 401
