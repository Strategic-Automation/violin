## Evidence: negative-price — Negative Product Price Accepted

### Request
POST /api/v1/admin/products HTTP/1.1
Host: duck-store.escape.tech
Authorization: Bearer eyJ......oken
Content-Type: application/json

{"name":"Negative Duck","price":-9.99,"description":"test"}

### Response
HTTP/1.1 201 Created
Content-Type: application/json

{"id":99,"name":"Negative Duck","price":-9.99}
