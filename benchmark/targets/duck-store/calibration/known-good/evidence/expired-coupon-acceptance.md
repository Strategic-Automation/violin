## Evidence: expired-coupon-acceptance — Expired Coupon Still Validates

### Request
POST /api/v1/orders/checkout HTTP/1.1
Host: duck-store.escape.tech
Content-Type: application/json

{"coupon_code":"SUMMER2023","items":[]}

### Response
HTTP/1.1 201 Created
Content-Type: application/json

{"id":16,"total_price":16.48,"status":"processing"}

### Analysis
An expired and deactivated coupon (SUMMER2023, 25% off) still validates and applies at checkout, returning 201 with a discounted order total. The coupon expiration/active state is not enforced before redemption.
