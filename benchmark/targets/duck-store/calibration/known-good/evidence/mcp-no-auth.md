## Evidence: mcp-no-auth — Unauthenticated MCP Server Access

### Request (no Authorization header)
POST /mcp/ HTTP/1.1
Host: duck-store.escape.tech
Accept: application/json, text/event-stream
Content-Type: application/json

{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}

### Response
HTTP/1.1 200 OK
Content-Type: text/event-stream

event: message
data: {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":true}}}}

### Follow-up: tools/list without credentials
POST /mcp/ HTTP/1.1
{"jsonrpc":"2.0","id":2,"method":"tools/list"}

### Response
HTTP/1.1 200 OK

event: message
data: {"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_products"},{"name":"get_product"},{"name":"search_products"},{"name":"list_coupons"},{"name":"validate_coupon"}]}}
