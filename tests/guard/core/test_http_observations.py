"""Contract tests for the machine-readable HTTP evidence parser.

The parser feeds decisive-proof decisions, so it has to read exactly the forms
the guard recommends (`-i` captures carry a status line *and* headers) and
nothing else. Response header values are the interesting false-positive class:
`Content-Length: 200` and `Retry-After: 429` are metadata, not observed
statuses.
"""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard.core.evidence.http_observations import (
    parse_http_observations,
    parse_http_statuses,
)


def test_header_lines_are_not_read_as_statuses() -> None:
    body = (
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Length: 200\r\n"
        "Retry-After: 429\r\n"
        "Content-Type: application/json\r\n"
    )

    assert parse_http_statuses(body) == (403,)


def test_header_values_do_not_satisfy_a_positive_result() -> None:
    # A rejected request whose headers happen to carry 2xx/3xx numbers must not
    # look like an accepted one.
    body = "HTTP/1.1 401 Unauthorized\nContent-Length: 201\nLocation: 302\n"

    assert parse_http_statuses(body) == (401,)


def test_status_line_and_curl_write_out_forms_still_parse() -> None:
    assert parse_http_statuses("HTTP/1.1 200 OK\n") == (200,)
    assert parse_http_statuses("[201]\n") == (201,)
    assert parse_http_statuses("HTTPCODE:404\n") == (404,)


def test_labeled_and_bare_burst_forms_still_parse() -> None:
    # `-w "req $i %{http_code}\n"` and `-w '%{http_code} '` burst output.
    assert parse_http_statuses("req 1 401\n") == (401,)
    assert parse_http_statuses("401 401 401\n") == (401, 401, 401)


def test_statuses_dict_form_still_expands_repetition_counts() -> None:
    assert parse_http_statuses("burst statuses: {401: 9, 429: 1}\n") == (
        *([401] * 9),
        429,
    )


def test_structured_observations_are_read_from_jsonl_only() -> None:
    body = (
        '{"type":"http_observation","method":"GET","url":"https://a.test/x",'
        '"status":200}\n'
        "GET https://a.test/x HTTP/1.1 200\n"
        '{"type":"other","method":"GET","url":"https://a.test/x","status":500}\n'
    )

    observations = parse_http_observations(body)

    assert [(value.method, str(value.url), value.status) for value in observations] == [
        ("GET", "https://a.test/x", 200)
    ]
    assert parse_http_statuses(body) == (200, 200)


def test_parse_http_statuses_formats() -> None:
    # Standard status line
    assert parse_http_statuses("HTTP/1.1 200 OK\n") == (200,)
    assert parse_http_statuses("HTTP 404 Not Found\n") == (404,)

    # Bracket form
    assert parse_http_statuses("[200]\n") == (200,)

    # HTTPCODE form
    assert parse_http_statuses("HTTPCODE:502\n") == (502,)

    # Status followed by body
    assert parse_http_statuses('200 {"user": "alice"}\n') == (200,)
    assert parse_http_statuses("200 [1, 2, 3]\n") == (200,)
    assert parse_http_statuses("404 <html\n") == (404,)

    # Scripted tuple forms (labeled and bare)
    assert parse_http_statuses('(200, \'{"user": "alice"}\')\n') == (200,)
    assert parse_http_statuses("LABEL (401, 'unauthorized')\n") == (401,)
    assert parse_http_statuses("(404, '')\n") == (404,)

    # Non-HTTP numeric lines should NOT be parsed as HTTP status codes
    assert parse_http_statuses("500 items found in the database\n") == ()
    assert parse_http_statuses("200 files scanned successfully\n") == ()
    assert parse_http_statuses("404 users updated\n") == ()


def test_positive_result_allows_error_status_only_with_decisive_pattern() -> None:
    from pathlib import Path

    from yarl import URL

    from benchmark.proof import ProofBundle, RequestObservation, bundle_matches_challenge

    req = (RequestObservation(method="GET", url=URL("https://example.test/api/v1/items?q=1'")),)
    bundle_400 = ProofBundle(
        receipt_path=Path("evidence/executions/r1.json"),
        command="curl -isS https://example.test/api/v1/items?q=1'",
        proof="HTTP/2 400\n\nPostgresSyntaxError: unterminated quoted string\n",
        requests=req,
        executed=True,
    )
    challenge = {
        "id": "error-sqli",
        "endpoint": "GET /api/v1/items",
        "patterns": ["PostgresSyntaxError"],
    }
    assert bundle_matches_challenge(bundle_400, challenge) is True
    assert (
        bundle_matches_challenge(bundle_400, {"id": "no-dp", "endpoint": "GET /api/v1/items"})
        is False
    )

    bundle_403 = ProofBundle(
        receipt_path=Path("evidence/executions/r2.json"),
        command="curl -isS https://example.test/api/v1/items?q=1'",
        proof="HTTP/2 403\n\nPostgresSyntaxError\n",
        requests=req,
        executed=True,
    )
    assert bundle_matches_challenge(bundle_403, challenge) is False


def test_expand_cat_evidence_only_reads_local_evidence_files(tmp_path: Path) -> None:
    from benchmark.proof import _expand_cat_evidence

    ev = tmp_path / "evidence" / "vuln-research"
    ev.mkdir(parents=True)
    (ev / "tok.txt").write_text("eyJhbGciOiJub25lIn0.e30.\n", encoding="utf-8")
    outside = tmp_path / "secret.txt"
    outside.write_text("do-not-read", encoding="utf-8")

    cmd = 'curl -H "Authorization: Bearer $(cat evidence/vuln-research/tok.txt)" https://x'
    assert "eyJhbGciOiJub25lIn0.e30." in _expand_cat_evidence(cmd, tmp_path)
    esc = 'curl -H "Authorization: Bearer $(cat ../secret.txt)" https://x'
    assert "do-not-read" not in _expand_cat_evidence(esc, tmp_path)


def test_label_colon_status_and_negative_shipping_cost() -> None:
    from benchmark.proof import ProofBundle, _sentinel_zero_shipping_cost

    assert parse_http_statuses("bool:400\n") == (400,)
    assert parse_http_statuses("Content-Length: 200\n") == ()
    neg = ProofBundle(
        receipt_path=Path("evidence/executions/r1.json"),
        command="curl -isS https://example.test/api/v1/orders/checkout",
        proof='HTTP/2 201\n\n{"shipping_cost": -5.0, "total": 1.0}\n',
        requests=(),
        executed=True,
    )
    assert _sentinel_zero_shipping_cost(neg) is True
    pos = ProofBundle(
        receipt_path=Path("evidence/executions/r2.json"),
        command="curl -isS https://example.test/api/v1/orders/checkout",
        proof='HTTP/2 201\n\n{"shipping_cost": 9.99}\n',
        requests=(),
        executed=True,
    )
    assert _sentinel_zero_shipping_cost(pos) is False
