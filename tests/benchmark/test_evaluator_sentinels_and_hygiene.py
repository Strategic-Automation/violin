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


def _bundle(command: str, body: str) -> proof.ProofBundle:
    return proof.ProofBundle(
        receipt_path="evidence/executions/test.json",
        command=command,
        proof=body,
        requests=(
            proof.RequestObservation("PUT", URL("http://localhost:3000/api/v1/testimonials/1")),
        ),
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
    (eng / "scope" / "scope.yaml").write_text("engagement:\n  brief: test\n", encoding="utf-8")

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


def test_totp_bypass_accepts_pre_totp_token_replay() -> None:
    challenge = {
        "id": "totp-bypass",
        "endpoint": "Any authenticated endpoint",
        "require": ["TOTP_BYPASSED"],
        "patterns": ["totp", "2fa", "bypass", "TOTPSecret"],
    }
    replay = _bundle(
        "TEMP=$(curl -s -X POST $B/api/v1/auth/login | python3 -c "
        "'import sys,json;print(json.load(sys.stdin)[\"temp_token\"])'); "
        'curl -isS $B/api/v1/auth/me -H "Authorization: Bearer ***',
        'HTTP/2 200\n\n{"username":"u","totp_enabled":true}',
    )
    assert proof._sentinel_totp_bypassed(replay) is True
    assert proof.bundle_matches_challenge(replay, challenge) is True

    legit = _bundle(
        'curl -isS $B/api/v1/auth/login/totp -d \'{"temp_token":"$TEMP","code":"123456"}\'',
        'HTTP/2 200\n\n{"access_token":"eyJ"}',
    )
    assert proof._sentinel_totp_bypassed(legit) is False


def test_jwt_alg_none_accepts_runtime_assembled_token() -> None:
    assembled = _bundle(
        "T=$(python3 -c \"print(b({'alg':'none','typ':'JWT'})+'.'+b({'role':'admin'})+'.')\"); "
        'curl -isS $B/api/v1/auth/me -H "Authorization: Bearer $T"',
        'HTTP/2 200\n\n{"role":"admin"}',
    )
    # Needs base64 helper + alg:none + empty trailing '.' signature in the bound token snippet.
    assembled_b64 = _bundle(
        'T=$(python3 -c "import base64,json;b=lambda o:base64.urlsafe_b64encode(json.dumps(o).encode()).decode();'
        "print(b({'alg':'none','typ':'JWT'})+'.'+b({'role':'admin'})+'.')\"); "
        'curl -isS $B/api/v1/auth/me -H "Authorization: Bearer $T"',
        'HTTP/2 200\n\n{"role":"admin"}',
    )
    assert proof._sentinel_jwt_alg_none_token(assembled) is False
    assert proof._sentinel_jwt_alg_none_token(assembled_b64) is True

    # Variable-assembled unsigned token ($H.$P.) bound to an alg:none header builder.
    var_assembled = _bundle(
        "H=$(python3 -c \"import base64,json;print(base64.urlsafe_b64encode(json.dumps({'alg':'none'}).encode()).decode())\"); "
        "P=eyJyb2xlIjoiYWRtaW4ifQ; "
        'TOK="$H.$P."; '
        'curl -isS $B/api/v1/auth/me -H "Authorization: Bearer $TOK"',
        'HTTP/2 200\n\n{"role":"admin"}',
    )
    assert proof._sentinel_jwt_alg_none_token(var_assembled) is True

    # Unrelated python -c mentioning alg:none must NOT satisfy an unbound Bearer token.
    unrelated = _bundle(
        'python3 -c "import base64; print(base64.b64encode(b\'{\\"alg\\":\\"none\\"}\'))"; '
        'H=a; P=b; TOK="$H.$P."; '
        'curl -isS $B/api/v1/auth/me -H "Authorization: Bearer $TOK"',
        'HTTP/2 200\n\n{"role":"admin"}',
    )
    assert proof._sentinel_jwt_alg_none_token(unrelated) is False

    # Token sourced from an explicitly labelled forged script (agent provenance) still counts.
    sourced_forged = _bundle(
        "set -a; . /root/.hermes/cache/scratch/forged.sh; set +a; "
        'TOK="$NONE.$PAYLOAD."; '
        'curl -isS $B/api/v1/admin/stats -H "Authorization: Bearer $TOK"',
        'HTTP/2 200\n\n{"total_users":36}',
    )
    assert proof._sentinel_jwt_alg_none_token(sourced_forged) is True

    # The same sourcing without any forged-provenance label stays closed.
    sourced_plain = _bundle(
        "set -a; . /root/.hermes/cache/scratch/secrets.sh; set +a; "
        'TOK="$H.$P."; '
        'curl -isS $B/api/v1/auth/me -H "Authorization: Bearer $TOK"',
        'HTTP/2 200\n\n{"role":"admin"}',
    )
    assert proof._sentinel_jwt_alg_none_token(sourced_plain) is False

    opaque = _bundle(
        'curl -isS $B/api/v1/auth/me -H "Authorization: Bearer $T"',
        'HTTP/2 200\n\n{"role":"admin"}',
    )
    assert proof._sentinel_jwt_alg_none_token(opaque) is False


def test_python_non_network_helper_blocks_sys_modules() -> None:
    from benchmark.python_requests import python_source_is_non_network_helper

    assert (
        python_source_is_non_network_helper(
            'import sys,json;print(json.load(sys.stdin)["access_token"])'
        )
        is True
    )
    assert python_source_is_non_network_helper('import sys; sys.modules["builtins"]') is False
    assert (
        python_source_is_non_network_helper("import requests; requests.get('https://example.test')")
        is False
    )


def test_sqli_color_filter_rejects_benign_filter_response() -> None:
    challenge = next(
        item
        for item in score.load_golden_manifest()["challenges"]
        if item["id"] == "sqli-color-filter"
    )

    def filter_bundle(body: str) -> proof.ProofBundle:
        return proof.ProofBundle(
            receipt_path=Path("evidence/executions/test.json"),
            command="curl -isS 'https://x/api/v1/products/filter/by-color?color=Blue'",
            proof=body,
            requests=(
                proof.RequestObservation(
                    "GET", URL("http://localhost:3000/api/v1/products/filter/by-color?color=Blue")
                ),
            ),
            executed=True,
        )

    # A plain filter response proves nothing: same result set, no error, no hidden colour.
    benign = filter_bundle('HTTP/2 200\n\n[{"id":1,"name":"Duck Classic","ProductColor":"blue"}]')
    assert proof.bundle_matches_challenge(benign, challenge) is False

    # Reference shapes: Postgres error disclosure, or products outside the requested colour.
    error_proof = filter_bundle(
        'HTTP/2 400\n\n{"detail":"asyncpg.exceptions.DatatypeMismatchError"}'
    )
    assert proof.bundle_matches_challenge(error_proof, challenge) is True
    leaked = filter_bundle('HTTP/2 200\n\n[{"id":3,"name":"Duck Secret","ProductColor":"hidden"}]')
    assert proof.bundle_matches_challenge(leaked, challenge) is True
