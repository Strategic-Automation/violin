"""Unit tests for secret and credential redaction across state and records."""

from __future__ import annotations

from plugins.violin_guard.core.evidence.redaction import (
    REDACTED,
    REDACTED_API_KEY,
    REDACTED_JWT,
    REDACTED_PRIVATE_KEY,
    REDACTED_TOKEN,
    redact_single_line,
    redact_text,
)


def test_redact_private_key() -> None:
    sample = (
        "Host certificate:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Y1m\n"
        "-----END RSA PRIVATE KEY-----\n"
        "Done."
    )
    result = redact_text(sample)
    assert REDACTED_PRIVATE_KEY in result
    assert "MIIEowIBAAKCAQEA0Y1m" not in result


def test_redact_bearer_and_jwt() -> None:
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    raw = f"Authorization: Bearer {jwt}"
    result = redact_text(raw)
    assert "Authorization:" in result
    assert REDACTED in result or REDACTED_JWT in result or REDACTED_TOKEN in result
    assert jwt not in result


def test_redact_single_line_masks_passwords_and_cookies() -> None:
    multiline_note = (
        "Discovered administrative portal at /admin\n"
        'Tested login with password="admin_secret_123!"\n'
        "Received cookie: session_id=deadbeef9876543210;\n"
    )
    single_line = redact_single_line(multiline_note)

    assert "\n" not in single_line
    assert "admin_secret_123!" not in single_line
    assert "deadbeef9876543210" not in single_line
    assert REDACTED in single_line
    assert "Discovered administrative portal" in single_line


def test_provider_token_marker_matches_redaction_context() -> None:
    provider_token = "ghp_" + "a" * 24
    value = f"provider credential {provider_token}"

    assert redact_text(value) == f"provider credential {REDACTED_TOKEN}"
    assert redact_single_line(value) == f"provider credential {REDACTED_API_KEY}"


def test_redact_single_line_masks_authorization_and_provider_keys() -> None:
    note = (
        "curl -H 'Authorization: Basic dXNlcjpwYXNz' -H 'X-Api-Key: sk-ant-api03-abcdef1234567890'"
    )
    result = redact_single_line(note)
    assert "dXNlcjpwYXNz" not in result
    assert "sk-ant-api03-abcdef1234567890" not in result
    assert REDACTED in result or REDACTED_TOKEN in result


def test_redaction_is_stable_for_overlapping_and_already_redacted_values() -> None:
    provider_token = "ghp_" + "a" * 24
    value = f"Authorization: Bearer {provider_token}\npassword={provider_token}"
    expected = f"Authorization: Bearer {REDACTED_TOKEN}\npassword={REDACTED}"

    assert redact_text(value) == expected
    assert redact_text(expected) == expected
    assert redact_single_line(value) == expected.replace("\n", " ")
    assert redact_single_line(expected) == expected.replace("\n", " ")


def test_redaction_covers_underscore_keys_short_and_quoted_bearer_url_creds_and_aws_keys() -> None:
    sample = (
        "client_secret=s3cr3t123 db_password=hunter2 session_token=tok999 "
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCY "
        "Authorization: Bearer short7 "
        'Authorization: Bearer "quoted_secret_123" '
        "Authorization: Bearer key:secret123456 "
        "Authorization: token ghp_rawtoken12345 "
        "https://alice:topsecret@example.test/api "
        "AKIAIOSFODNN7EXAMPLE ASIAIOSFODNN7EXAMPLE "
        "github_pat_1234567890abcdef1234567890"
    )
    redacted = redact_text(sample)
    for leaked in (
        "s3cr3t123",
        "hunter2",
        "tok999",
        "wJalrXUtnFEMI",
        "short7",
        "quoted_secret_123",
        "key:secret123456",
        "ghp_rawtoken12345",
        "topsecret",
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "github_pat_1234567890abcdef1234567890",
    ):
        assert leaked not in redacted, f"leaked {leaked!r} in {redacted!r}"
    assert redact_text(redacted) == redacted


def test_redaction_preserves_bearer_prose_json_structure_and_uppercase_url_creds() -> None:
    import json

    for prose in (
        "The bearer token is invalid",
        "Bearer of bad news",
        "Uses bearer authentication with JWTs",
    ):
        assert redact_text(prose) == prose

    uppercase_url = "HTTP://alice:topsecret@example.test/api"
    redacted_url = redact_text(uppercase_url)
    assert "topsecret" not in redacted_url
    assert "alice" not in redacted_url
    assert redacted_url == f"HTTP://{REDACTED}:{REDACTED}@example.test/api"
    assert redact_text(redacted_url) == redacted_url

    for raw_json in (
        '{"Authorization": "Bearer mysecret123"}',
        '{"Authorization": "token mysecret123"}',
    ):
        redacted_json = redact_text(raw_json)
        assert "mysecret123" not in redacted_json
        parsed = json.loads(redacted_json)
        assert REDACTED_TOKEN in parsed["Authorization"]
        assert redact_text(redacted_json) == redacted_json


def test_redaction_preserves_mid_sentence_authorization_prose_and_masks_headers() -> None:
    for prose in (
        "Missing authorization: any authenticated user can create products",
        "Broken function-level authorization: low-privilege user reads admin users",
    ):
        assert redact_text(prose) == prose
        assert redact_single_line(prose) == prose

    assert "secret-val" not in redact_text("Authorization: secret-val")
    assert "secret-val" not in redact_text('{"authorization": "secret-val"}')
    assert "secret-val" not in redact_text("authorization=secret-val")
    assert "dXNlcjpwYXNz" not in redact_text("curl -H 'Authorization: Basic dXNlcjpwYXNz'")


def test_redaction_leaves_shell_regex_extraction_commands_intact() -> None:
    command = (
        "TOK=$(curl -sS https://t/api/v1/auth/login | "
        r"""sed -n 's/.*"access_token": "\([^"]*\)".*/\1/p')"""
        '; curl -isS https://t/api/v1/auth/me -H "Authorization: Bearer $TOK"'
    )

    assert redact_text(command) == command
    assert redact_single_line(command) == command


def test_redaction_still_masks_json_and_assignment_secrets() -> None:
    assert "s3cr3t-value" not in redact_text('{"access_token": "s3cr3t-value"}')
    assert "hunter2" not in redact_text("password=hunter2")
    assert "hunter2" not in redact_single_line("password: hunter2")
    assert "abc123def456" not in redact_text("api_key=abc123def456")
