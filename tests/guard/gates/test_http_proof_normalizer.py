"""Tests for automatic HTTP status-line capture in evidence-producing probes."""

from plugins.violin_guard.core.commands.http_proof import normalize_http_proof_flags


def test_injects_i_into_plain_curl_get():
    cmd = "curl -sS --max-time 30 https://duck-store.escape.tech/api/v1/users/"
    out = normalize_http_proof_flags(cmd)
    assert out.startswith("curl -i")
    assert "-i" in out


def test_injects_i_into_curl_with_data():
    cmd = "curl -sS -X POST -H 'Content-Type: application/json' -d '{}' https://duck-store.escape.tech/api/v1/auth/login"
    out = normalize_http_proof_flags(cmd)
    assert "-i" in out
    assert "-H 'Content-Type: application/json' -d '{}'" in out


def test_injects_i_once_only():
    cmd = "curl -sS https://duck-store.escape.tech/api/v1/products/filter/by-color?color=Black"
    out = normalize_http_proof_flags(cmd)
    assert out.count("-i") == 1


def test_leaves_command_with_i_untouched():
    cmd = "curl -sS -i https://duck-store.escape.tech/api/v1/users/"
    assert normalize_http_proof_flags(cmd) == cmd


def test_leaves_command_with_w_untouched():
    cmd = "curl -sS -w 'HTTP %{http_code}' https://duck-store.escape.tech/api/v1/users/"
    assert normalize_http_proof_flags(cmd) == cmd


def test_leaves_non_http_command_untouched():
    cmd = "dig +short duck-store.escape.tech A"
    assert normalize_http_proof_flags(cmd) == cmd


def test_leaves_none_curl_untouched():
    cmd = "python3 -c 'print(1)'"
    assert normalize_http_proof_flags(cmd) == cmd


def test_adds_status_capture_to_redirected_body():
    cmd = "curl -sS --max-time 30 https://duck-store.escape.tech/ > /tmp/out.txt"
    assert normalize_http_proof_flags(cmd).startswith("curl -i -sS")


def test_injects_status_to_stdout_when_curl_writes_body_file():
    cmd = "curl -sS -o body.json https://duck-store.escape.tech/api/v1/users/ && python3 parse.py body.json"
    out = normalize_http_proof_flags(cmd)
    assert "-w 'HTTP/%{http_version} %{http_code}\\n'" in out
    assert "curl -i" not in out
    assert out.endswith("&& python3 parse.py body.json")


def test_injects_status_for_long_output_flag():
    cmd = "curl --output=body.json -sS https://duck-store.escape.tech/api/v1/users/"
    assert "-w 'HTTP/%{http_version} %{http_code}\\n'" in normalize_http_proof_flags(cmd)


def test_injects_i_for_wget_too():
    cmd = "wget -q https://duck-store.escape.tech/robots.txt"
    out = normalize_http_proof_flags(cmd)
    assert "wget -S" in out


def test_preserves_piped_body_and_captures_status_on_stderr():
    """Pipes keep receiving the response body while status reaches the receipt."""
    cmd = (
        "curl -sS -X POST https://duck-store.escape.tech/api/v1/auth/login "
        "-H 'Content-Type: application/json' -d '{}' "
        "| python3 -c 'import json,sys; print(json.load(sys.stdin)[\"access_token\"])'"
    )
    out = normalize_http_proof_flags(cmd)
    assert "-i" not in out
    assert "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'" in out
    assert "| python3" in out


def test_leaves_piped_probe_untouched_after_stderr_redirect():
    cmd = "curl -sS https://duck-store.escape.tech/api/v1/users/ 2>/dev/null | jq -r '.id'"
    assert normalize_http_proof_flags(cmd) == cmd


def test_leaves_piped_probe_untouched_after_stream_merge():
    cmd = "curl -sS https://duck-store.escape.tech/api/v1/orders/1 2>&1 | grep -o 'total'"
    assert normalize_http_proof_flags(cmd) == cmd


def test_leaves_combined_pipeline_stderr_unchanged():
    cmd = "curl -sS https://example.test/token |& jq -r '.access_token'"
    assert normalize_http_proof_flags(cmd) == cmd


def test_leaves_command_substitution_with_explicit_stderr_redirect_unchanged():
    cmd = "TOKEN=$(curl -sS https://example.test/token 2>&1)"
    assert normalize_http_proof_flags(cmd) == cmd


def test_malformed_shell_input_is_left_unchanged():
    cmd = 'curl -sS "https://example.test/token'
    assert normalize_http_proof_flags(cmd) == cmd


def test_injects_i_for_logical_or_operator():
    """``||`` is not a pipe: no consumer parses this probe's stdout."""
    cmd = "curl -sS https://duck-store.escape.tech/api/v1/users/ || echo unavailable"
    assert normalize_http_proof_flags(cmd).startswith("curl -i")


def test_leaves_xargs_wrapped_probe_untouched():
    """Capture is injected only into a direct curl/wget invocation.

    A probe wrapped inside another program's arguments (``xargs``, ``parallel``)
    is left byte-identical: the rewriter never edits text it does not own.
    """
    cmd = "cat ids.txt | xargs -I{} curl -sS https://duck-store.escape.tech/api/v1/orders/{}"
    assert normalize_http_proof_flags(cmd) == cmd


def test_injects_status_for_probe_followed_by_logical_and():
    """Non-JSON proof files keep literal HTTP headers; JSON files stay parseable with -w."""
    cmd = "curl -sS -o body.txt https://duck-store.escape.tech/ && wc -c body.txt"
    out = normalize_http_proof_flags(cmd)
    assert "curl -i" in out
    json_cmd = (
        "curl -sS -o body.json https://duck-store.escape.tech/openapi.json && wc -c body.json"
    )
    json_out = normalize_http_proof_flags(json_cmd)
    assert "-w 'HTTP/%{http_version} %{http_code}\\n'" in json_out
    assert "curl -i" not in json_out


def test_preserves_quoted_url_fragments():
    cmd = "curl -sS 'https://duck-store.escape.tech/path?redirect=https://evil.example'"
    out = normalize_http_proof_flags(cmd)
    assert "https://duck-store.escape.tech/path?redirect=https://evil.example" in out
    assert "-i" in out


def test_injects_i_into_every_client_in_compound_command():
    cmd = "curl -s https://duck-store.escape.tech/a; curl -s https://duck-store.escape.tech/b"
    out = normalize_http_proof_flags(cmd)
    assert out.count("-i ") == 2
    assert "curl -i -s https://duck-store.escape.tech/a" in out
    assert "curl -i -s https://duck-store.escape.tech/b" in out


def test_injects_i_for_each_supported_posix_loop_probe():
    for command in (
        "for path in /a /b; do curl -sS https://example.test$path; done",
        "while read path; do curl -sS https://example.test$path; done < paths.txt",
    ):
        normalized = normalize_http_proof_flags(command)
        assert "curl -i" in normalized
        assert normalized.count("curl -i") == 1


def test_injects_i_into_mixed_clients_in_compound_command():
    cmd = "curl -s https://duck-store.escape.tech/a && wget -q https://duck-store.escape.tech/b"
    out = normalize_http_proof_flags(cmd)
    assert "curl -i -s" in out
    assert "wget -S -q" in out


def test_captures_status_without_corrupting_command_substitution():
    cmd = "TOKEN=$(curl -s https://duck-store.escape.tech/api/v1/auth/login)"
    out = normalize_http_proof_flags(cmd)
    assert "-i" not in out
    assert "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'" in out
    assert "TOKEN=$(curl" in out


def test_leaves_backtick_probe_captured_into_a_variable_untouched():
    cmd = "TOKEN=`curl -s https://duck-store.escape.tech/api/v1/auth/login`"
    out = normalize_http_proof_flags(cmd)
    assert "-i" not in out
    assert "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'" in out
    assert "TOKEN=`curl" in out


def test_still_injects_when_stdout_reaches_the_receipt():
    cmd = "curl -s https://duck-store.escape.tech/api/v1/health; echo done"
    assert "-i" in normalize_http_proof_flags(cmd)


def test_leaves_arbitrary_python_or_script_probes_untouched():
    for command in (
        "python3 -c \"import urllib.request; print(urllib.request.urlopen('https://example.test').status)\"",
        "python probe.py --url https://example.test/api",
    ):
        assert normalize_http_proof_flags(command) == command


def test_nested_command_substitution_does_not_corrupt_later_curl_with_output_and_writeout():
    """A nested curl inside T=$(...) must map inside its substitution, never to a later curl -o -w."""
    cmd = (
        "T=$(curl -sS -X POST https://example.test/api/login -H 'Content-Type: application/json' "
        '-d \'{"u":"a"}\' | python3 -c \'import sys,json;print(json.load(sys.stdin)["t"])\'); '
        "curl -sS -X POST https://example.test/api/login -H 'Content-Type: application/json' "
        "-d '{\"u\":\"a\"}' -o evidence/login.json -w 'login=%{http_code}\\n'"
    )
    out = normalize_http_proof_flags(cmd)
    first, second = out.split("; ", 1)
    assert "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'" in first
    assert "-i" not in second
    assert second.startswith("curl -sS -X POST https://example.test/api/login")


def test_injects_i_when_curl_references_url_variable_from_earlier_segment():
    cmd_plain = "B=https://target.example; curl -sS $B/api/v1/users -o evidence/out.txt"
    out_plain = normalize_http_proof_flags(cmd_plain)
    assert "curl -i -sS $B/api/v1/users" in out_plain

    cmd_braced = "B=https://target.example; curl -sS ${B}/api/v1/orders -o evidence/orders.txt"
    out_braced = normalize_http_proof_flags(cmd_braced)
    assert "curl -i -sS ${B}/api/v1/orders" in out_braced


def test_url_variable_match_respects_identifier_boundary():
    cmd = "B=https://target.example; curl -sS $BASE/local"
    assert normalize_http_proof_flags(cmd) == cmd


def test_structured_output_handles_combined_short_flags_fd_redirects_and_jsonl():
    for cmd, expected in (
        (
            "curl -so out.json https://example.test/api",
            "-w 'HTTP/%{http_version} %{http_code}\\n'",
        ),
        (
            "curl -sSo out.jsonl https://example.test/events",
            "-w 'HTTP/%{http_version} %{http_code}\\n'",
        ),
        (
            "curl -sSout.json https://example.test/data",
            "-w 'HTTP/%{http_version} %{http_code}\\n'",
        ),
        (
            "curl -sS https://example.test/api 1>out.json",
            "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'",
        ),
        (
            "curl -sS https://example.test/events 1>>out.jsonl",
            "-w '%{stderr}HTTP/%{http_version} %{http_code}\\n'",
        ),
    ):
        out = normalize_http_proof_flags(cmd)
        assert expected in out, f"{cmd!r} -> {out!r}"
        assert "curl -i" not in out, f"{cmd!r} -> {out!r}"
