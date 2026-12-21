"""Regression tests for the model-visible error/refusal contract."""

from __future__ import annotations

import json

from plugins.violin_guard.handlers.base import _serialize_errors


def test_value_error_refusal_is_a_success_result_with_reason() -> None:
    @_serialize_errors
    def close(*_args, **_kwargs):
        raise ValueError("VULN_RESEARCH cannot close — fix ALL of the following: ...")

    payload = json.loads(close({}))
    assert payload["status"] == "refused"
    assert payload["ok"] is True
    assert "cannot close" in payload["error"]


def test_unexpected_error_stays_a_failure() -> None:
    @_serialize_errors
    def boom(*_args, **_kwargs):
        raise RuntimeError("unexpected internal failure")

    payload = json.loads(boom({}))
    assert payload["status"] == "error"
    assert payload["ok"] is False
    assert "unexpected internal failure" in payload["error"]


def test_oserror_is_a_refusal_not_a_crash() -> None:
    @_serialize_errors
    def missing(*_args, **_kwargs):
        raise FileNotFoundError("engagement directory not found")

    payload = json.loads(missing({}))
    assert payload["status"] == "refused"
    assert payload["ok"] is True
