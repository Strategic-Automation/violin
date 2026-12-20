"""Regression tests for benchmark-reported guard feedback fixes."""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.violin_guard.core.evidence.findings import _verified_evidence_files
from plugins.violin_guard.core.schema_execution import ExecArgsModel
from plugins.violin_guard.engine.code_execution_audit import parse_metadata
from plugins.violin_guard.engine.execution_support import _attach_unproduced_diagnostics


def test_execute_code_header_error_echoes_line_one() -> None:
    parsed, err = parse_metadata("import json\nprint(1)\n")
    assert parsed is None
    assert err is not None and "saw line 1:" in err


def test_exec_args_scope_description_names_canonical_omit_rule() -> None:
    desc = ExecArgsModel.model_fields["scope"].description or ""
    assert "scope.yaml" in desc and "omit" in desc.lower()


def test_zero_byte_evidence_output_triggers_warning() -> None:
    out = _attach_unproduced_diagnostics(
        {
            "executed": True,
            "status": "completed",
            "requested_evidence_outputs": ["evidence/a.txt"],
            "declared_evidence_outputs": ["evidence/a.txt"],
            "empty_evidence_outputs": ["evidence/a.txt"],
        }
    )
    assert out["empty_evidence_outputs"] == ["evidence/a.txt"]
    assert "zero-byte" in out["evidence_warning"]


def test_verified_evidence_files_reports_all_unbound_paths(tmp_path: Path) -> None:
    ev = tmp_path / "evidence"
    ev.mkdir()
    (ev / "a.txt").write_text("alpha", encoding="utf-8")
    (ev / "b.txt").write_text("beta", encoding="utf-8")

    with pytest.raises(ValueError, match="evidence/a.txt.*evidence/b.txt"):
        _verified_evidence_files(tmp_path, ["evidence/a.txt", "evidence/b.txt"], set())


def test_fingerprint_prefers_title_endpoint_over_summary_url() -> None:
    from plugins.violin_guard.core.evidence.finding_fingerprint import compute_finding_fingerprint

    fp_fetch = compute_finding_fingerprint(
        title="SSRF via GET /api/v1/uploads/fetch-url",
        summary="Hits internal service at https://target.example/api/v1/uploads/fetch-url",
    )
    fp_import = compute_finding_fingerprint(
        title="SSRF via POST /api/v1/uploads/import-from-url",
        summary="Similar to https://target.example/api/v1/uploads/fetch-url SSRF.",
    )
    assert fp_fetch and fp_import and fp_fetch != fp_import


def test_review_batch_docstring_names_next_technique() -> None:
    from plugins.violin_guard.core.schema_tasks import ReviewBatchArgsModel

    doc = ReviewBatchArgsModel.__doc__ or ""
    assert "next_technique" in doc and "no `technique`" in doc


def test_urllib_parse_stays_local_analysis() -> None:
    from plugins.violin_guard.engine.code_execution_audit import execution_class

    assert execution_class("from urllib.parse import urlparse\nprint(urlparse('/a'))\n") == (
        "local_analysis"
    )
    assert execution_class("import urllib.request\n") == "target_touching"
    assert execution_class("import socket\n") == "target_touching"


def test_fingerprint_distinguishes_backtick_param_before_keyword() -> None:
    from plugins.violin_guard.core.evidence.finding_fingerprint import compute_finding_fingerprint

    fp_color = compute_finding_fingerprint(
        title="SQL injection in `color` parameter of GET /api/v1/products/filter/by-color",
        summary="Injects SQL on https://target.example/api/v1/products/filter/by-color",
    )
    fp_sort = compute_finding_fingerprint(
        title="SQL injection in `sort` parameter of GET /api/v1/products/filter/by-color",
        summary="Injects SQL on https://target.example/api/v1/products/filter/by-color",
    )
    assert fp_color and fp_sort and fp_color != fp_sort
