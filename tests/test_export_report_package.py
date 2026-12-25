"""Contracts for the redacted offline report package export and verifier.

These checks pin the load-bearing guarantees of ``scripts/export_report_package.py``:
redaction removes credentials and absolute local paths without mutating inputs,
safety bounds refuse risky selections, the manifest never implies human approval,
and ``verify`` reports internal consistency and sender digest as two separate axes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path

import export_report_package as erp
import pytest


def _export_args(report: Path, output: Path, **overrides) -> argparse.Namespace:
    base = {
        "report": str(report),
        "attachment": [],
        "output": str(output),
        "review_status": "unknown",
        "receipt_authenticity": "unknown",
        "evidence_completeness": "unknown",
        "redact": False,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _verify_args(archive: Path, **overrides) -> argparse.Namespace:
    base = {"archive": str(archive), "sha256": None, "json": True}
    base.update(overrides)
    return argparse.Namespace(**base)


REPORT_TEXT = (
    "# Report\n\n"
    "FIND-001 unauthenticated debug configuration.\n"
    "See evidence/vuln-research/debug-config-probe.txt for the decisive bytes.\n"
    "Access token=sk-or-v1-abcdefghijklmnop1234567890 leaked in stdout.\n"
    "Machine path C:\\Users\\analyst\\engagements\\demo\\scope\\scope.yaml and /home/analyst/.ssh/id_rsa.\n"
    "Authorization: Bearer abcdefghijklmnopqrstuvwxyz\n"
)


def test_export_writes_manifest_with_roles_and_digests(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text(REPORT_TEXT, encoding="utf-8")
    attachment = tmp_path / "debug-config-probe.txt"
    attachment.write_text("HTTP/1.0 200 OK\ndebug_mode: true\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"

    code = erp.main(
        [
            "export",
            "--report",
            str(report),
            "--attachment",
            str(attachment),
            "--output",
            str(out),
        ]
    )
    assert code == 0
    assert out.is_file()

    with zipfile.ZipFile(out) as archive:
        names = archive.namelist()
        manifest = json.loads(archive.read("manifest.json"))

    assert "manifest.json" in names
    assert manifest["schema_version"] == 1
    assert manifest["created_at"]

    by_role = {entry["role"]: entry for entry in manifest["files"]}
    assert set(by_role) == {"report", "attachment"}
    for entry in manifest["files"]:
        assert entry["size_bytes"] > 0
        assert len(entry["sha256"]) == 64

    report_entry = by_role["report"]
    assert report_entry["archive_path"] == "report.md"
    assert by_role["attachment"]["archive_path"] == "attachments/debug-config-probe.txt"


def test_manifest_records_separate_status_axes_and_limits(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"

    erp.main(
        [
            "export",
            "--report",
            str(report),
            "--output",
            str(out),
            "--review-status",
            "pending",
            "--receipt-authenticity",
            "verified",
            "--evidence-completeness",
            "partial",
        ]
    )
    with zipfile.ZipFile(out) as archive:
        manifest = json.loads(archive.read("manifest.json"))

    assert manifest["human_review_status"] == "pending"
    assert manifest["receipt_authenticity"] == "verified"
    assert manifest["evidence_completeness"] == "partial"
    limits = " ".join(manifest["verification_limits"])
    assert "does NOT prove" in limits
    assert "human_review_status" in limits


def test_valid_receipt_never_auto_approves(tmp_path: Path) -> None:
    """A verified receipt must not flip human_review_status to approved."""
    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"
    erp.main(
        [
            "export",
            "--report",
            str(report),
            "--output",
            str(out),
            "--receipt-authenticity",
            "verified",
        ]
    )
    with zipfile.ZipFile(out) as archive:
        manifest = json.loads(archive.read("manifest.json"))
    assert manifest["human_review_status"] == "unknown"


def test_redaction_strips_secrets_and_paths_and_never_mutates_source(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text(REPORT_TEXT, encoding="utf-8")
    out = tmp_path / "pkg.zip"
    before = report.read_bytes()

    erp.main(["export", "--report", str(report), "--output", str(out), "--redact"])

    assert report.read_bytes() == before, "export must never mutate the source report"
    with zipfile.ZipFile(out) as archive:
        body = archive.read("report.md").decode("utf-8")

    assert "sk-or-v1-abcdefghijklmnop1234567890" not in body
    assert "abcdefghijklmnopqrstuvwxyz" not in body
    assert "C:\\Users\\analyst" not in body
    assert "/home/analyst/.ssh/id_rsa" not in body
    assert erp.REDACTED_PATH in body


def test_export_rewrites_relative_attachment_links(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text(
        "See evidence/vuln-research/debug-config-probe.txt for the bytes.\n", encoding="utf-8"
    )
    attachment = tmp_path / "debug-config-probe.txt"
    attachment.write_text("HTTP 200\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"

    erp.main(
        [
            "export",
            "--report",
            str(report),
            "--attachment",
            str(attachment),
            "--output",
            str(out),
            "--redact",
        ]
    )
    with zipfile.ZipFile(out) as archive:
        body = archive.read("report.md").decode("utf-8")
        assert "attachments/debug-config-probe.txt" in body
    assert "evidence/vuln-research/debug-config-probe.txt" not in body


def test_export_refuses_forbidden_and_symlinked_inputs(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    env = tmp_path / ".env"
    env.write_text("SECRET=1\n", encoding="utf-8")
    key = tmp_path / "id_rsa"
    key.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")

    for bad in (env, key):
        code = erp.main(
            [
                "export",
                "--report",
                str(report),
                "--attachment",
                str(bad),
                "--output",
                str(tmp_path / "out.zip"),
            ]
        )
        assert code == 2, f"{bad.name} should be refused"

    link = tmp_path / "link.txt"
    try:
        link.symlink_to(report)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks on this host")
    code = erp.main(
        [
            "export",
            "--report",
            str(report),
            "--attachment",
            str(link),
            "--output",
            str(tmp_path / "out2.zip"),
        ]
    )
    assert code == 2


def test_export_refuses_directory_and_non_empty_output(tmp_path: Path) -> None:
    report_dir = tmp_path / "engagements"
    report_dir.mkdir()
    assert (
        erp.main(["export", "--report", str(report_dir), "--output", str(tmp_path / "x.zip")]) == 2
    )

    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    target = tmp_path / "outdir"
    target.mkdir()
    (target / "preexisting.txt").write_text("do not clobber\n", encoding="utf-8")
    assert erp.main(["export", "--report", str(report), "--output", str(target)]) == 2
    assert (target / "preexisting.txt").read_text(encoding="utf-8") == "do not clobber\n"


def test_verify_reports_internal_consistency_and_sender_digest(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"
    erp.main(["export", "--report", str(report), "--output", str(out)])
    digest = hashlib.sha256(out.read_bytes()).hexdigest()

    absent = erp.verify_package(_verify_args(out))
    assert absent["internal_consistency"] == "pass"
    assert absent["sender_digest"] == "absent"
    assert "cannot prove completeness" in absent["sender_digest_note"]

    matched = erp.verify_package(_verify_args(out, sha256=digest))
    assert matched["sender_digest"] == "matched"

    mismatched = erp.verify_package(_verify_args(out, sha256="0" * 64))
    assert mismatched["sender_digest"] == "MISMATCHED"


def test_verify_names_altered_missing_and_extra_files(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    attachment = tmp_path / "probe.txt"
    attachment.write_text("HTTP 200\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"
    erp.main(
        [
            "export",
            "--report",
            str(report),
            "--attachment",
            str(attachment),
            "--output",
            str(out),
        ]
    )

    # Rebuild the archive: tamper one file, drop another member, inject an extra.
    with zipfile.ZipFile(out) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    members["report.md"] = b"tampered bytes\n"
    members["extra.txt"] = b"injected\n"
    del members["attachments/probe.txt"]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)

    result = erp.verify_package(_verify_args(out))
    assert result["internal_consistency"] == "fail"
    assert "report.md" in result["issues"]["altered"]
    assert "attachments/probe.txt" in result["issues"]["missing"]
    assert "extra.txt" in result["issues"]["extra"]


def test_verify_rejects_traversal_duplicate_and_symlink_members(tmp_path: Path) -> None:
    def manifest_for(names: list[str]) -> bytes:
        payload = {
            "schema_version": 1,
            "created_at": "2026-01-01T00:00:00+00:00",
            "human_review_status": "unknown",
            "receipt_authenticity": "unknown",
            "evidence_completeness": "unknown",
            "verification_limits": [],
            "files": [
                {"archive_path": n, "role": "attachment", "sha256": "0" * 64, "size_bytes": 1}
                for n in names
            ],
        }
        return (json.dumps(payload) + "\n").encode()

    traversal = tmp_path / "traversal.zip"
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("manifest.json", manifest_for(["../escape.txt"]))
    assert erp.main(["verify", str(traversal)]) == 2

    duplicate = tmp_path / "dup.zip"
    with zipfile.ZipFile(duplicate, "w") as archive:
        archive.writestr("manifest.json", manifest_for(["a.txt"]))
        archive.writestr("a.txt", b"x")
        archive.writestr("a.txt", b"x")
    assert erp.main(["verify", str(duplicate)]) == 2

    symlink = tmp_path / "symlink.zip"
    info = zipfile.ZipInfo("a.txt")
    info.external_attr = 0o120777 << 16
    with zipfile.ZipFile(symlink, "w") as archive:
        archive.writestr("manifest.json", manifest_for(["a.txt"]))
        archive.writestr(info, b"target")
    assert erp.main(["verify", str(symlink)]) == 2


def test_verify_rejects_unknown_members(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"
    erp.main(["export", "--report", str(report), "--output", str(out)])
    with zipfile.ZipFile(out) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    members["smuggled.bin"] = b"unlisted\n"
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)

    result = erp.verify_package(_verify_args(out))
    assert result["internal_consistency"] == "fail"
    assert "smuggled.bin" in result["issues"]["extra"]


def test_export_roundtrip_via_cli_json_output(tmp_path: Path, capsys) -> None:
    report = tmp_path / "report.md"
    report.write_text("body\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"
    assert erp.main(["export", "--report", str(report), "--output", str(out)]) == 0
    capsys.readouterr()
    code = erp.main(["verify", str(out), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["internal_consistency"] == "pass"
    assert payload["sender_digest"] == "absent"


def test_export_and_verify_the_shipped_demo_report(tmp_path: Path) -> None:
    """The public demo report must export and verify cleanly, without a binary blob in-repo."""
    demo = Path(__file__).resolve().parent.parent / "docs" / "demo-report.md"
    assert demo.is_file(), "docs/demo-report.md is missing"
    out = tmp_path / "demo-package.zip"

    assert erp.main(["export", "--report", str(demo), "--output", str(out), "--redact"]) == 0
    result = erp.verify_package(_verify_args(out))
    assert result["internal_consistency"] == "pass"
    assert result["human_review_status"] == "unknown"

    with zipfile.ZipFile(out) as archive:
        body = archive.read("demo-report.md").decode("utf-8")
    assert not re.search(r"[A-Za-z]:\\\\", body)
    assert not re.search(r"/(?:Users|home|root)/", body)


def test_verify_cli_exits_nonzero_on_mismatched_sender_digest(tmp_path: Path, capsys) -> None:
    report = tmp_path / "report.md"
    report.write_text("clean body\n", encoding="utf-8")
    out = tmp_path / "pkg.zip"
    assert erp.main(["export", "--report", str(report), "--output", str(out)]) == 0
    capsys.readouterr()

    wrong = "0" * 64
    assert erp.main(["verify", str(out), "--sha256", wrong]) == 1
    assert "MISMATCHED" in capsys.readouterr().out
    assert erp.main(["verify", str(out), "--sha256", wrong, "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["internal_consistency"] == "pass"
    assert payload["sender_digest"] == "MISMATCHED"


def test_redact_sanitizes_utf16_attachments(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("See notes.txt\n", encoding="utf-8")
    attachment = tmp_path / "notes.txt"
    secret = "sk-or-v1-1234567890abcdef1234567890abcdef"
    attachment.write_bytes(f"token={secret} /Users/alice/private/notes.txt".encode("utf-16"))
    out = tmp_path / "pkg.zip"

    assert (
        erp.main(
            [
                "export",
                "--report",
                str(report),
                "--attachment",
                str(attachment),
                "--output",
                str(out),
                "--redact",
            ]
        )
        == 0
    )
    with zipfile.ZipFile(out) as archive:
        bundled = archive.read("attachments/notes.txt").decode("utf-8", errors="replace")
    assert secret not in bundled
    assert "/Users/alice/" not in bundled
    assert "[REDACTED" in bundled


def test_export_rewrites_attachment_links_without_redaction(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("[Evidence](evidence.txt)\n", encoding="utf-8")
    attachment = tmp_path / "evidence.txt"
    attachment.write_text("raw evidence\n", encoding="utf-8")

    result = erp.export_package(_export_args(report, tmp_path / "pkg.zip", attachment=[attachment]))

    with zipfile.ZipFile(result["output"]) as archive:
        assert "attachments/evidence.txt" in archive.read("report.md").decode("utf-8")


def test_export_refuses_output_that_aliases_an_input(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("report\n", encoding="utf-8")
    attachment = tmp_path / "evidence.txt"
    attachment.write_text("raw evidence\n", encoding="utf-8")

    with pytest.raises(erp.ExportError, match="must not be one of the selected inputs"):
        erp.export_package(_export_args(report, attachment, attachment=[attachment]))

    assert attachment.read_text(encoding="utf-8") == "raw evidence\n"
