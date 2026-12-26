"""Wave 2 regression tests for export_report_package, package_release, and issue_closure."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import export_report_package  # noqa: E402
import issue_closure  # noqa: E402
import package_release  # noqa: E402


def _write_zip(path: Path, manifest: dict, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
        zf.writestr("manifest.json", json.dumps(manifest).encode("utf-8"))


def test_export_inspect_rejects_bool_schema_version_size_and_duplicates(tmp_path: Path) -> None:
    body = b"hello"
    digest = hashlib.sha256(body).hexdigest()

    bad_sv = tmp_path / "bad_sv.zip"
    _write_zip(
        bad_sv,
        {
            "schema_version": True,
            "files": [{"archive_path": "report.md", "size_bytes": len(body), "sha256": digest}],
        },
        {"report.md": body},
    )
    with pytest.raises(export_report_package.ExportError, match="schema_version"):
        export_report_package._inspect_archive(bad_sv)

    bad_size = tmp_path / "bad_size.zip"
    _write_zip(
        bad_size,
        {
            "schema_version": 1,
            "files": [{"archive_path": "report.md", "size_bytes": True, "sha256": digest}],
        },
        {"report.md": body},
    )
    with pytest.raises(export_report_package.ExportError, match="size_bytes"):
        export_report_package._inspect_archive(bad_size)

    dup = tmp_path / "dup.zip"
    _write_zip(
        dup,
        {
            "schema_version": 1,
            "files": [
                {"archive_path": "report.md", "size_bytes": len(body), "sha256": digest},
                {"archive_path": "report.md", "size_bytes": len(body), "sha256": digest},
            ],
        },
        {"report.md": body},
    )
    with pytest.raises(export_report_package.ExportError, match="duplicate"):
        export_report_package._inspect_archive(dup)


def test_export_read_member_bounded_stops_oversized_stream(tmp_path: Path) -> None:
    zp = tmp_path / "big.zip"
    _write_zip(zp, {"schema_version": 1, "files": []}, {"blob.bin": b"A" * 1024})
    with (
        zipfile.ZipFile(zp) as zf,
        pytest.raises(export_report_package.ExportError, match="byte safety limit"),
    ):
        export_report_package._read_member_bounded(zf, "blob.bin", max_bytes=128)


def test_export_build_package_files_single_pass_link_rewrite(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    a1 = tmp_path / "note.txt"
    a2 = tmp_path / "my-note.txt"
    report.write_text(
        "See evidence/note.txt and evidence/my-note.txt for details.\n",
        encoding="utf-8",
        newline="\n",
    )
    a1.write_text("one", encoding="utf-8")
    a2.write_text("two", encoding="utf-8")
    files, _ = export_report_package._build_package_files(report, [a1, a2], redact=False)
    rewritten = files["report.md"].decode("utf-8")
    assert rewritten == "See attachments/note.txt and attachments/my-note.txt for details.\n"


def test_package_release_rejects_duplicate_tar_members_and_lowercases_checksums(
    tmp_path: Path,
) -> None:
    archive_path = tmp_path / "dup.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tf:
        for _ in range(2):
            payload = b"name: violin\n"
            info = tarfile.TarInfo(name="pkg-1.0/distribution.yaml")
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    with pytest.raises(package_release.PackageError, match="duplicate member"):
        package_release._inspect_archive(archive_path)

    sums = tmp_path / "SHA256SUMS.txt"
    sums.write_text("ABCDEF0123  pkg.tar.gz\n", encoding="utf-8")
    assert package_release._parse_checksums(sums) == {"pkg.tar.gz": "abcdef0123"}


def test_package_release_sbom_dedupes_pep503_names() -> None:
    lock_bytes = (
        b'[[package]]\nname = "PyYAML"\nversion = "6.0.2"\n'
        b'[[package]]\nname = "foo_bar"\nversion = "1.0.0"\n'
    )
    pyproject_bytes = b'[project]\nname = "violin"\nversion = "1.0.0"\ndependencies = ["pyyaml>=6", "foo-bar>=1"]\n'
    sbom = package_release._build_sbom(
        {"uv.lock": (lock_bytes, 0o644), "pyproject.toml": (pyproject_bytes, 0o644)},
        {"name": "violin", "pyproject": "1.0.0"},
    )
    assert len(sbom["components"]) == 2


def test_issue_closure_skips_pr_objects_and_handles_resolve_repo_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _FakeApi:
        def get(self, _path: str):
            return {"state": "open", "pull_request": {"url": "https://example.invalid"}}

    assert issue_closure._issue_state(_FakeApi(), 42) == ""  # type: ignore[arg-type]

    monkeypatch.setattr(
        issue_closure,
        "_resolve_repository",
        lambda: (_ for _ in ()).throw(RuntimeError("gh auth missing")),
    )
    rc = issue_closure.main(["close-merged", "--pr", "1"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "::error::gh auth missing" in captured.out
