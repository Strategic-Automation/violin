"""Release packaging: reproducible archive, fail-closed filtering, checksums, SBOM, verify.

The published archive is the thing recipients verify offline, so these tests pin the
distribution whitelist, the fail-closed forbidden-file guard, deterministic rebuilds,
the CycloneDX inventory, and the tamper/extra-member verification path.
"""

from __future__ import annotations

import importlib.util
import io
import json
import tarfile
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _REPO_ROOT / "scripts" / "package_release.py"

_spec = importlib.util.spec_from_file_location("package_release", _SCRIPT)
assert _spec and _spec.loader
pkg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pkg)

_PYPROJECT = """[project]
name = "violin"
version = "{version}"
dependencies = ["bashlex>=0.18,<1", "cryptography>=50.0.2,<52"]
"""

_DISTRIBUTION = 'name: violin\nversion: "{version}"\n'

_PLUGIN = """name: violin_guard
version: "{version}"
python_dependencies:
  - bashlex>=0.18,<1
  - pyyaml>=6.0,<7
"""

_UV_LOCK = """version = 1
revision = 3

[[package]]
name = "bashlex"
version = "0.18"

[[package]]
name = "cryptography"
version = "51.0.1"

[[package]]
name = "pyyaml"
version = "6.0.2"
"""


def _valid_members(version: str = "4.3.0") -> dict[str, tuple[bytes, int]]:
    return {
        "distribution.yaml": (_DISTRIBUTION.format(version=version).encode(), 0o644),
        "pyproject.toml": (_PYPROJECT.format(version=version).encode(), 0o644),
        "plugins/violin_guard/plugin.yaml": (_PLUGIN.format(version=version).encode(), 0o644),
        "config.yaml": (b"profile: violin\n", 0o644),
        "SOUL.md": (b"soul\n", 0o644),
        "README.md": (b"readme\n", 0o644),
        "LICENSE": (b"MIT\n", 0o644),
        "uv.lock": (_UV_LOCK.encode(), 0o644),
        "plugins/violin_guard/core/guard.py": (b"x = 1\n", 0o644),
    }


def _write_archive(
    path: Path, members: dict[str, tuple[bytes, int]], prefix: str = "violin-4.3.0/"
) -> None:
    path.write_bytes(pkg._build_archive_bytes(prefix, members))


@pytest.mark.parametrize(
    "rel",
    [
        "tests/test_x.py",
        "engagements/run-1/findings.json",
        "benchmark/private/duck-store-golden.json",
        "plugins/violin_guard/__pycache__/mod.cpython-311.pyc",
        ".env",
        "auth.json",
        "config/secrets.pem",
        "state.db",
        "scripts/deploy.lock",
        "plugins/keys/id_ed25519",
        ".git/config",
        ".DS_Store",
        "sub/Thumbs.db",
        "sub/thumbs.DB",
    ],
)
def test_forbidden_paths_are_rejected(rel: str) -> None:
    assert pkg._forbidden_reason(rel) is not None


def test_benchmark_runtime_is_whitelisted_and_evaluators_excluded() -> None:
    assert "benchmark/runtime.py" in pkg._WHITELIST_FILES
    assert "benchmark/sentinels.py" not in pkg._WHITELIST_FILES
    assert "benchmark/proof.py" not in pkg._WHITELIST_FILES


@pytest.mark.parametrize(
    "rel",
    [
        "distribution.yaml",
        "plugins/violin_guard/plugin.yaml",
        "scripts/package_release.py",
        "uv.lock",
        "skills/pentest/SKILL.md",
    ],
)
def test_expected_paths_are_allowed(rel: str) -> None:
    assert pkg._forbidden_reason(rel) is None
    assert pkg._is_whitelisted(rel)


def test_whitelist_excludes_non_runtime_trees() -> None:
    assert not pkg._is_whitelisted("tests/test_package_release.py")
    assert not pkg._is_whitelisted("benchmark/score.py")
    assert not pkg._is_whitelisted(".github/workflows/release.yml")


def test_guard_fails_closed_on_a_forbidden_member() -> None:
    members = _valid_members()
    members["tests/test_x.py"] = (b"x", 0o644)
    with pytest.raises(pkg.PackageError):
        pkg._guard_forbidden(members)


def test_guard_fails_closed_on_a_non_whitelisted_member() -> None:
    members = _valid_members()
    members["benchmark/score.py"] = (b"x", 0o644)
    with pytest.raises(pkg.PackageError):
        pkg._guard_forbidden(members)


def test_build_is_reproducible() -> None:
    members = _valid_members()
    assert pkg._build_archive_bytes("violin-4.3.0/", members) == pkg._build_archive_bytes(
        "violin-4.3.0/", dict(reversed(list(members.items())))
    )


def test_archive_round_trips_and_validates(tmp_path: Path) -> None:
    archive = tmp_path / "violin-4.3.0.tar.gz"
    _write_archive(archive, _valid_members())

    files = pkg._inspect_archive(archive)
    assert "distribution.yaml" in files
    assert "plugins/violin_guard/plugin.yaml" in files

    summary = pkg._validate_archive(archive)
    assert summary["versions"]["pyproject"] == "4.3.0"
    assert summary["versions"]["distribution"] == "4.3.0"
    assert summary["versions"]["plugin"] == "4.3.0"


def test_validation_rejects_a_version_mismatch(tmp_path: Path) -> None:
    members = _valid_members()
    members["plugins/violin_guard/plugin.yaml"] = (_PLUGIN.format(version="9.9.9").encode(), 0o644)
    archive = tmp_path / "bad.tar.gz"
    _write_archive(archive, members)
    with pytest.raises(pkg.PackageError):
        pkg._validate_archive(archive)


def test_validation_rejects_a_missing_required_file(tmp_path: Path) -> None:
    members = _valid_members()
    del members["LICENSE"]
    archive = tmp_path / "bad2.tar.gz"
    _write_archive(archive, members)
    with pytest.raises(pkg.PackageError):
        pkg._validate_archive(archive)


def test_inspect_rejects_a_forbidden_member(tmp_path: Path) -> None:
    members = _valid_members()
    members["engagements/leak/findings.json"] = (b"{}", 0o644)
    archive = tmp_path / "leak.tar.gz"
    _write_archive(archive, members)
    with pytest.raises(pkg.PackageError):
        pkg._inspect_archive(archive)


def test_inspect_rejects_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "traverse.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        info = tarfile.TarInfo("violin-4.3.0/../escape")
        info.size = 2
        handle.addfile(info, io.BytesIO(b"hi"))
    with pytest.raises(pkg.PackageError):
        pkg._inspect_archive(archive)


def test_inspect_rejects_symlink_members(tmp_path: Path) -> None:
    archive = tmp_path / "symlink.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        info = tarfile.TarInfo("violin-4.3.0/pyproject.toml")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        handle.addfile(info)
    with pytest.raises(pkg.PackageError):
        pkg._inspect_archive(archive)


def test_sbom_inventories_lock_and_declared_dependencies() -> None:
    members = _valid_members()
    versions = pkg._read_versions(members)
    sbom = pkg._build_sbom(members, versions)

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["metadata"]["component"]["name"] == "violin"
    names = {component["name"] for component in sbom["components"]}
    assert {"bashlex", "cryptography", "pyyaml"} <= names
    cryptography = next(c for c in sbom["components"] if c["name"] == "cryptography")
    assert cryptography["version"] == "51.0.1"
    assert cryptography["purl"] == "pkg:pypi/cryptography@51.0.1"
    # Deterministic serial so a rebuild is byte-identical.
    again = pkg._build_sbom(members, versions)
    assert sbom == again


def test_parse_checksums_reads_sha256sum_lines(tmp_path: Path) -> None:
    path = tmp_path / "SHA256SUMS.txt"
    path.write_text("abc123  violin-4.3.0.tar.gz\n# comment\nxyz  ./sbom.cdx.json\n")
    entries = pkg._parse_checksums(path)
    assert entries["violin-4.3.0.tar.gz"] == "abc123"
    assert entries["sbom.cdx.json"] == "xyz"


def test_build_and_verify_via_main(tmp_path: Path, monkeypatch) -> None:
    members = _valid_members()
    monkeypatch.setattr(pkg, "_collect_from_working_tree", lambda: members)

    output = tmp_path / "dist"
    assert pkg.main(["--allow-working-tree", "--output-dir", str(output)]) == 0
    assert (output / "violin-4.3.0.tar.gz").is_file()
    assert (output / "SHA256SUMS.txt").is_file()
    assert json.loads((output / "sbom.cdx.json").read_text())["specVersion"] == "1.5"

    assert (
        pkg.main(
            [
                "--verify",
                str(output / "violin-4.3.0.tar.gz"),
                "--checksums",
                str(output / "SHA256SUMS.txt"),
            ]
        )
        == 0
    )


def test_verify_fails_on_a_tampered_archive(tmp_path: Path, monkeypatch) -> None:
    members = _valid_members()
    monkeypatch.setattr(pkg, "_collect_from_working_tree", lambda: members)
    output = tmp_path / "dist"
    assert pkg.main(["--allow-working-tree", "--output-dir", str(output)]) == 0

    archive = output / "violin-4.3.0.tar.gz"
    data = bytearray(archive.read_bytes())
    data[-1] ^= 0xFF
    archive.write_bytes(bytes(data))

    assert pkg.main(["--verify", str(archive), "--checksums", str(output / "SHA256SUMS.txt")]) == 1


def test_verify_fails_on_a_missing_archive(tmp_path: Path) -> None:
    checksums = tmp_path / "SHA256SUMS.txt"
    checksums.write_text("deadbeef  violin-4.3.0.tar.gz\n")
    assert pkg.main(["--verify", str(tmp_path / "gone.tar.gz"), "--checksums", str(checksums)]) == 1


def test_dry_run_writes_nothing_to_the_output_dir(tmp_path: Path, monkeypatch) -> None:
    members = _valid_members()
    monkeypatch.setattr(pkg, "_collect_from_working_tree", lambda: members)
    output = tmp_path / "dist"
    assert pkg.main(["--allow-working-tree", "--dry-run", "--output-dir", str(output)]) == 0
    assert not output.exists()
