#!/usr/bin/env python3
"""Package the distributed Violin profile into a reproducible, verifiable release.

The release archive must contain exactly the runtime/distribution surface the
``distribution.yaml``/``Dockerfile`` whitelist names — never tests, engagements,
private goldens, credentials, caches, or state databases. This script:

* builds ``violin-<version>.tar.gz`` from a git revision (``git archive``) or, for
  testing, the current working tree (``--allow-working-tree``);
* fails closed if any forbidden file/pattern would slip into the archive;
* validates the archive in an isolated temp directory (manifest parses, versions
  agree, required files present, zero symlinks/traversal, zero secrets);
* emits ``SHA256SUMS.txt`` and a CycloneDX 1.5 ``sbom.cdx.json``;
* verifies an existing archive against its checksums (``--verify/--checksums``),
  returning non-zero on any tamper, missing, extra, or forbidden member.

Never tags or uploads anything: publication is the workflow's job.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import uuid
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
_ARCHIVE_ROOT_FILE = "distribution.yaml"
_PLUGIN_MANIFEST = "plugins/violin_guard/plugin.yaml"

# Runtime surface only, mirroring distribution.yaml / the Dockerfile COPY whitelist.
_WHITELIST_FILES = frozenset(
    {
        "distribution.yaml",
        "config.yaml",
        "SOUL.md",
        ".hermes.md",
        "README.md",
        "LICENSE",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "pyproject.toml",
        "uv.lock",
        "benchmark/run.py",
        "benchmark/engagement.py",
        "benchmark/photoview/__init__.py",
        "benchmark/photoview/run.py",
        "benchmark/photoview/usage.py",
        "benchmark/targets/duck-store/scope.yaml",
        "benchmark/targets/duck-store/engage.md",
    }
)
_WHITELIST_DIRS = ("plugins", "skills", "scripts", "assets")

_REQUIRED_FILES = (
    "distribution.yaml",
    "pyproject.toml",
    "config.yaml",
    "SOUL.md",
    "README.md",
    "LICENSE",
    _PLUGIN_MANIFEST,
)

_FORBIDDEN_DIR_PARTS = frozenset(
    {
        "__pycache__",
        ".git",
        "tests",
        "engagements",
        "node_modules",
        ".venv",
        ".ruff_cache",
        ".pytest_cache",
        ".mypy_cache",
        "checkpoints",
        "sandboxes",
        "backups",
        "profiles",
        "private",
    }
)
_FORBIDDEN_BASENAMES = frozenset(
    {
        ".env",
        "auth.json",
        "auth.lock",
        "state.db",
        "state.db-wal",
        "state.db-shm",
        "gateway.pid",
        "gateway_state.json",
        "processes.json",
        "id_rsa",
        "id_ed25519",
        ".DS_Store",
        "Thumbs.db",
    }
)
_FORBIDDEN_SUFFIXES = (".pyc", ".pyo", ".key", ".pem", ".p12", ".pfx", ".golden.json")


class PackageError(RuntimeError):
    """A packaging invariant was violated; publication must stop."""


def _git(args: list[str]) -> bytes:
    completed = subprocess.run(["git", *args], cwd=REPO_ROOT, check=False, capture_output=True)
    if completed.returncode != 0:
        stderr = completed.stderr.decode("utf-8", "replace").strip()
        raise PackageError(f"git {' '.join(args)} failed: {stderr or completed.returncode}")
    return completed.stdout


def _forbidden_reason(rel: str) -> str | None:
    """Why ``rel`` must never ship, or None. Fails closed: unknown-shape secret-ish paths match."""
    parts = rel.split("/")
    lowered = [part.casefold() for part in parts]
    for part in lowered:
        if part in _FORBIDDEN_DIR_PARTS:
            return f"forbidden path segment '{part}'"
    base = parts[-1]
    folded = base.casefold()
    if base in _FORBIDDEN_BASENAMES:
        return f"forbidden file '{base}'"
    if folded.startswith(".env"):
        return "forbidden environment file"
    if "golden" in folded:
        return "forbidden private golden file"
    if any(folded.endswith(suffix) for suffix in _FORBIDDEN_SUFFIXES):
        return f"forbidden file type '{base}'"
    if folded.endswith(".lock") and base != "uv.lock":
        return "forbidden lock file"
    return None


def _is_whitelisted(rel: str) -> bool:
    if rel in _WHITELIST_FILES:
        return True
    return any(rel.startswith(f"{directory}/") for directory in _WHITELIST_DIRS)


def _collect_from_revision(revision: str) -> dict[str, tuple[bytes, int]]:
    raw = _git(["archive", "--format=tar", revision])
    collected: dict[str, tuple[bytes, int]] = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for member in archive.getmembers():
            rel = member.name
            if member.isdir():
                continue
            if not _is_whitelisted(rel):
                continue
            if member.issym() or member.islnk():
                raise PackageError(f"whitelisted path '{rel}' is a symlink; refusing to ship")
            handle = archive.extractfile(member)
            if handle is None:
                raise PackageError(f"could not read '{rel}' from {revision}")
            collected[rel] = (handle.read(), member.mode)
    return collected


def _collect_from_working_tree() -> dict[str, tuple[bytes, int]]:
    """Collect tracked files from the current tree (uncommitted edits included).

    Enumerated via ``git ls-files`` so untracked caches (``__pycache__``,
    ``.ruff_cache``, scratch output) never enter the candidate set — working-tree
    mode is for testing local edits, not for shipping whatever happens to be on disk.
    """
    collected: dict[str, tuple[bytes, int]] = {}
    listing = _git(["ls-files", "-z"]).decode("utf-8", "replace")
    candidates = {os.path.relpath(entry, ".") for entry in listing.split("\0") if entry}
    for rel in sorted(candidates):
        rel = rel.replace(os.sep, "/")
        if not _is_whitelisted(rel):
            continue
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        if path.is_symlink():
            raise PackageError(f"whitelisted path '{rel}' is a symlink; refusing to ship")
        collected[rel] = (path.read_bytes(), 0o755 if os.access(path, os.X_OK) else 0o644)
    return collected


def _guard_forbidden(members: dict[str, tuple[bytes, int]]) -> None:
    for rel in members:
        reason = _forbidden_reason(rel)
        if reason:
            raise PackageError(f"refusing to package '{rel}': {reason}")
        if not _is_whitelisted(rel):
            raise PackageError(f"refusing to package '{rel}': outside the distribution whitelist")


def _read_versions(members: dict[str, tuple[bytes, int]]) -> dict[str, str]:
    def text(rel: str) -> str:
        if rel not in members:
            raise PackageError(f"required file '{rel}' is missing from the package")
        return members[rel][0].decode("utf-8")

    pyproject = tomllib.loads(text("pyproject.toml"))
    distribution = yaml.safe_load(text(_ARCHIVE_ROOT_FILE))
    plugin = yaml.safe_load(text(_PLUGIN_MANIFEST))
    return {
        "name": str(pyproject["project"]["name"]),
        "pyproject": str(pyproject["project"]["version"]),
        "distribution": str(distribution["version"]),
        "plugin": str(plugin["version"]),
    }


def _check_versions(versions: dict[str, str]) -> None:
    mismatched = {key: value for key, value in versions.items() if key != "name"}
    if len(set(mismatched.values())) != 1:
        raise PackageError(f"version mismatch across manifests: {mismatched}")


def _build_archive_bytes(prefix: str, members: dict[str, tuple[bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for rel in sorted(members):
            content, mode = members[rel]
            info = tarfile.TarInfo(name=f"{prefix}{rel}")
            info.size = len(content)
            info.mtime = 0
            info.mode = mode & 0o777
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.type = tarfile.REGTYPE
            archive.addfile(info, io.BytesIO(content))
    return gzip.compress(buffer.getvalue(), compresslevel=9, mtime=0)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest_files(members: dict[str, tuple[bytes, int]]) -> list[dict[str, object]]:
    return [
        {
            "path": rel,
            "sha256": _sha256_bytes(members[rel][0]),
            "size": len(members[rel][0]),
            "mode": members[rel][1] & 0o777,
        }
        for rel in sorted(members)
    ]


def _parse_dependency_name(spec: str) -> str:
    name = spec.strip()
    for separator in ("[", ">", "<", "=", "~", "!", ";", " "):
        if separator in name:
            name = name.split(separator, 1)[0]
    return name.strip()


def _build_sbom(members: dict[str, tuple[bytes, int]], versions: dict[str, str]) -> dict:
    components: dict[tuple[str, str], dict] = {}

    def add(name: str, version: str | None, *, purl_version: str | None) -> None:
        if not name:
            return
        key = (name.casefold(), version or "")
        if key in components:
            return
        component: dict[str, object] = {"type": "library", "name": name}
        if version:
            component["version"] = version
        if purl_version:
            component["purl"] = f"pkg:pypi/{name}@{purl_version}"
        components[key] = component

    if "uv.lock" in members:
        lock = tomllib.loads(members["uv.lock"][0].decode("utf-8"))
        for package in lock.get("package", []):
            name = str(package.get("name", ""))
            version = package.get("version")
            add(
                name,
                str(version) if version else None,
                purl_version=str(version) if version else None,
            )

    declared: list[str] = []
    if "pyproject.toml" in members:
        pyproject = tomllib.loads(members["pyproject.toml"][0].decode("utf-8"))
        declared.extend(str(item) for item in pyproject.get("project", {}).get("dependencies", []))
        for group in pyproject.get("dependency-groups", {}).values():
            declared.extend(str(item) for item in group)
    if _PLUGIN_MANIFEST in members:
        plugin = yaml.safe_load(members[_PLUGIN_MANIFEST][0].decode("utf-8"))
        declared.extend(str(item) for item in plugin.get("python_dependencies", []))

    locked = {
        name.casefold(): name for name in {component["name"] for component in components.values()}
    }
    for spec in declared:
        name = _parse_dependency_name(spec)
        if not name or name.casefold() in locked:
            continue
        add(name, spec, purl_version=None)

    ordered = [components[key] for key in sorted(components)]
    fingerprint = _sha256_bytes(
        json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    serial = uuid.UUID(fingerprint[:32])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "serialNumber": f"urn:uuid:{serial}",
        "metadata": {
            "component": {
                "type": "application",
                "name": versions["name"],
                "version": versions["pyproject"],
            }
        },
        "components": ordered,
    }


def _member_relpath(name: str, prefix: str) -> str:
    if not name.startswith(prefix):
        raise PackageError(f"archive member '{name}' is outside the expected root '{prefix}'")
    return name[len(prefix) :]


def _inspect_archive(archive_path: Path) -> dict[str, int]:
    """Return {relpath: size} for a safe, whitelisted archive or raise PackageError."""
    files: dict[str, int] = {}
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
        if not members:
            raise PackageError("archive is empty")
        roots = {member.name.split("/", 1)[0] for member in members}
        if len(roots) != 1:
            raise PackageError(f"archive must have a single root directory, found {sorted(roots)}")
        prefix = f"{roots.pop()}/"
        for member in members:
            if member.issym() or member.islnk():
                raise PackageError(f"archive contains a link member '{member.name}'")
            if not member.isfile():
                raise PackageError(f"archive contains a non-file member '{member.name}'")
            if member.name.startswith("/") or ".." in member.name.split("/"):
                raise PackageError(f"archive member '{member.name}' is unsafe (absolute/traversal)")
            rel = _member_relpath(member.name, prefix)
            reason = _forbidden_reason(rel)
            if reason:
                raise PackageError(f"archive member '{rel}': {reason}")
            if not _is_whitelisted(rel):
                raise PackageError(f"archive member '{rel}' is outside the distribution whitelist")
            files[rel] = member.size
    return files


def _extract_safe(archive_path: Path, destination: Path) -> None:
    root = destination.resolve()
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            target = (destination / member.name).resolve()
            if not target.is_relative_to(root):
                raise PackageError(f"archive member '{member.name}' escapes the extraction root")
            handle = archive.extractfile(member)
            if handle is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(handle.read())


def _validate_archive(archive_path: Path) -> dict:
    """Validate the archive in an isolated temp dir; return a summary manifest."""
    files = _inspect_archive(archive_path)
    for rel in _REQUIRED_FILES:
        if rel not in files:
            raise PackageError(f"required file '{rel}' is missing from the archive")
    with tempfile.TemporaryDirectory(prefix="violin-pkg-validate-") as tmp:
        root = Path(tmp)
        _extract_safe(archive_path, root)
        roots = [entry for entry in root.iterdir() if entry.is_dir()]
        if len(roots) != 1:
            raise PackageError("archive did not extract to a single root directory")
        extracted = roots[0]
        versions = _read_versions(
            {
                rel: ((extracted / rel).read_bytes(), 0)
                for rel in _REQUIRED_FILES
                if (extracted / rel).is_file()
            }
        )
        _check_versions(versions)
    return {"files": len(files), "versions": versions}


def _parse_checksums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        digest, filename = parts
        entries[Path(filename.lstrip("*")).name] = digest
    return entries


def _verify(archive_path: Path, checksums_path: Path) -> int:
    errors: list[str] = []
    if not archive_path.is_file():
        print(f"[verify] FAIL: archive not found: {archive_path}")
        return 1
    if not checksums_path.is_file():
        print(f"[verify] FAIL: checksums not found: {checksums_path}")
        return 1
    expected = _parse_checksums(checksums_path).get(archive_path.name)
    if expected is None:
        print(f"[verify] FAIL: no checksum entry for '{archive_path.name}'")
        return 1
    actual = _sha256_file(archive_path)
    if actual != expected:
        errors.append(f"checksum mismatch: expected {expected}, got {actual}")
    try:
        summary = _validate_archive(archive_path)
    except PackageError as exc:
        errors.append(str(exc))
        summary = None
    except (tarfile.TarError, OSError, ValueError, KeyError) as exc:
        errors.append(f"archive is unreadable: {exc}")
        summary = None
    if errors or summary is None:
        for error in errors:
            print(f"[verify] FAIL: {error}")
        return 1
    print(f"[verify] OK: {archive_path.name} sha256={actual} files={summary['files']}")
    return 0


def _emit(output_dir: Path, archive_name: str, archive_bytes: bytes, sbom: dict) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    archive_path = output_dir / archive_name
    archive_path.write_bytes(archive_bytes)
    sbom_path = output_dir / "sbom.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    checksums_path = output_dir / "SHA256SUMS.txt"
    lines = [
        f"{_sha256_bytes(archive_bytes)}  {archive_name}",
        f"{_sha256_bytes(sbom_path.read_bytes())}  sbom.cdx.json",
    ]
    checksums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "archive": archive_path,
        "checksums": checksums_path,
        "sbom": sbom_path,
    }


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--revision", default="HEAD", help="git revision to package (default: HEAD)"
    )
    parser.add_argument(
        "--allow-working-tree",
        action="store_true",
        help="package the current working tree instead of a git revision (testing only)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / "dist",
        help="directory for the archive, SHA256SUMS.txt and sbom.cdx.json (default: dist/)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="build and validate into a temp dir; print paths without writing to --output-dir",
    )
    parser.add_argument("--verify", type=Path, help="verify an existing release archive")
    parser.add_argument("--checksums", type=Path, help="SHA256SUMS.txt used with --verify")
    return parser.parse_args(argv)


def _build(args: argparse.Namespace, output_dir: Path) -> dict:
    if args.allow_working_tree:
        source = "working-tree"
        members = _collect_from_working_tree()
        revision = "working-tree"
        commit = "working-tree"
    else:
        source = f"revision:{args.revision}"
        members = _collect_from_revision(args.revision)
        revision = args.revision
        commit = _git(["rev-parse", args.revision]).decode("utf-8", "replace").strip()
    _guard_forbidden(members)
    versions = _read_versions(members)
    _check_versions(versions)
    archive_name = f"{versions['name']}-{versions['pyproject']}.tar.gz"
    prefix = f"{versions['name']}-{versions['pyproject']}/"
    archive_bytes = _build_archive_bytes(prefix, members)
    sbom = _build_sbom(members, versions)

    emitted = _emit(output_dir, archive_name, archive_bytes, sbom)
    summary = _validate_archive(emitted["archive"])
    manifest = {
        "name": versions["name"],
        "version": versions["pyproject"],
        "source": source,
        "revision": revision,
        "commit": commit,
        "archive": {
            "filename": archive_name,
            "sha256": _sha256_bytes(archive_bytes),
            "size": len(archive_bytes),
        },
        "files": _manifest_files(members),
        "versions": versions,
        "sbom_components": len(sbom["components"]),
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {**emitted, "manifest": manifest_path, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if args.verify is not None:
        if args.checksums is None:
            print("[verify] FAIL: --verify requires --checksums", file=sys.stderr)
            return 2
        return _verify(args.verify, args.checksums)

    if args.allow_working_tree and args.revision != "HEAD":
        print(
            "[package] FAIL: --allow-working-tree cannot be combined with --revision",
            file=sys.stderr,
        )
        return 2
    try:
        if args.dry_run:
            with tempfile.TemporaryDirectory(prefix="violin-pkg-dryrun-") as tmp:
                built = _build(args, Path(tmp))
                print("[package] DRY-RUN: no files written to the output directory")
                print(f"[package] would write archive  : {args.output_dir / built['archive'].name}")
                print(
                    f"[package] would write checksums: {args.output_dir / built['checksums'].name}"
                )
                print(f"[package] would write SBOM     : {args.output_dir / built['sbom'].name}")
                print(
                    f"[package] would write manifest : {args.output_dir / built['manifest'].name}"
                )
                print(
                    f"[package] validated {built['summary']['files']} files "
                    f"(version {built['summary']['versions']['pyproject']})"
                )
            return 0
        built = _build(args, args.output_dir)
    except PackageError as exc:
        print(f"[package] FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"[package] archive   : {built['archive']}")
    print(f"[package] checksums : {built['checksums']}")
    print(f"[package] SBOM      : {built['sbom']}")
    print(f"[package] manifest  : {built['manifest']}")
    print(
        f"[package] OK: {built['summary']['files']} files, "
        f"version {built['summary']['versions']['pyproject']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
