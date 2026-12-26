#!/usr/bin/env python3
"""Redacted offline report package export and self-verifying receipt.

Two subcommands separate producing a portable package from verifying it offline
a portable package and verifying it without trusting the sender:

``export``  Build a self-contained ZIP (or directory) holding an approved report
            plus explicitly selected, redacted attachments and a ``manifest.json``
            recording each file's SHA-256 and size. The original report and
            evidence are only ever read, never mutated.

``verify``  Read an archive in place (no extraction), enforce strict safety
            bounds, and recompute every digest against the manifest. It reports
            two independent axes: ``internal_consistency`` (the package agrees
            with itself) and ``sender_digest`` (the archive matches an
            out-of-band digest the sender supplied).

Design rules worth keeping:

* The manifest carries separate status axes. A valid receipt NEVER implies human
  approval: ``human_review_status`` defaults to ``unknown`` and is only ever set
  from an explicit ``--review-status`` value.
* ``verify`` proves the package is internally complete and unaltered since
  export. It does NOT prove the findings are true or human-reviewed. Those
  limits are stated verbatim in ``verification_limits``.
* Redaction strips credentials/tokens/secrets and absolute local paths; it is a
  best-effort filter, not a guarantee.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Make ``plugins.violin_guard`` importable when run as a standalone script.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from _util import forbidden_reason  # noqa: E402
from _util import is_unsafe_archive_member as _name_is_unsafe  # noqa: E402
from _util import sha256_bytes as _sha256_bytes  # noqa: E402
from _util import sha256_file as _sha256_file  # noqa: E402

from plugins.violin_guard.core.evidence.redaction import redact_text  # noqa: E402

SCHEMA_VERSION = 1
MANIFEST_NAME = "manifest.json"
REDACTED_PATH = "[REDACTED_PATH]"

REVIEW_STATUSES = ("unknown", "pending", "approved", "rejected")
RECEIPT_AUTHENTICITIES = ("verified", "unverified", "unknown")
EVIDENCE_COMPLETENESS = ("complete", "partial", "unknown")

# Strict bounds enforced before any manifest is trusted.
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 256
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
MAX_MANIFEST_BYTES = 512 * 1024
MAX_JSON_DEPTH = 24

VERIFICATION_LIMITS = [
    (
        "Offline verification recomputes each bundled file's SHA-256 and size against"
        " manifest.json; it proves the package is internally complete and unaltered"
        " since export."
    ),
    (
        "It does NOT prove the findings are true, the evidence is authentic, or that a"
        " human reviewed the report."
    ),
    (
        "It does NOT prove this archive matches what the sender produced unless an"
        " out-of-band SHA-256 of the archive is supplied via --sha256 and matches."
    ),
    (
        "Redaction removes known credential and absolute-local-path patterns; it cannot"
        " guarantee that no sensitive material remains."
    ),
    (
        "A valid manifest never implies human approval: human_review_status defaults to"
        " 'unknown' and is only set from an explicit --review-status value."
    ),
]

# Absolute local paths that leak the exporter's machine. Keep to the roots named
# in the spec so ordinary URLs and relative evidence links are untouched.
_ABSOLUTE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/](?:[^\s\"'<>|,;)\]]+[\\/])*[^\s\"'<>|,;)\]]*)"
    r"|(?:/Users/|/home/|/root/)(?:[^\s\"'<>|,;)\]]+/?)+"
)


class ExportError(Exception):
    """A refusal that names exactly why the package was rejected."""


def sanitize_text(value: str) -> str:
    """Redact credentials/tokens/secrets and absolute local paths from text."""
    return _ABSOLUTE_PATH_RE.sub(REDACTED_PATH, redact_text(value))


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse)


def _assert_safe_source(path: Path, *, label: str) -> None:
    if not path.exists():
        raise ExportError(f"{label} does not exist: {path}")
    if path.is_dir():
        raise ExportError(
            f"{label} is a directory ({path}); select explicit files only, never a"
            " raw engagement directory"
        )
    if _is_reparse_or_symlink(path):
        raise ExportError(f"{label} is a symlink or reparse point: {path}")
    reason = forbidden_reason(path.as_posix())
    if reason:
        raise ExportError(f"{label} is a forbidden sensitive file: {reason} ({path.name})")


def _parse_iso_now() -> str:
    return datetime.now(UTC).isoformat()


def _build_package_files(
    report_path: Path,
    attachment_paths: list[Path],
    *,
    redact: bool,
) -> tuple[dict[str, bytes], dict[str, str]]:
    """Return {archive_path: bytes} and a map of old attachment link -> new link."""
    if _name_is_unsafe(report_path.name) or report_path.name == MANIFEST_NAME:
        raise ExportError(f"report has an unsafe archive name: {report_path.name!r}")

    files: dict[str, bytes] = {}
    report_archive_path = report_path.name
    report_bytes = report_path.read_bytes()
    if redact:
        report_bytes = sanitize_text(report_bytes.decode("utf-8", "surrogateescape")).encode(
            "utf-8", "surrogateescape"
        )

    link_map: dict[str, str] = {}
    used_names: set[str] = {report_archive_path}
    for attachment in attachment_paths:
        basename = attachment.name
        if _name_is_unsafe(basename) or basename == MANIFEST_NAME:
            raise ExportError(f"attachment has an unsafe archive name: {basename!r}")
        archive_path = f"attachments/{basename}"
        if archive_path in used_names:
            raise ExportError(f"duplicate attachment basename in package: {basename!r}")
        used_names.add(archive_path)

        data = attachment.read_bytes()
        if redact:
            if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                text = data.decode("utf-16", errors="surrogateescape")
                data = sanitize_text(text).encode("utf-8", errors="surrogateescape")
            else:
                text = data.decode("utf-8", errors="surrogateescape")
                data = sanitize_text(text).encode("utf-8", errors="surrogateescape")
        files[archive_path] = data
        link_map[basename] = archive_path

    if link_map:
        report_text = report_bytes.decode("utf-8", "surrogateescape")
        ordered_names = sorted(link_map, key=len, reverse=True)
        alternation = "|".join(re.escape(name) for name in ordered_names)
        pattern = re.compile(
            rf"(?<![A-Za-z0-9_.-])(?:[^\s\"'()\[\]<>]*[/\\])?(?P<base>{alternation})(?![A-Za-z0-9_.-])"
        )
        normalized_map = {k: v.replace("\\", "/") for k, v in link_map.items()}
        report_text = pattern.sub(lambda m: normalized_map[m.group("base")], report_text)
        report_bytes = report_text.encode("utf-8", "surrogateescape")

    files = {report_archive_path: report_bytes, **files}
    return files, link_map


def export_package(args: argparse.Namespace) -> dict[str, Any]:
    report_path = Path(args.report)
    _assert_safe_source(report_path, label="report")

    attachment_paths: list[Path] = []
    seen: set[Path] = set()
    for raw in args.attachment or []:
        path = Path(raw)
        _assert_safe_source(path, label="attachment")
        resolved = path.resolve()
        if resolved in seen:
            raise ExportError(f"attachment selected twice: {path}")
        seen.add(resolved)
        attachment_paths.append(path)

    files, _link_map = _build_package_files(report_path, attachment_paths, redact=bool(args.redact))

    manifest_files = []
    for archive_path, data in files.items():
        role = "report" if archive_path == report_path.name else "attachment"
        manifest_files.append(
            {
                "archive_path": archive_path,
                "role": role,
                "sha256": _sha256_bytes(data),
                "size_bytes": len(data),
            }
        )

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "created_at": _parse_iso_now(),
        "human_review_status": args.review_status,
        "receipt_authenticity": args.receipt_authenticity,
        "evidence_completeness": args.evidence_completeness,
        "verification_limits": list(VERIFICATION_LIMITS),
        "files": manifest_files,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=False).encode("utf-8") + b"\n"

    output = Path(args.output)
    resolved_output = output.resolve()
    if resolved_output == report_path.resolve() or resolved_output in {
        path.resolve() for path in attachment_paths
    }:
        raise ExportError(f"--output must not be one of the selected inputs: {output}")
    if output.suffix.lower() == ".zip":
        _write_zip(output, files, manifest_bytes)
    else:
        _write_directory(output, files, manifest_bytes)

    return {
        "output": str(output),
        "report": report_path.name,
        "attachments": [f["archive_path"] for f in manifest_files if f["role"] == "attachment"],
        "file_count": len(manifest_files),
        "human_review_status": args.review_status,
        "receipt_authenticity": args.receipt_authenticity,
        "evidence_completeness": args.evidence_completeness,
    }


def _write_zip(output: Path, files: dict[str, bytes], manifest_bytes: bytes) -> None:
    if output.exists() and output.is_dir():
        raise ExportError(f"output is an existing directory: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for archive_path, data in files.items():
            archive.writestr(archive_path, data)
        archive.writestr(MANIFEST_NAME, manifest_bytes)


def _write_directory(output: Path, files: dict[str, bytes], manifest_bytes: bytes) -> None:
    if output.exists():
        if not output.is_dir():
            raise ExportError(f"output exists and is not a directory: {output}")
        if any(output.iterdir()):
            raise ExportError(f"refusing to write into a non-empty directory: {output}")
    output.mkdir(parents=True, exist_ok=True)
    for archive_path, data in files.items():
        target = output / archive_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (output / MANIFEST_NAME).write_bytes(manifest_bytes)


# --- verification -----------------------------------------------------------


def _json_depth(value: Any, level: int = 0) -> int:
    if isinstance(value, dict):
        return max([level, *(_json_depth(v, level + 1) for v in value.values())])
    if isinstance(value, list):
        return max([level, *(_json_depth(v, level + 1) for v in value)])
    return level


def _reject_zip64(blob: bytes) -> None:
    # The ZIP64 End of Central Directory locator/record must never appear.
    if b"PK\x06\x07" in blob or b"PK\x06\x06" in blob:
        raise ExportError("archive uses ZIP64 structures; rejected by safety policy")


def _read_member_bounded(
    archive: zipfile.ZipFile, name: str, *, max_bytes: int, digest_only: bool = False
) -> tuple[bytes, int, str]:
    """Stream one ZIP member enforcing ``max_bytes`` against actual decompressed size."""
    hasher = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0
    try:
        with archive.open(name, "r") as member:
            while True:
                chunk = member.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ExportError(
                        f"member {name!r} exceeds byte safety limit ({max_bytes} bytes)"
                    )
                hasher.update(chunk)
                if not digest_only:
                    chunks.append(chunk)
    except (zipfile.BadZipFile, zlib.error, RuntimeError, OSError) as exc:
        raise ExportError(f"failed reading ZIP member {name!r}: {exc}") from exc
    return (b"" if digest_only else b"".join(chunks)), total, hasher.hexdigest()


def _inspect_archive(path: Path) -> dict[str, Any]:
    archive_size = path.stat().st_size
    if archive_size > MAX_ARCHIVE_BYTES:
        raise ExportError(
            f"archive is {archive_size} bytes, over the {MAX_ARCHIVE_BYTES} byte limit"
        )

    with path.open("rb") as handle:
        handle.seek(max(0, archive_size - 65557))
        tail = handle.read()
    _reject_zip64(tail)

    issues: dict[str, list[str]] = {"missing": [], "altered": [], "extra": []}
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES:
                raise ExportError(f"archive has {len(infos)} entries, over the {MAX_ENTRIES} limit")

            names: list[str] = []
            expanded = 0
            for info in infos:
                name = info.filename
                if _name_is_unsafe(name):
                    raise ExportError(f"unsafe or path-traversing member name: {name!r}")
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise ExportError(f"symlink member rejected: {name!r}")
                if info.is_dir():
                    continue
                expanded += info.file_size
                if expanded > MAX_EXPANDED_BYTES:
                    raise ExportError(f"expanded size exceeds {MAX_EXPANDED_BYTES} bytes")
                names.append(name)

            if len(names) != len(set(names)):
                raise ExportError("archive contains duplicate member names")

            if MANIFEST_NAME not in names:
                raise ExportError(f"archive is missing {MANIFEST_NAME}")

            manifest_bytes, _, _ = _read_member_bounded(
                archive, MANIFEST_NAME, max_bytes=MAX_MANIFEST_BYTES
            )
            try:
                manifest = json.loads(manifest_bytes)
            except json.JSONDecodeError as exc:
                raise ExportError(f"manifest is not valid JSON: {exc}") from exc
            if _json_depth(manifest) > MAX_JSON_DEPTH:
                raise ExportError(f"manifest JSON exceeds depth {MAX_JSON_DEPTH}")
            schema_version = manifest.get("schema_version") if isinstance(manifest, dict) else None
            if (
                not isinstance(manifest, dict)
                or isinstance(schema_version, bool)
                or schema_version != SCHEMA_VERSION
            ):
                raise ExportError("manifest schema_version is not 1")
            declared = manifest.get("files")
            if not isinstance(declared, list):
                raise ExportError("manifest 'files' must be a list")

            declared_paths: set[str] = set()
            for entry in declared:
                if not isinstance(entry, dict):
                    raise ExportError("manifest file entry is not an object")
                archive_path = entry.get("archive_path")
                if not isinstance(archive_path, str) or _name_is_unsafe(archive_path):
                    raise ExportError(f"manifest lists an unsafe path: {archive_path!r}")
                if archive_path in declared_paths:
                    raise ExportError(f"manifest contains duplicate archive_path: {archive_path!r}")
                size_val = entry.get("size_bytes")
                if isinstance(size_val, bool) or not isinstance(size_val, int) or size_val < 0:
                    raise ExportError(
                        f"manifest entry {archive_path!r} has invalid size_bytes: {size_val!r}"
                    )
                declared_paths.add(archive_path)

            present = {name for name in names if name != MANIFEST_NAME}
            issues["missing"] = sorted(declared_paths - present)
            issues["extra"] = sorted(present - declared_paths)

            remaining_budget = MAX_EXPANDED_BYTES - len(manifest_bytes)
            for entry in declared:
                archive_path = entry["archive_path"]
                if archive_path not in present:
                    continue
                _, actual_size, actual_sha256 = _read_member_bounded(
                    archive,
                    archive_path,
                    max_bytes=remaining_budget,
                    digest_only=True,
                )
                remaining_budget -= actual_size
                if actual_size != entry["size_bytes"] or actual_sha256 != entry.get("sha256"):
                    issues["altered"].append(archive_path)
    except (zipfile.BadZipFile, zlib.error, RuntimeError, OSError) as exc:
        raise ExportError(f"not a readable ZIP archive: {exc}") from exc

    consistent = not any(issues.values())
    return {
        "archive": str(path),
        "archive_sha256": _sha256_file(path),
        "archive_size_bytes": archive_size,
        "entry_count": len(names),
        "schema_version": manifest.get("schema_version"),
        "human_review_status": manifest.get("human_review_status"),
        "receipt_authenticity": manifest.get("receipt_authenticity"),
        "evidence_completeness": manifest.get("evidence_completeness"),
        "verification_limits": manifest.get("verification_limits", []),
        "internal_consistency": "pass" if consistent else "fail",
        "issues": issues,
    }


def verify_package(args: argparse.Namespace) -> dict[str, Any]:
    path = Path(args.archive)
    if not path.is_file():
        raise ExportError(f"archive not found: {path}")
    if _is_reparse_or_symlink(path):
        raise ExportError(f"refusing to verify a symlink or reparse point: {path}")

    result = _inspect_archive(path)

    expected = (args.sha256 or "").strip().lower()
    if not expected:
        result["sender_digest"] = "absent"
        result["sender_digest_note"] = (
            "No --sha256 supplied. Absence cannot prove completeness: a replacement"
            " archive with a coherent internal manifest would pass internal_consistency."
        )
    elif expected == result["archive_sha256"]:
        result["sender_digest"] = "matched"
        result["sender_digest_note"] = "Archive SHA-256 matches the sender-supplied digest."
    else:
        result["sender_digest"] = "MISMATCHED"
        result["sender_digest_note"] = (
            f"Archive SHA-256 {result['archive_sha256']} does not match supplied {expected}."
        )
    return result


def _print_export(result: dict[str, Any]) -> int:
    print(f"Exported report package: {result['output']}")
    print(f"  report:       {result['report']}")
    print(f"  attachments:  {len(result['attachments'])}")
    print(f"  files:        {result['file_count']}")
    print(f"  human_review_status:   {result['human_review_status']}")
    print(f"  receipt_authenticity:  {result['receipt_authenticity']}")
    print(f"  evidence_completeness: {result['evidence_completeness']}")
    print("A valid package does not imply human approval (default: unknown).")
    return 0


def _print_verify(result: dict[str, Any]) -> int:
    print(f"Package: {result['archive']}")
    print(f"  archive_sha256:        {result['archive_sha256']}")
    print(f"  entries:               {result['entry_count']}")
    print(f"  human_review_status:   {result['human_review_status']}")
    print(f"  receipt_authenticity:  {result['receipt_authenticity']}")
    print(f"  evidence_completeness: {result['evidence_completeness']}")
    print()
    print(f"internal_consistency: {result['internal_consistency']}")
    for kind in ("missing", "altered", "extra"):
        names = result["issues"][kind]
        if names:
            print(f"  {kind}: {', '.join(names)}")
    print(f"sender_digest: {result['sender_digest']}")
    if result.get("sender_digest_note"):
        print(f"  {result['sender_digest_note']}")
    ok = result["internal_consistency"] == "pass" and result.get("sender_digest") != "MISMATCHED"
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Redacted offline report package export and self-verification."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    export = sub.add_parser("export", help="Build a self-contained redacted package.")
    export.add_argument("--report", required=True, help="Path to the approved report file.")
    export.add_argument(
        "--attachment",
        action="append",
        default=[],
        help="Explicitly selected attachment (repeatable). Never auto-globbed.",
    )
    export.add_argument("--output", required=True, help="Output .zip path or directory.")
    export.add_argument(
        "--review-status",
        choices=REVIEW_STATUSES,
        default="unknown",
        help="Human review status; defaults to unknown and is never auto-approved.",
    )
    export.add_argument(
        "--receipt-authenticity",
        choices=RECEIPT_AUTHENTICITIES,
        default="unknown",
    )
    export.add_argument(
        "--evidence-completeness",
        choices=EVIDENCE_COMPLETENESS,
        default="unknown",
    )
    export.add_argument(
        "--redact",
        action="store_true",
        help="Redact credentials/tokens/secrets and absolute local paths.",
    )
    export.set_defaults(func=export_package)

    verify = sub.add_parser("verify", help="Verify an archive in place without extracting.")
    verify.add_argument("archive", help="Path to the .zip package.")
    verify.add_argument(
        "--sha256",
        default=None,
        help="Out-of-band SHA-256 of the archive supplied by the sender.",
    )
    verify.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    verify.set_defaults(func=verify_package)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.func(args)
    except ExportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2))
        ok = (
            result.get("internal_consistency", "pass") == "pass"
            and result.get("sender_digest") != "MISMATCHED"
        )
        return 0 if ok else 1
    if args.command == "export":
        return _print_export(result)
    return _print_verify(result)


if __name__ == "__main__":
    sys.exit(main())
