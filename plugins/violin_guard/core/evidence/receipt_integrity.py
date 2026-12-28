"""Authenticate execution receipts and their evidence artifacts.

Signing material never lives in an image or a config. It reaches the guard one
of two ways, strongest last:

* ``VIOLIN_RECEIPT_SIGNING_KEY`` — a private Ed25519 seed passed at launch by an
  isolated runner (the benchmark harness). Read once at import and removed from
  ``os.environ`` so a target subprocess cannot inherit it.
* ``VIOLIN_RECEIPT_KEY`` — a legacy HMAC secret, same runtime-injection rule.
* the installed profile's private key at ``<profile>/state/receipt-signing-key``
  (mode ``0600``), created on first use for a normal engagement.

A configured Ed25519 signing key is used *exclusively*: the weaker HMAC secret is
never forwarded alongside it, so a dual-key deployment cannot be silently
downgraded to HMAC-only receipts. ``receipt_signing_diagnostic`` names the cause
and the supported remedy when no key is available, so an unsigned receipt blocks
closeout with an actionable status rather than a bare "foreign receipt".
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from base64 import b64decode, b64encode
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from filelock import FileLock

RECEIPT_KEY_ENV = "VIOLIN_RECEIPT_KEY"
RECEIPT_SIGNING_KEY_ENV = "VIOLIN_RECEIPT_SIGNING_KEY"
SIGNATURE_FIELD = "receipt_hmac_sha256"
PUBLIC_SIGNATURE_FIELD = "receipt_ed25519"
DIGESTS_FIELD = "evidence_sha256"
REVIEWABLE_RECEIPT_STATUSES = frozenset(
    {"completed", "completed_with_error", "timed_out", "output_limited"}
)


@dataclass(frozen=True, slots=True)
class EvidenceState:
    """What a receipt authenticates today, and the sealed files that have gone stale.

    ``authenticated`` holds resolved absolute paths. ``stale`` holds the
    engagement-relative POSIX paths of sealed files the receipt can no longer
    vouch for: their bytes changed, the file was removed, or it is not a
    regular file any more. Attribute access is deliberate — a bare tuple would
    let an old ``for path in verify_receipt(...)`` silently iterate the groups.
    """

    authenticated: tuple[Path, ...]
    stale: tuple[str, ...]


def _decode_key(value: str | bytes | None) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value if len(value) >= 32 else None
    try:
        decoded = bytes.fromhex(value)
    except ValueError:
        return None
    return decoded if len(decoded) >= 32 else None


def _load_or_create_profile_signing_key(key_path: Path) -> bytes:
    """Load a stable native-profile Ed25519 seed, creating it once at mode 0600.

    The seed is 32 raw bytes. Refusing a symlinked, non-regular, over-shared, or
    foreign-owned file keeps another account or a redirected path from swapping
    the signer. Creation is atomic under a file lock so concurrent guard
    processes agree on one key. Mode ``0600`` and ownership checks apply on
    POSIX; on Windows the file inherits parent directory ACLs.
    """
    key_path.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(str(key_path) + ".lock", timeout=20):
        if key_path.is_symlink():
            raise ValueError(f"native receipt signing key must not be a symlink: {key_path}")
        if key_path.exists():
            metadata = key_path.stat()
            if not key_path.is_file():
                raise ValueError(f"native receipt signing key must be a regular file: {key_path}")
            if os.name != "nt" and metadata.st_mode & 0o077:
                raise ValueError(f"native receipt signing key permissions must be 0600: {key_path}")
            if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
                raise ValueError(
                    f"native receipt signing key must be owned by this user: {key_path}"
                )
            key = key_path.read_bytes()
            if len(key) != 32:
                raise ValueError(f"native receipt signing key must contain 32 bytes: {key_path}")
            return key
        key = secrets.token_bytes(32)
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(key)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            key_path.unlink(missing_ok=True)
            raise
        return key


def _native_profile_signing_key(profile_root: Path | None = None) -> bytes | None:
    """Use profile-local signing only from an installed Hermes profile tree.

    The plugin lives at ``<profile>/plugins/violin_guard/...`` in an installed
    profile, so the profile root is four parents above this module. A profile
    root is recognised by its ``profiles`` path component plus its
    ``config.yaml`` and installed ``plugin.yaml``; a development checkout under
    a repo path (no ``profiles`` component) returns ``None`` and stays on the
    explicit-diagnostic path instead of silently minting a key.
    """
    key_path = _profile_signing_key_path(profile_root)
    return None if key_path is None else _load_or_create_profile_signing_key(key_path)


def _profile_signing_key_path(profile_root: Path | None = None) -> Path | None:
    """Return the profile key path for an installed profile tree, else ``None``."""
    from ..engagement.storage import repo_root

    profile_root = profile_root or repo_root()
    if profile_root.parent.name.casefold() != "profiles":
        return None
    if not (profile_root / "config.yaml").is_file():
        return None
    if not (profile_root / "plugins" / "violin_guard" / "plugin.yaml").is_file():
        return None
    return profile_root / "state" / "receipt-signing-key"


def _persist_injected_signing_key(signing_key: bytes, profile_root: Path | None = None) -> None:
    """Mirror a runner-injected key into the profile key file.

    Child sessions spawn with the signing variable already popped, so without a
    shared file they mint a profile key that the run's own receipts cannot verify
    against. Persisting the run key keeps one key across the whole process tree.
    """
    key_path = _profile_signing_key_path(profile_root)
    if key_path is None:
        return
    try:
        if key_path.read_bytes() == signing_key:
            return
    except FileNotFoundError:
        pass
    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = key_path.with_name(key_path.name + ".tmp")
    descriptor = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(signing_key)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, key_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


# Runner keys take precedence and are removed as the plugin loads so target
# child processes cannot inherit signing material. Ordinary installed Hermes
# profiles use a persistent key held under their private profile state. A
# malformed environment key is a misconfiguration and fails fast at import
# rather than silently sealing unsigned receipts.
_injected_hmac_key = os.environ.pop(RECEIPT_KEY_ENV, None)
_injected_signing_key = os.environ.pop(RECEIPT_SIGNING_KEY_ENV, None)
_RUNTIME_KEY = _decode_key(_injected_hmac_key)
_RUNTIME_SIGNING_KEY = _decode_key(_injected_signing_key)
if _injected_hmac_key is not None and _RUNTIME_KEY is None:
    raise ValueError(f"{RECEIPT_KEY_ENV} must contain at least 32 bytes of hex key material")
if _injected_signing_key is not None and (
    _RUNTIME_SIGNING_KEY is None or len(_RUNTIME_SIGNING_KEY) != 32
):
    raise ValueError(f"{RECEIPT_SIGNING_KEY_ENV} must contain exactly 32 bytes of hex key material")
if _RUNTIME_SIGNING_KEY is not None:
    # Child sessions inherit no signing variable; share the run key through the
    # profile key file so their receipts verify against the run manifest.
    _persist_injected_signing_key(_RUNTIME_SIGNING_KEY)
if _RUNTIME_KEY is None and _RUNTIME_SIGNING_KEY is None:
    _RUNTIME_SIGNING_KEY = _native_profile_signing_key()


def receipt_signing_diagnostic() -> str | None:
    """Explain why receipts cannot be signed, or ``None`` when a key is present.

    When no signing material is configured, execution receipts are sealed
    unsigned and closeout is blocked. The message names both the cause and the
    supported remedy so an operator is not left guessing how to unblock it.
    """
    if _RUNTIME_KEY is not None or _RUNTIME_SIGNING_KEY is not None:
        return None
    return (
        "no receipt-signing key is configured, so execution receipts are unsigned and "
        "closeout is blocked. An installed Hermes profile auto-provisions a private "
        "Ed25519 key at <profile>/state/receipt-signing-key (mode 0600, never baked "
        "into an image or config); for an isolated run pass VIOLIN_RECEIPT_SIGNING_KEY "
        "at launch (the guard pops it from the process environment at import)."
    )


def _with_signing_diagnostic(message: str) -> str:
    diagnostic = receipt_signing_diagnostic()
    if diagnostic is None:
        return message
    return f"{message} — {diagnostic}"


def _canonical_receipt(record: dict[str, Any]) -> bytes:
    unsigned = {
        key: value
        for key, value in record.items()
        if key not in {SIGNATURE_FIELD, PUBLIC_SIGNATURE_FIELD}
    }
    return json.dumps(
        unsigned,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def file_digest(path: Path) -> str:
    """sha256 of one file's bytes."""
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _evidence_paths(record: dict[str, Any], engagement: Path) -> list[Path]:
    evidence_root = (engagement / "evidence").resolve()
    manifest_value = str((record.get("evidence_paths") or {}).get("manifest") or "")
    values = [
        str(value)
        for value in (record.get("evidence_paths") or {}).values()
        if value and str(value) != manifest_value
    ]
    declared_outputs = record.get("declared_evidence_outputs") or []
    if isinstance(declared_outputs, list):
        values.extend(str(value) for value in declared_outputs)
    paths: list[Path] = []
    for value in values:
        declared = Path(value)
        raw = declared if declared.is_absolute() else engagement / declared
        if raw.is_symlink():
            continue
        candidate = raw.resolve()
        if (
            candidate.is_relative_to(evidence_root)
            and candidate.is_file()
            and candidate not in paths
        ):
            paths.append(candidate)
    return paths


def seal_execution_receipt(
    record: dict[str, Any],
    engagement: Path,
    *,
    key: str | bytes | None = None,
    signing_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Bind a completed receipt to the exact evidence bytes it produced.

    With signing material configured the receipt is sealed and its evidence
    digests are covered by the signature. With **no** key configured the
    receipt is returned explicitly unsigned (it carries no ``evidence_sha256``);
    such a receipt does not authenticate and blocks closeout, whose status names
    the cause and remedy via ``receipt_signing_diagnostic``. A key that is
    passed but malformed fails fast here rather than silently sealing unsigned
    output.
    """
    if key is None:
        secret = _RUNTIME_KEY
    else:
        secret = _decode_key(key)
        if secret is None:
            raise ValueError("receipt HMAC key must be at least 32 bytes of hex key material")
    if signing_key is None:
        signer_bytes = _RUNTIME_SIGNING_KEY
    else:
        signer_bytes = _decode_key(signing_key)
        if signer_bytes is None or len(signer_bytes) != 32:
            raise ValueError(
                "receipt Ed25519 signing key must be exactly 32 bytes of hex key material"
            )
    sealed = dict(record)
    sealed.pop(SIGNATURE_FIELD, None)
    sealed.pop(PUBLIC_SIGNATURE_FIELD, None)
    sealed.pop(DIGESTS_FIELD, None)
    if secret is None and signer_bytes is None:
        return sealed
    root = engagement.resolve()
    sealed[DIGESTS_FIELD] = {
        path.relative_to(root).as_posix(): file_digest(path)
        for path in _evidence_paths(sealed, root)
    }
    return _sign_receipt(sealed, secret, signer_bytes)


def _sign_receipt(
    record: dict[str, Any], secret: bytes | None, signer_bytes: bytes | None
) -> dict[str, Any]:
    """Sign a receipt with the strongest configured key: Ed25519 over HMAC."""
    sealed = dict(record)
    sealed.pop(SIGNATURE_FIELD, None)
    sealed.pop(PUBLIC_SIGNATURE_FIELD, None)
    if signer_bytes is not None:
        signer = Ed25519PrivateKey.from_private_bytes(signer_bytes)
        signature = signer.sign(_canonical_receipt(sealed))
        sealed[PUBLIC_SIGNATURE_FIELD] = f"ed25519:{b64encode(signature).decode('ascii')}"
    elif secret is not None:
        signature = hmac.new(secret, _canonical_receipt(sealed), hashlib.sha256).hexdigest()
        sealed[SIGNATURE_FIELD] = f"hmac-sha256:{signature}"
    return sealed


def _signed_digests(
    record: dict[str, Any],
    *,
    key: str | bytes | None = None,
    public_key: str | bytes | None = None,
) -> dict[str, str]:
    """Return the evidence digests a receipt's own signature covers.

    The strongest configured key is authoritative. When an Ed25519 public key is
    available the receipt must carry an Ed25519 signature: the weaker HMAC path
    is never accepted as a fallback, so a dual-key deployment cannot be
    downgraded to an HMAC-only receipt that a signing-key-only deployment
    refuses.
    """
    failure = _with_signing_diagnostic(
        f"receipt is unsigned or foreign: {record.get('execution_id') or 'no execution_id'}"
    )
    public_signature = str(record.get(PUBLIC_SIGNATURE_FIELD) or "")
    if public_key is not None:
        if not public_signature.startswith("ed25519:"):
            raise ValueError(failure)
        try:
            verifier_bytes = (
                public_key if isinstance(public_key, bytes) else bytes.fromhex(public_key)
            )
            verifier = Ed25519PublicKey.from_public_bytes(verifier_bytes)
            verifier.verify(
                b64decode(public_signature.removeprefix("ed25519:"), validate=True),
                _canonical_receipt(record),
            )
        except (ValueError, InvalidSignature) as exc:
            raise ValueError(failure) from exc
    else:
        secret = _decode_key(key)
        signature = str(record.get(SIGNATURE_FIELD) or "")
        if secret is None or not signature.startswith("hmac-sha256:"):
            raise ValueError(failure)
        expected = hmac.new(secret, _canonical_receipt(record), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature.removeprefix("hmac-sha256:"), expected):
            raise ValueError(failure)
    digests = record.get(DIGESTS_FIELD)
    if not isinstance(digests, dict):
        raise ValueError(failure)
    return {str(value): str(digest) for value, digest in digests.items()}


def _evidence_state(
    record: dict[str, Any],
    engagement: Path,
    *,
    key: str | bytes | None = None,
    public_key: str | bytes | None = None,
) -> EvidenceState:
    """Split a receipt's sealed evidence into what it authenticates and what changed.

    Evidence is authenticated file by file: a sealed artifact whose bytes changed
    is stale, but it never disqualifies the siblings its own command produced.
    Callers reject a stale file only when their work relies on it, naming the
    file. ``EvidenceState.stale`` carries the count and the engagement-relative
    paths of the stale sealed files so closeout and finding verification can
    surface them instead of hiding the partial result.
    """
    digests = _signed_digests(record, key=key, public_key=public_key)
    evidence_root = (engagement / "evidence").resolve()
    authenticated: list[Path] = []
    stale: list[str] = []
    for value, expected_digest in digests.items():
        relative = Path(str(value))
        raw = engagement / relative
        if relative.is_absolute() or not raw.resolve().is_relative_to(evidence_root):
            raise ValueError(f"sealed evidence path escapes evidence/: {value}")
        candidate = raw.resolve()
        if raw.is_symlink() or not candidate.is_file():
            stale.append(relative.as_posix())
        elif hmac.compare_digest(file_digest(candidate), str(expected_digest)):
            authenticated.append(candidate)
        else:
            stale.append(relative.as_posix())
    return EvidenceState(tuple(authenticated), tuple(stale))


def verified_evidence_paths(
    record: dict[str, Any],
    engagement: Path,
    *,
    key: str | bytes | None = None,
    public_key: str | bytes | None = None,
) -> tuple[Path, ...] | None:
    """Return the evidence a receipt still authenticates, or None if it authenticates none.

    Stale artifacts are excluded instead of disqualifying the receipt: one rewritten
    file must not cost a receipt the rest of the evidence its own command produced.
    """
    try:
        state = _evidence_state(record, engagement, key=key, public_key=public_key)
    except ValueError:
        return None
    return state.authenticated or None


def _runtime_public_key() -> bytes | None:
    if _RUNTIME_SIGNING_KEY is not None:
        try:
            private_key = Ed25519PrivateKey.from_private_bytes(_RUNTIME_SIGNING_KEY)
        except ValueError as exc:
            raise ValueError("receipt is unsigned or foreign") from exc
        return private_key.public_key().public_bytes_raw()
    return None


def _strongest_runtime_key() -> tuple[bytes | None, bytes | None]:
    """Return the runtime's (hmac_secret, ed25519_public_key), strongest only.

    An Ed25519 signing key is exclusive: the weaker HMAC secret is never
    forwarded alongside it, so verification cannot fall back to HMAC when a
    stronger key is configured.
    """
    if _RUNTIME_SIGNING_KEY is not None:
        return None, _runtime_public_key()
    return _RUNTIME_KEY, None


def complete_execution_accounting(record: dict[str, Any]) -> dict[str, Any]:
    """Authenticate an accounting retry and preserve its sealed evidence identity."""
    secret, public_key = _strongest_runtime_key()
    if (
        secret is not None
        or public_key is not None
        or any(field in record for field in (SIGNATURE_FIELD, PUBLIC_SIGNATURE_FIELD))
    ):
        _signed_digests(record, key=secret, public_key=public_key)
    updated = {**record, "accounting_pending": False}
    updated.pop("accounting_error", None)
    return _sign_receipt(updated, secret, _RUNTIME_SIGNING_KEY if public_key is not None else None)


def verify_runtime_receipt(record: dict[str, Any], engagement: Path) -> EvidenceState:
    """Verify a receipt inside the guard process without exposing signing material."""
    secret, public_key = _strongest_runtime_key()
    return _evidence_state(record, engagement, key=secret, public_key=public_key)


__all__ = [
    "DIGESTS_FIELD",
    "RECEIPT_KEY_ENV",
    "RECEIPT_SIGNING_KEY_ENV",
    "REVIEWABLE_RECEIPT_STATUSES",
    "PUBLIC_SIGNATURE_FIELD",
    "SIGNATURE_FIELD",
    "EvidenceState",
    "file_digest",
    "complete_execution_accounting",
    "receipt_signing_diagnostic",
    "seal_execution_receipt",
    "verify_runtime_receipt",
    "verified_evidence_paths",
]
