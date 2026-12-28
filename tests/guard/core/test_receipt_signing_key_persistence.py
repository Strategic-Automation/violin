"""Runner-injected signing keys must reach child sessions through the profile file."""

from __future__ import annotations

import os
from pathlib import Path

from plugins.violin_guard.core.evidence import receipt_integrity


def _installed_profile(root: Path) -> Path:
    profile = root / "profiles" / "violin"
    (profile / "plugins" / "violin_guard").mkdir(parents=True)
    (profile / "config.yaml").write_text("model: {}\n", encoding="utf-8")
    (profile / "plugins" / "violin_guard" / "plugin.yaml").write_text(
        "name: violin_guard\n", encoding="utf-8"
    )
    return profile


def test_injected_signing_key_is_mirrored_for_child_sessions(tmp_path: Path) -> None:
    profile = _installed_profile(tmp_path)
    key = bytes(range(32))

    receipt_integrity._persist_injected_signing_key(key, profile_root=profile)

    key_path = profile / "state" / "receipt-signing-key"
    assert key_path.read_bytes() == key
    if os.name == "posix":
        assert key_path.stat().st_mode & 0o777 == 0o600
    # A child session resolves the same file with no environment key present.
    assert receipt_integrity._native_profile_signing_key(profile_root=profile) == key


def test_injected_signing_key_ignores_a_development_checkout(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()

    receipt_integrity._persist_injected_signing_key(bytes(32), profile_root=checkout)

    assert not (checkout / "state" / "receipt-signing-key").exists()
