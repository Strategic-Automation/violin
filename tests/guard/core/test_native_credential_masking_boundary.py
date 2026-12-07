"""Boundary between native display masking and Violin's report-integrity redaction.

Native Hermes tool *display* masking (``agent/redact.py``) and Violin's own
redaction (``plugins/violin_guard/core/evidence/redaction.py``) are separate
layers that must not be confused:

* The native layer masks secrets for the model/log/display surface. Short tokens
  (under 18 characters) are collapsed to ``***``; longer ones keep a head/tail.
  It is a *display* concern and never rewrites saved artifacts.
* Violin's layer normalizes credential-shaped fields in its own records and uses
  ``[REDACTED]`` markers. ``redact_text``/``redact_single_line`` return a new
  string; they never mutate the file they were rendered from.

These tests use inert, synthetic short fixtures to pin that boundary: raw saved
artifact bytes are preserved verbatim, Violin emits ``[REDACTED]`` (never
``***``), and an ordinary short word in prose is left intact.
"""

from __future__ import annotations

from pathlib import Path

from plugins.violin_guard.core.evidence.redaction import REDACTED, redact_text

# Inert synthetic fixtures — not real credentials.
SHORT_CREDENTIAL = "hunter2"
ORDINARY_SHORT_WORD = "admin"
RAW_ARTIFACT_BODY = (
    "# raw probe artifact (do not modify)\n"
    f"login attempt user={ORDINARY_SHORT_WORD} password={SHORT_CREDENTIAL}\n"
    "response: 200 OK\n"
)


def test_violin_redaction_masks_credentials_with_redacted_marker() -> None:
    redacted = redact_text(f"password={SHORT_CREDENTIAL}")
    assert redacted == f"password={REDACTED}"
    assert "***" not in redacted
    assert SHORT_CREDENTIAL not in redacted


def test_violin_redaction_preserves_ordinary_short_words_in_prose() -> None:
    """An ordinary short word must survive so evidence review stays legible."""
    redacted = redact_text(f"Logged in as {ORDINARY_SHORT_WORD} from 10.0.0.5")
    assert ORDINARY_SHORT_WORD in redacted
    assert "***" not in redacted


def test_raw_saved_artifact_bytes_are_never_mutated_to_masked_marker(tmp_path: Path) -> None:
    artifact = tmp_path / "probe.txt"
    artifact.write_text(RAW_ARTIFACT_BODY, encoding="utf-8")
    original_bytes = artifact.read_bytes()

    # Rendering the artifact through Violin's redaction (the display/report path)
    # returns a new string; it must not rewrite the file on disk.
    rendered = redact_text(artifact.read_text(encoding="utf-8"))

    assert artifact.read_bytes() == original_bytes
    assert artifact.read_text(encoding="utf-8") == RAW_ARTIFACT_BODY
    # The saved artifact keeps the raw credential; only the rendered copy masks it.
    assert SHORT_CREDENTIAL in artifact.read_text(encoding="utf-8")
    assert SHORT_CREDENTIAL not in rendered
    assert "***" not in rendered
    assert REDACTED in rendered
