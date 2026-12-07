"""The shipped profile config must use values Hermes actually recognises.

``display.tool_progress`` once held ``minimal`` — a display tier name, not a
tool-progress mode — which made ``gateway.display_config`` log an
unsupported-value warning on every session start. Pin the value to the modes
Hermes accepts so the warning cannot silently return.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config.yaml"

# Hermes accepts these string modes (plus booleans) for display.tool_progress.
SUPPORTED_TOOL_PROGRESS_MODES = {"off", "new", "all", "verbose", "log"}


def test_display_tool_progress_is_a_supported_hermes_mode() -> None:
    config = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    value = config["display"]["tool_progress"]

    assert isinstance(value, bool) or value in SUPPORTED_TOOL_PROGRESS_MODES, (
        f"display.tool_progress {value!r} is not a supported Hermes mode; "
        f"expected a bool or one of {sorted(SUPPORTED_TOOL_PROGRESS_MODES)}"
    )


def test_display_tool_progress_is_not_the_unsupported_minimal_tier() -> None:
    config = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))

    assert config["display"]["tool_progress"] != "minimal"
