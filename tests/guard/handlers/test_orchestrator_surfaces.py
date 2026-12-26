from __future__ import annotations

import json
from pathlib import Path

from plugins.violin_guard.orchestrator import discover_schema_families


def test_discover_schema_families_reads_openapi_txt_capture(tmp_path: Path) -> None:
    recon = tmp_path / "evidence" / "recon"
    recon.mkdir(parents=True)
    spec = {"openapi": "3.0.0", "paths": {"/api/v1/items": {"get": {}}}}
    (recon / "openapi_json.txt").write_text(
        "HTTP/1.1 200 OK\n\n" + json.dumps(spec), encoding="utf-8"
    )

    families = discover_schema_families(tmp_path)

    assert len(families) == 1
    assert families[0]["family"] == "items"
    assert families[0]["untested_ops"] == ["GET /api/v1/items"]
