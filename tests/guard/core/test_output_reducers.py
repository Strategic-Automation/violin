"""Tests for deterministic scanner output reducers, exec wiring, CLI, and size reduction."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from plugins.violin_guard import handlers as service
from plugins.violin_guard.core import schemas
from plugins.violin_guard.core.evidence import receipt_integrity
from plugins.violin_guard.core.evidence.reducers import (
    ADVISORY,
    infer_reducer_spec,
    reduce_evidence,
)
from tests.guard.handlers._burst_helpers import eng as eng  # noqa: F401

ROOT = Path(__file__).resolve().parents[3]
CLI_SCRIPT = ROOT / "scripts" / "violin_guard.py"

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX evidence/recon/nmap.xml 10.10.10.10">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.10.10.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.test" type="PTR"/></hostnames>
    <ports>
      <extraports state="filtered" count="996"/>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.24.0" method="probed" conf="10">
          <cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="8443">
        <state state="open" reason="syn-ack"/>
        <service name="tcpwrapped" method="probed" conf="8"/>
      </port>
      <port protocol="tcp" portid="9000">
        <state state="open" reason="syn-ack"/>
        <service name="cslistener" method="table" conf="3"/>
      </port>
    </ports>
  </host>
  <runstats><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


def _write_file_argv(path: Path, content: str) -> list[str]:
    return [
        sys.executable,
        "-c",
        (
            "import pathlib, sys; "
            "p = pathlib.Path(sys.argv[1]); "
            "p.parent.mkdir(parents=True, exist_ok=True); "
            "p.write_text(sys.argv[2], encoding='utf-8')"
        ),
        str(path),
        content,
    ]


def test_nmap_xml_normal_and_anomalies(tmp_path: Path) -> None:
    xml_path = tmp_path / "nmap.xml"
    xml_path.write_text(SAMPLE_NMAP_XML, encoding="utf-8")
    before_bytes = xml_path.read_bytes()

    reduced = reduce_evidence(
        tool="nmap",
        fmt="xml",
        path=xml_path,
        receipt_path="evidence/executions/r1.json",
    )

    assert reduced["status"] == "ok"
    assert reduced["reducer_available"] is True
    assert reduced["advisory"] == ADVISORY
    assert reduced["evidence_path"] == str(xml_path)
    assert reduced["receipt_path"] == "evidence/executions/r1.json"
    assert reduced["truncated"] is False
    assert reduced["total_items"] == 4
    assert reduced["counts"]["hosts_total"] == 1
    assert reduced["counts"]["hosts_by_state"] == {"up": 1}
    assert reduced["counts"]["ports_total"] == 4
    assert reduced["counts"]["ports_by_state"] == {"open": 4}
    assert reduced["counts"]["anomaly_count"] == 3

    anomaly_types = {entry["type"] for entry in reduced["counts"]["anomalies"]}
    assert anomaly_types == {"extraports_filtered", "tcpwrapped", "low_confidence_service"}

    ssh_item = next(item for item in reduced["items"] if item["port"] == 22)
    assert ssh_item["host"] == "10.10.10.10"
    assert ssh_item["host_state"] == "up"
    assert ssh_item["protocol"] == "tcp"
    assert ssh_item["state"] == "open"
    assert ssh_item["service"] == "ssh"
    assert ssh_item["product"] == "OpenSSH"
    assert ssh_item["version"] == "8.9p1"
    assert ssh_item["extrainfo"] == "Ubuntu Linux; protocol 2.0"
    assert ssh_item["method"] == "probed"
    assert ssh_item["conf"] == 10
    assert ssh_item["cpe"] == ["cpe:/a:openbsd:openssh:8.9p1"]

    assert xml_path.read_bytes() == before_bytes


def test_nmap_xml_empty_scan_and_malformed(tmp_path: Path) -> None:
    empty_scan = tmp_path / "empty_scan.xml"
    empty_scan.write_text(
        '<nmaprun scanner="nmap"><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>',
        encoding="utf-8",
    )
    res_empty = reduce_evidence(tool="nmap", fmt="xml", path=empty_scan)
    assert res_empty["status"] == "ok"
    assert res_empty["total_items"] == 0
    assert res_empty["items"] == []
    assert res_empty["truncated"] is False

    malformed = tmp_path / "broken.xml"
    malformed.write_text("<nmaprun><host><unclosed></nmaprun>", encoding="utf-8")
    res_bad = reduce_evidence(tool="nmap", fmt="xml", path=malformed)
    assert res_bad["status"] == "reducer_failed"
    assert res_bad["reducer_error"]
    assert res_bad["advisory"] == ADVISORY


@pytest.mark.parametrize(
    "payload",
    [
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>',
        '<!doctype nmaprun SYSTEM "http://127.0.0.1:8000/evil.dtd"><nmaprun/>',
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><nmaprun>&lol2;</nmaprun>',
    ],
)
def test_nmap_xml_rejects_xxe_and_entity_declarations(tmp_path: Path, payload: str) -> None:
    xml_path = tmp_path / "xxe.xml"
    xml_path.write_text(payload, encoding="utf-8")
    before = xml_path.read_bytes()

    res = reduce_evidence(tool="nmap", fmt="xml", path=xml_path)
    assert res["status"] == "reducer_failed"
    assert "DOCTYPE" in res["reducer_error"] or "ENTITY" in res["reducer_error"]
    assert res["items"] == []
    assert xml_path.read_bytes() == before


def test_nmap_xml_accepts_the_doctype_nmap_itself_emits(tmp_path: Path) -> None:
    """Real `nmap -oX` output always carries `<!DOCTYPE nmaprun>`.

    Rejecting every DOCTYPE made the reducer unusable on exactly the evidence it
    exists to summarise, and the fixture above never carried one, so the failure
    only ever surfaced inside a live engagement.
    """
    xml_path = tmp_path / "real-nmap.xml"
    body = SAMPLE_NMAP_XML.split("\n", 1)[1]
    xml_path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n' + body,
        encoding="utf-8",
    )

    res = reduce_evidence(tool="nmap", fmt="xml", path=xml_path)
    assert res["status"] == "ok", res["reducer_error"]
    assert res["counts"]["ports_total"] == 4
    assert res["items"][0]["service"] == "ssh"


def test_nmap_xml_still_rejects_a_doctype_internal_subset(tmp_path: Path) -> None:
    xml_path = tmp_path / "subset.xml"
    xml_path.write_text(
        '<!DOCTYPE nmaprun [<!ELEMENT nmaprun ANY>]><nmaprun scanner="nmap"/>',
        encoding="utf-8",
    )
    res = reduce_evidence(tool="nmap", fmt="xml", path=xml_path)
    assert res["status"] == "reducer_failed"
    assert "DOCTYPE" in res["reducer_error"]


def test_nuclei_jsonl_normal_empty_malformed_and_truncated(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "nuclei.jsonl"
    records = [
        {
            "template-id": "CVE-2021-41773",
            "info": {"name": "Apache Path Traversal", "severity": "high"},
            "host": "http://10.10.10.10",
            "matched-at": "http://10.10.10.10/cgi-bin/.%2e/etc/passwd",
            "matcher-name": "passwd-read",
            "extracted-results": ["root:x:0:0:root:/root:/bin/bash"],
        },
        {
            "template-id": "tech-detect",
            "info": {"name": "Tech Detect", "severity": "info"},
            "host": "http://10.10.10.10",
            "matched-at": "http://10.10.10.10",
            "matcher-name": "nginx",
        },
        {
            "template-id": "tech-detect",
            "info": {"name": "Tech Detect", "severity": "info"},
            "host": "http://10.10.10.11",
            "matched-at": "http://10.10.10.11",
            "matcher-name": "apache",
        },
    ]
    jsonl_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    res = reduce_evidence(tool="nuclei", fmt="jsonl", path=jsonl_path)
    assert res["status"] == "ok"
    assert res["reducer_available"] is True
    assert res["total_items"] == 3
    assert res["truncated"] is False
    assert res["counts"]["matches"] == 3
    assert res["counts"]["by_severity"] == {"high": 1, "info": 2}
    assert res["counts"]["by_template"] == {"tech-detect": 2, "CVE-2021-41773": 1}
    assert res["counts"]["by_host"] == {"http://10.10.10.10": 2, "http://10.10.10.11": 1}
    assert res["items"][0] == {
        "template_id": "CVE-2021-41773",
        "name": "Apache Path Traversal",
        "severity": "high",
        "host": "http://10.10.10.10",
        "matched_at": "http://10.10.10.10/cgi-bin/.%2e/etc/passwd",
        "matcher_name": "passwd-read",
        "extracted_results": ["root:x:0:0:root:/root:/bin/bash"],
    }

    capped = reduce_evidence(tool="nuclei", fmt="jsonl", path=jsonl_path, max_items=1)
    assert capped["status"] == "ok"
    assert capped["truncated"] is True
    assert capped["total_items"] == 3
    assert len(capped["items"]) == 1

    empty_jsonl = tmp_path / "empty.jsonl"
    empty_jsonl.write_text("", encoding="utf-8")
    res_empty = reduce_evidence(tool="nuclei", fmt="jsonl", path=empty_jsonl)
    assert res_empty["status"] == "ok"
    assert res_empty["total_items"] == 0
    assert res_empty["items"] == []

    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text('{"template-id":"ok"}\n{not-json}\n', encoding="utf-8")
    res_bad = reduce_evidence(tool="nuclei", fmt="jsonl", path=bad_jsonl)
    assert res_bad["status"] == "reducer_failed"
    assert "line 2" in res_bad["reducer_error"]


@pytest.mark.parametrize("fmt", ["json", "ejson"])
def test_ffuf_json_and_ejson(tmp_path: Path, fmt: str) -> None:
    ffuf_path = tmp_path / f"ffuf.{fmt}"
    payload = {
        "commandline": f"ffuf -u http://10.10.10.10/FUZZ -w w.txt -of {fmt} -o ffuf.{fmt}",
        "results": [
            {
                "input": {"FUZZ": "admin"},
                "status": 302,
                "length": 154,
                "words": 10,
                "lines": 5,
                "redirectlocation": "http://10.10.10.10/login",
                "content-type": "text/html; charset=utf-8",
                "url": "http://10.10.10.10/admin",
            },
            {
                "input": {"FUZZ": "health"},
                "status": 200,
                "length": 42,
                "words": 2,
                "lines": 1,
                "redirectlocation": "",
                "content-type": "application/json",
                "url": "http://10.10.10.10/health",
            },
        ],
    }
    ffuf_path.write_text(json.dumps(payload), encoding="utf-8")

    res = reduce_evidence(tool="ffuf", fmt=fmt, path=ffuf_path)
    assert res["status"] == "ok"
    assert res["reducer_available"] is True
    assert res["total_items"] == 2
    assert res["counts"]["matches"] == 2
    assert res["counts"]["by_status"] == {"200": 1, "302": 1}
    assert res["items"][0] == {
        "url": "http://10.10.10.10/admin",
        "input": {"FUZZ": "admin"},
        "status": 302,
        "length": 154,
        "words": 10,
        "lines": 5,
        "redirectlocation": "http://10.10.10.10/login",
        "content-type": "text/html; charset=utf-8",
    }

    empty_ffuf = tmp_path / f"empty.{fmt}"
    empty_ffuf.write_text(json.dumps({"results": []}), encoding="utf-8")
    res_empty = reduce_evidence(tool="ffuf", fmt=fmt, path=empty_ffuf)
    assert res_empty["status"] == "ok"
    assert res_empty["total_items"] == 0
    assert res_empty["items"] == []

    bad_ffuf = tmp_path / f"bad.{fmt}"
    bad_ffuf.write_text('{"no_results": true}', encoding="utf-8")
    res_bad = reduce_evidence(tool="ffuf", fmt=fmt, path=bad_ffuf)
    assert res_bad["status"] == "reducer_failed"


def test_generic_fallback_and_missing_file(tmp_path: Path) -> None:
    raw = tmp_path / "gobuster.txt"
    raw.write_text("/admin (Status: 200)\n", encoding="utf-8")
    before = raw.read_bytes()

    fallback = reduce_evidence(
        tool="gobuster",
        fmt="txt",
        path=raw,
        receipt_path="evidence/executions/r2.json",
    )
    assert fallback["status"] == "ok"
    assert fallback["reducer_available"] is False
    assert fallback["items"] == []
    assert fallback["counts"] == {}
    assert fallback["advisory"] == ADVISORY
    assert str(raw) in fallback["summary"]
    assert "evidence/executions/r2.json" in fallback["summary"]
    assert raw.read_bytes() == before

    missing = reduce_evidence(tool="nmap", fmt="xml", path=tmp_path / "does-not-exist.xml")
    assert missing["status"] == "reducer_failed"
    assert missing["reducer_error"]


def test_max_bytes_and_max_items_enforced(tmp_path: Path) -> None:
    ffuf_path = tmp_path / "large_ffuf.json"
    results = [
        {
            "input": {"FUZZ": f"endpoint-{i:04d}"},
            "status": 200,
            "length": 1024 + i,
            "words": 50,
            "lines": 12,
            "redirectlocation": "",
            "content-type": "application/json",
            "url": f"http://10.10.10.10/api/v1/resource/{i:04d}/details",
        }
        for i in range(120)
    ]
    ffuf_path.write_text(json.dumps({"results": results}), encoding="utf-8")

    res_items = reduce_evidence(tool="ffuf", fmt="json", path=ffuf_path, max_items=10)
    assert res_items["truncated"] is True
    assert res_items["total_items"] == 120
    assert len(res_items["items"]) == 10

    res_bytes = reduce_evidence(
        tool="ffuf", fmt="json", path=ffuf_path, max_items=100, max_bytes=1024
    )
    assert res_bytes["truncated"] is True
    assert res_bytes["total_items"] == 120
    assert len(res_bytes["items"]) < 10
    encoded = json.dumps(res_bytes, ensure_ascii=False).encode("utf-8")
    assert len(encoded) <= 1024


def test_infer_reducer_spec_only_trusts_command_and_extension() -> None:
    assert infer_reducer_spec(
        "nmap -sV -oX evidence/recon/nmap.xml 10.10.10.10",
        ["evidence/recon/nmap.xml"],
    ) == ("nmap", "xml")
    assert infer_reducer_spec(
        "sudo /usr/bin/nmap -oA evidence/recon/scan 10.10.10.10",
        ["evidence/recon/scan.nmap", "evidence/recon/scan.xml"],
    ) == ("nmap", "xml")
    assert infer_reducer_spec(
        "nuclei -u http://10.10.10.10 -jsonl -o evidence/recon/nuclei.jsonl",
        ["evidence/recon/nuclei.jsonl"],
    ) == ("nuclei", "jsonl")
    assert infer_reducer_spec(
        "ffuf -u http://10.10.10.10/FUZZ -w w.txt -of ejson -o evidence/recon/ffuf.ejson",
        ["evidence/recon/ffuf.ejson"],
    ) == ("ffuf", "ejson")

    assert (
        infer_reducer_spec(
            "curl -i http://10.10.10.10/ffuf.json -o evidence/recon/ffuf.json",
            ["evidence/recon/ffuf.json"],
        )
        is None
    )
    assert (
        infer_reducer_spec(
            "echo 'nmap -oX out.xml' > evidence/recon/out.xml",
            ["evidence/recon/out.xml"],
        )
        is None
    )


def test_exec_schema_reducer_args() -> None:
    default_model = schemas.validate_args(
        schemas.ExecArgsModel,
        {
            "eng_dir": "/tmp/eng",
            "phase": "RECON",
            "command": "nmap -oX evidence/recon/n.xml 10.0.0.1",
            "target": "10.0.0.1",
        },
    )
    assert default_model.reduce_output is False
    assert default_model.reducer_max_items == 50

    with pytest.raises(ValidationError):
        schemas.validate_args(
            schemas.ExecArgsModel,
            {
                "eng_dir": "/tmp/eng",
                "phase": "RECON",
                "command": "nmap 10.0.0.1",
                "target": "10.0.0.1",
                "reducer_max_items": 201,
            },
        )


def test_handle_exec_opt_in_reduction_preserves_file_and_receipt_integrity(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    out_xml = eng / "evidence" / "recon" / "nmap.xml"
    out_notes = eng / "evidence" / "recon" / "notes.txt"
    expected_xml_digest = hashlib.sha256(SAMPLE_NMAP_XML.encode("utf-8")).hexdigest()

    # Run a mixed-output command with reduce_output=True
    writer_script = (
        "import pathlib, sys; "
        "p1, p2 = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]); "
        "p1.parent.mkdir(parents=True, exist_ok=True); "
        "p1.write_bytes(sys.argv[3].encode('utf-8')); "
        "p2.write_bytes(b'raw notes\\n')"
    )
    data = json.loads(
        service.handle_exec(
            {
                "eng_dir": str(eng),
                "scope": str(eng / "scope" / "scope.yaml"),
                "phase": "recon",
                "command": "nmap -sV -oX evidence/recon/nmap.xml 10.10.10.10",
                "target": "10.10.10.10",
                "session_id": "ts",
                "evidence_outputs": [
                    "evidence/recon/nmap.xml",
                    "evidence/recon/notes.txt",
                ],
                "reduce_output": True,
                "reducer_max_items": 2,
            },
            _internal_argv=[
                sys.executable,
                "-c",
                writer_script,
                str(out_xml),
                str(out_notes),
                SAMPLE_NMAP_XML,
            ],
        )
    )

    assert data["status"] == "ok"
    assert data["execution_status"] == "completed"
    assert out_xml.read_bytes() == SAMPLE_NMAP_XML.encode("utf-8")

    manifest_rel = data["evidence_paths"]["manifest"]
    manifest = json.loads((eng / manifest_rel).read_text(encoding="utf-8"))
    assert (
        manifest[receipt_integrity.DIGESTS_FIELD]["evidence/recon/nmap.xml"] == expected_xml_digest
    )
    evidence_state = receipt_integrity.verify_runtime_receipt(manifest, eng)
    assert out_xml.resolve() in evidence_state.authenticated
    assert evidence_state.stale == ()

    reduced = data["reduced_outputs"]
    assert len(reduced) == 2
    xml_entry = next(r for r in reduced if r["evidence_path"] == "evidence/recon/nmap.xml")
    assert xml_entry["status"] == "ok"
    assert xml_entry["reducer_available"] is True
    assert xml_entry["receipt_path"] == manifest_rel
    assert xml_entry["truncated"] is True
    assert xml_entry["total_items"] == 4
    assert len(xml_entry["items"]) == 2
    assert xml_entry["advisory"] == ADVISORY

    notes_entry = next(r for r in reduced if r["evidence_path"] == "evidence/recon/notes.txt")
    assert notes_entry["status"] == "ok"
    assert notes_entry["reducer_available"] is False


def test_handle_exec_malformed_output_does_not_fail_execution_or_receipt(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    out_xml = eng / "evidence" / "recon" / "bad.xml"
    data = json.loads(
        service.handle_exec(
            {
                "eng_dir": str(eng),
                "scope": str(eng / "scope" / "scope.yaml"),
                "phase": "recon",
                "command": "nmap -sV -oX evidence/recon/bad.xml 10.10.10.10",
                "target": "10.10.10.10",
                "session_id": "ts",
                "evidence_outputs": ["evidence/recon/bad.xml"],
                "reduce_output": True,
            },
            _internal_argv=_write_file_argv(out_xml, "<nmaprun><broken"),
        )
    )

    assert data["status"] == "ok"
    assert data["execution_status"] == "completed"
    manifest = json.loads((eng / data["evidence_paths"]["manifest"]).read_text(encoding="utf-8"))
    evidence_state = receipt_integrity.verify_runtime_receipt(manifest, eng)
    assert out_xml.resolve() in evidence_state.authenticated
    assert data["reduced_outputs"][0]["status"] == "reducer_failed"
    assert data["reduced_outputs"][0]["reducer_error"]


def test_handle_exec_default_omits_reduced_outputs(
    eng: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_KEY", b"k" * 32)
    monkeypatch.setattr(receipt_integrity, "_RUNTIME_SIGNING_KEY", None)

    out_xml = eng / "evidence" / "recon" / "nmap_default.xml"
    data = json.loads(
        service.handle_exec(
            {
                "eng_dir": str(eng),
                "scope": str(eng / "scope" / "scope.yaml"),
                "phase": "recon",
                "command": "nmap -sV -oX evidence/recon/nmap_default.xml 10.10.10.10",
                "target": "10.10.10.10",
                "session_id": "ts",
                "evidence_outputs": ["evidence/recon/nmap_default.xml"],
            },
            _internal_argv=_write_file_argv(out_xml, SAMPLE_NMAP_XML),
        )
    )
    assert data["status"] == "ok"
    assert "reduced_outputs" not in data


def test_cli_reduce_evidence(tmp_path: Path) -> None:
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(SAMPLE_NMAP_XML, encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "reduce-evidence",
            "--tool",
            "nmap",
            "--format",
            "xml",
            "--path",
            str(xml_path),
            "--receipt",
            "evidence/executions/r1.json",
            "--max-items",
            "2",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["status"] == "ok"
    assert parsed["receipt_path"] == "evidence/executions/r1.json"
    assert parsed["truncated"] is True
    assert len(parsed["items"]) == 2

    bad_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "reduce-evidence",
            "--tool",
            "nmap",
            "--format",
            "xml",
            "--path",
            str(tmp_path / "missing.xml"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert bad_proc.returncode == 1
    bad_parsed = json.loads(bad_proc.stdout)
    assert bad_parsed["status"] == "reducer_failed"


def test_benchmark_material_size_reduction_preserving_routing_fields(tmp_path: Path) -> None:
    """Verify material context/byte reduction vs raw outputs while preserving routing fields."""
    # 1. Large Nmap XML (200 ports across 2 hosts, verbose script/metadata padding)
    ports_xml = "\n".join(
        f'<port protocol="tcp" portid="{1000 + i}">'
        f'<state state="open" reason="syn-ack" reason_ttl="64"/>'
        f'<service name="http" product="Apache httpd" version="2.4.57" '
        f'extrainfo="Debian; verbose-banner-padding-{"x" * 120}" method="probed" conf="10">'
        f"<cpe>cpe:/a:apache:http_server:2.4.57</cpe></service>"
        f'<script id="http-title" output="Service {i} title {"y" * 180}"/></port>'
        for i in range(200)
    )
    nmap_raw = (
        '<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/>'
        '<address addr="10.10.10.10" addrtype="ipv4"/><ports>'
        + ports_xml
        + "</ports></host></nmaprun>"
    )
    nmap_path = tmp_path / "bench_nmap.xml"
    nmap_path.write_text(nmap_raw, encoding="utf-8")
    nmap_reduced = reduce_evidence(tool="nmap", fmt="xml", path=nmap_path)
    nmap_serialized = json.dumps(nmap_reduced, ensure_ascii=False)
    assert len(nmap_serialized.encode("utf-8")) <= 8192
    assert len(nmap_serialized) < len(nmap_raw) * 0.25
    assert nmap_reduced["truncated"] is True
    assert nmap_reduced["counts"]["ports_total"] == 200
    assert {"host", "port", "protocol", "state", "service", "product", "version"} <= set(
        nmap_reduced["items"][0]
    )

    # 2. Large Nuclei JSONL (120 hits with verbose raw request/response blobs)
    nuclei_raw = "\n".join(
        json.dumps(
            {
                "template-id": f"cve-test-{i % 10}",
                "info": {"name": f"Test Finding {i}", "severity": "medium" if i % 2 else "high"},
                "host": "http://10.10.10.10",
                "matched-at": f"http://10.10.10.10/item/{i}",
                "matcher-name": "body-match",
                "extracted-results": [f"token-{i}"],
                "request": "GET / HTTP/1.1\r\n" + ("X-Pad: aaaa\r\n" * 40),
                "response": "HTTP/1.1 200 OK\r\n\r\n" + ("body-padding " * 80),
            }
        )
        for i in range(120)
    )
    nuclei_path = tmp_path / "bench_nuclei.jsonl"
    nuclei_path.write_text(nuclei_raw, encoding="utf-8")
    nuclei_reduced = reduce_evidence(tool="nuclei", fmt="jsonl", path=nuclei_path)
    nuclei_serialized = json.dumps(nuclei_reduced, ensure_ascii=False)
    assert len(nuclei_serialized.encode("utf-8")) <= 8192
    assert len(nuclei_serialized) < len(nuclei_raw) * 0.25
    assert nuclei_reduced["counts"]["by_severity"] == {"high": 60, "medium": 60}
    assert {"template_id", "severity", "host", "matched_at", "matcher_name"} <= set(
        nuclei_reduced["items"][0]
    )

    # 3. Large ffuf JSON (250 hits with verbose config/metadata)
    ffuf_raw = json.dumps(
        {
            "commandline": "ffuf -u http://10.10.10.10/FUZZ -w big.txt",
            "config": {"headers": {"X-Pad": "z" * 4000}},
            "results": [
                {
                    "input": {"FUZZ": f"route-{i}"},
                    "position": i,
                    "status": 200 if i % 3 else 403,
                    "length": 512 + i,
                    "words": 20,
                    "lines": 4,
                    "redirectlocation": "",
                    "content-type": "application/json",
                    "url": f"http://10.10.10.10/route-{i}",
                    "duration": 99999,
                    "resultfile": f"/tmp/long/result/artifact/path/{i}/body.txt",
                }
                for i in range(250)
            ],
        }
    )
    ffuf_path = tmp_path / "bench_ffuf.json"
    ffuf_path.write_text(ffuf_raw, encoding="utf-8")
    ffuf_reduced = reduce_evidence(tool="ffuf", fmt="json", path=ffuf_path)
    ffuf_serialized = json.dumps(ffuf_reduced, ensure_ascii=False)
    assert len(ffuf_serialized.encode("utf-8")) <= 8192
    assert len(ffuf_serialized) < len(ffuf_raw) * 0.25
    assert ffuf_reduced["counts"]["matches"] == 250
    assert {"url", "input", "status", "length", "words", "lines", "content-type"} <= set(
        ffuf_reduced["items"][0]
    )
