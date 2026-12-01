import hashlib
import importlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dashboard.pcap_carver import PcapCarverEngine, PcapIntegrityError

from dashboard.app import app

client = TestClient(app)


def test_pcap_list_scenarios():
    """Verify GET /api/pcap/list returns verified scenarios with SHA-256 integrity."""
    res = client.get("/api/pcap/list")
    assert res.status_code == 200
    scenarios = res.json()
    assert len(scenarios) >= 6

    # Verify key scenarios exist
    filenames = [s["filename"] for s in scenarios]
    assert "PCAP-20260824-ATK-001-ICMP.pcap" in filenames
    assert "PCAP-20260824-ATK-002-SQLI.pcap" in filenames
    assert "PCAP-20260824-ATK-005-BRUTEFORCE.pcap" in filenames

    # Verify SHA-256 presence and validity
    for s in scenarios:
        assert len(s["sha256"]) == 64
        assert s["integrity_verified"] is True
        assert s["download_url"].startswith("/api/pcap/download/")


def test_pcap_download_valid_file():
    """Verify GET /api/pcap/download/{filename} streams verified binary pcap with header."""
    filename = "PCAP-20260824-ATK-002-SQLI.pcap"
    res = client.get(f"/api/pcap/download/{filename}")
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/vnd.tcpdump.pcap"
    assert "X-PCAP-SHA256" in res.headers
    assert len(res.headers["X-PCAP-SHA256"]) == 64
    assert len(res.content) == 607


def test_pcap_download_path_traversal_guards():
    """Verify path traversal attacks and non-existent files are blocked."""
    # 1. Non-existent file
    res1 = client.get("/api/pcap/download/NON_EXISTENT.pcap")
    assert res1.status_code == 404

    # 2. Non-pcap extension
    res2 = client.get("/api/pcap/download/app.py")
    assert res2.status_code == 400

    # 3. Path traversal attack
    res3 = client.get("/api/pcap/download/..%2F..%2Fetc%2Fpasswd.pcap")
    assert res3.status_code in (400, 404)


def test_pcap_inspect_frames():
    """Verify GET /api/pcap/inspect/{filename} returns parsed Wireshark frames and hex dumps."""
    filename = "PCAP-20260824-ATK-002-SQLI.pcap"
    res = client.get(f"/api/pcap/inspect/{filename}?max_packets=10")
    assert res.status_code == 200
    data = res.json()
    assert data["filename"] == filename
    assert data["packet_count"] >= 5
    assert len(data["frames"]) >= 5

    # Check frame structure and Wireshark hex dump
    first_frame = data["frames"][0]
    assert first_frame["frame_no"] == 1
    assert "src_ip" in first_frame
    assert "dst_ip" in first_frame
    assert first_frame["protocol"] == "TCP"
    assert "hex_dump" in first_frame
    assert "0000" in first_frame["hex_dump"]


def test_direct_packet_filter_preserves_core_carving_contract():
    """Filtering remains a direct engine unit; its legacy HTTP write is retired."""
    engine = importlib.import_module("dashboard.app").pcap_carver_engine
    # 1. Carve by SQLI keyword
    d1 = engine.carve_by_query({"scenario": "SQLI", "query": "union select"})
    assert d1["status"] == "success"
    assert "SQLI" in d1["carved_file"]
    assert d1["packet_count"] > 0
    assert d1["download_url"].startswith("/api/pcap/download/")

    # 2. A partial tuple still filters actual packets; it may match the scan sample.
    d2 = engine.carve_by_query({"dest_port": 22})
    assert d2["status"] == "success"
    assert d2["operation"] == "packet_filter"
    assert d2["packet_count"] > 0
    assert all(frame["dst_port"] == 22 for frame in d2["frames"])


def test_carved_download_contains_only_requested_five_tuple():
    engine = importlib.import_module("dashboard.app").pcap_carver_engine
    carved = engine.carve_by_query({
        "filename": "PCAP-20260824-ATK-002-SQLI.pcap",
        "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "src_port": 45100,
        "dest_port": 3000, "protocol": "TCP",
    })
    assert carved["is_carved"] is True
    assert carved["packet_count"] == 3
    assert all(frame["src_ip"] == "10.77.20.20" and frame["dst_port"] == 3000
               for frame in carved["frames"])
    downloaded = client.get(carved["download_url"])
    assert downloaded.status_code == 200
    assert hashlib.sha256(downloaded.content).hexdigest() == carved["sha256"]
    assert len(downloaded.content) == carved["file_size_bytes"] < 607
    inspected = client.get(f"/api/pcap/inspect/{carved['carved_file']}")
    assert inspected.status_code == 200
    assert inspected.json()["packet_count"] == 3


def test_no_matching_session_has_no_fallback_download():
    engine = importlib.import_module("dashboard.app").pcap_carver_engine
    result = engine.carve_by_query({
        "scenario": "SQLI", "src_ip": "203.0.113.99", "dest_ip": "203.0.113.98",
        "src_port": 9, "dest_port": 80, "protocol": "TCP",
    })
    assert result["status"] == "no_match"
    assert result["frames"] == []
    assert result["download_url"] is None


def test_api_rejects_hash_mismatch_for_every_content_endpoint(tmp_path, monkeypatch):
    filename = "synthetic.pcap"
    source = Path("pcaps/samples/PCAP-20260824-ATK-002-SQLI.pcap").read_bytes()
    (tmp_path / filename).write_bytes(source)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps([{"filename": filename, "sha256": "0" * 64,
                                    "data_provenance": "SYNTHETIC"}]), encoding="utf-8")
    engine = PcapCarverEngine(tmp_path, manifest)
    monkeypatch.setattr(importlib.import_module("dashboard.app"), "pcap_carver_engine", engine)
    listing = client.get("/api/pcap/list").json()[0]
    assert listing["integrity_verified"] is False
    assert listing["download_url"] is None
    assert client.get(f"/api/pcap/download/{filename}").status_code == 409
    assert client.get(f"/api/pcap/inspect/{filename}").status_code == 409
    with pytest.raises(PcapIntegrityError):
        engine.carve_by_query({"filename": filename, "dest_port": 3000})


@pytest.mark.parametrize("query", [{"dest_port": -1}, {"src_ip": "not-an-ip"}, {"dest_port": 22, "dst_port": 80}])
def test_direct_engine_rejects_conflicting_aliases_and_invalid_filters(query):
    engine = importlib.import_module("dashboard.app").pcap_carver_engine
    with pytest.raises(ValueError):
        engine.carve_by_query(query)


def test_default_console_does_not_offer_the_retired_carve_ui():
    res = client.get("/")
    assert res.status_code == 200
    html = res.text

    assert 'id="case-workspace"' in html
    assert 'id="pcapForensicModal"' not in html
    assert "openPcapForensicModal" not in html


def test_legacy_carve_http_is_denied_without_changing_derived_cache(monkeypatch):
    engine = importlib.import_module("dashboard.app").pcap_carver_engine
    before = tuple(engine._carved)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("Disabled carve route reached the engine")

    monkeypatch.setattr(engine, "carve_by_query", forbidden)
    response = client.post("/api/pcap/carve", json={"scenario": "SQLI"})
    assert response.status_code == 403
    assert response.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert tuple(engine._carved) == before

