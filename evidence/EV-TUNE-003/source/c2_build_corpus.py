"""Four SYNTHETIC byte-built TCP fixtures; no sockets, shell or traffic path."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import struct
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHECKER = ROOT / "evidence/EV-SNORT-008/source/build-boundary-corpus-02.py"
CHECKER_SHA = "3e256661321f9cbbfde55aeaaaf51b92ab2d2c4425ac51b07384f55a132510a9"
PINS = {"suricata-before.rules": "b223d80e34235314c85c07d793cc3eed61ee5ee52d7fae6eb134b3f8e71e4c34",
        "snort-before.rules": "5de51d0b79f1c8ff9cada2bff4cd3a91d01ce8c663c496473c482d7622ce683b"}
VICTIM, ATTACKER = "10.77.30.20", "10.77.20.20"
# Locally administered fixture MACs, explicitly NOT observed VMware MACs.
MACS = {VICTIM: bytes.fromhex("020000003020"), ATTACKER: bytes.fromhex("020000002020")}
MARKER = b"LAB SYNTHETIC literal /bin/sh marker only\r\n"
NORMAL = b"LAB SYNTHETIC literal /bin/xx marker only\r\n"
PEER = b"LAB SYNTHETIC peer normal reply only\r\n"
HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
BASE_EPOCH = 1_600_010_000  # Fixed 2020 fixture time, never a capture timestamp.


def sha(data):
    return hashlib.sha256(data).hexdigest()


def csum(data):
    data += b"\0" * (len(data) % 2)
    value = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def frame(src, dst, sport, dport, seq, ack, flags, payload, ident):
    a, b = IPv4Address(src).packed, IPv4Address(dst).packed
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 8192, 0, 0)
    check = csum(a + b + b"\0\x06" + struct.pack("!H", len(tcp) + len(payload)) + tcp + payload)
    tcp = tcp[:16] + struct.pack("!H", check) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), ident, 0x4000, 64, 6, 0, a, b)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return (MACS[dst] + MACS[src] + b"\x08\x00" + ip + tcp + payload).ljust(60, b"\0")


def build(number, direction, marker):
    outbound = direction == "outbound"
    client, server = (VICTIM, ATTACKER) if outbound else (ATTACKER, VICTIM)
    cp, sp = ((45002 if marker else 45001), 8888) if outbound else ((5002 if marker else 5001), 8089)
    victim_data = MARKER if marker else NORMAL
    cdata, sdata = (victim_data, PEER) if outbound else (PEER, victim_data)
    ci, si = 1_000_000 + number * 1000, 2_000_000 + number * 1000
    c, s = ci + 1, si + 1
    ce, se = c + len(cdata), s + len(sdata)
    plan = [(True, ci, 0, 2, b""), (False, si, c, 18, b""), (True, c, s, 16, b""),
            (True, c, s, 24, cdata), (False, s, ce, 16, b""), (False, s, ce, 24, sdata),
            (True, ce, se, 16, b""), (True, ce, se, 17, b""),
            (False, se, ce + 1, 17, b""), (True, ce + 1, se + 1, 16, b"")]
    frames = [frame(client if forward else server, server if forward else client,
                    cp if forward else sp, sp if forward else cp, seq, ack, flags, data,
                    0x4000 + number * 16 + offset)
              for offset, (forward, seq, ack, flags, data) in enumerate(plan)]
    epoch = BASE_EPOCH + number * 40
    content = HEADER + b"".join(struct.pack("<IIII", epoch, i * 10_000, len(raw), len(raw)) + raw
                                for i, raw in enumerate(frames))
    return frames, plan, content, {"client_ip": client, "server_ip": server, "client_port": cp,
        "server_port": sp, "victim_payload_record": 4 if outbound else 6, "timestamp_epoch_start": epoch}


def main():
    if sha(CHECKER.read_bytes()) != CHECKER_SHA or len(MARKER) != len(NORMAL):
        raise ValueError("CHECKER_OR_EQUAL_LENGTH_PIN_MISMATCH")
    for name, digest in PINS.items():
        if sha((HERE / name).read_bytes()) != digest:
            raise ValueError("BASELINE_SOURCE_PIN_MISMATCH")
    spec = importlib.util.spec_from_file_location("existing_evsnort008_checker", CHECKER)
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)  # Pure definitions; its guarded main is not invoked.
    pending, rows = {}, []
    for number, (direction, marker) in enumerate((("outbound", False), ("outbound", True),
                                                  ("inbound", False), ("inbound", True)), 1):
        name = direction + ("-marker" if marker else "-normal")
        frames, plan, content, metadata = build(number, direction, marker)
        if checker.parse_pcap(content) != frames or len(frames) != 10:
            raise ValueError("INDEPENDENT_PCAP_RECORD_CHECK_FAILED")
        for raw, (_forward, seq, ack, flags, payload) in zip(frames, plan, strict=True):
            _ether, ip, tcp, actual = checker.packet_parts(raw)
            if (struct.unpack("!II", tcp[4:12]) != (seq, ack) or tcp[13] != flags or actual != payload):
                raise ValueError("TCP_SEQUENCE_ACK_PAYLOAD_MISMATCH")
            if b"/bin/sh" in actual and ip[12:16] != IPv4Address(VICTIM).packed:
                raise ValueError("MARKER_NOT_VICTIM_ORIGIN")
        if [checker.packet_parts(raw)[2][13] for raw in frames] != [2, 18, 16, 24, 16, 24, 16, 17, 17, 16]:
            raise ValueError("HANDSHAKE_TEARDOWN_FLAGS_MISMATCH")
        if sum(b"/bin/sh" in checker.packet_parts(raw)[3] for raw in frames) != int(marker):
            raise ValueError("MARKER_OCCURRENCE_MISMATCH")
        filename = name + ".synthetic.pcap"
        pending[filename] = content
        expected = int(direction == "inbound" and marker)
        rows.append({"case_id": name, "path": filename, "bytes": len(content), "sha256": sha(content),
            "record_count": 10, "data_provenance": "SYNTHETIC", **metadata,
            "expected_selected_alerts": {"Suricata:9030010:2": expected, "Snort:9100030:2": expected},
            "expectation_scope": "PRE_NATIVE_EXPECTATION_ONLY", "native_result": None})
    result = {"schema_version": 1, "scope": "SYNTHETIC_C2_DIRECTION_CORPUS_ONLY",
        "created_at_utc": datetime.now(UTC).isoformat(), "data_provenance": "SYNTHETIC",
        "capture_performed": False, "network_transmissions": 0, "shell_executions": 0, "native_engine_runs": 0,
        "mac_origin": "LOCALLY_ADMINISTERED_FIXTURE_VALUES_NOT_RUNTIME_OBSERVATIONS",
        "source": {"path": "c2_build_corpus.py", "sha256": sha(Path(__file__).read_bytes())},
        "independent_checker": {"path": CHECKER.relative_to(ROOT).as_posix(), "sha256": CHECKER_SHA,
                                "checks": ["PCAP_EOF_RECORD_LENGTH", "IPV4_TCP_CHECKSUM", "TEN_FRAME_TCP_SEQUENCE_ACK_PAYLOAD_FIN"]},
        "baseline_sources": [{"path": key, "sha256": value} for key, value in PINS.items()], "cases": rows,
        "limitations": ["SYNTHETIC_NOT_CAPTURED_TRAFFIC", "LITERAL_TEXT_NOT_EXECUTION_OR_COMPROMISE",
                        "EXPECTED_COUNTS_NOT_NATIVE_RESULTS", "NO_LIVE_RULE_SERVICE_OR_NETWORK_CHANGE"]}
    pending["c2-corpus-manifest.json"] = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode()
    if any((HERE / name).exists() for name in pending):
        raise FileExistsError("CREATE_ONLY_OUTPUT_ALREADY_EXISTS")
    for name, content in pending.items():
        with (HERE / name).open("xb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if (HERE / name).read_bytes() != content:
            raise ValueError("CREATED_OUTPUT_READBACK_DIFFERS")
    print(json.dumps({"manifest": str(HERE / "c2-corpus-manifest.json"), "cases": rows}, ensure_ascii=False))


if __name__ == "__main__":
    main()
