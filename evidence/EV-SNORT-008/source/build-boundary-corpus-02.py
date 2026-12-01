"""Prepare eight SYNTHETIC offline-only TCP/HTTP boundary fixtures.

This source has no network/native-engine dependencies or transmission path.
Execution creates one NEW private output directory beneath this script's
directory. Existing source PCAPs are hash pinned and never opened for writing.
Expected signature counts are pre-native intents; Root must freeze the exact
candidate rule bytes/revisions separately before any native comparison.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
from datetime import datetime, timezone


BASE_EPOCH = 1_600_010_000  # 2020 synthetic clock, never a real capture time.
INTERVAL_SECONDS = 40
FRAME_STEP_MICROSECONDS = 10_000
MAX_COMBINED_BYTES = 30 * 1024
MAX_COMBINED_FRAMES = 120
SELECTED_SIDS = (9100010, 9100011, 9100012, 9100013)
CLIENT = bytes((10, 77, 20, 20))
SERVER = bytes((10, 77, 30, 20))
PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
TEMPLATE_PINS = {
    "c01": (963, "89aed49ed2437af0c3875a4f014ab5d5b5d64d499b3980af7cc336b8f093f7f5"),
    "c03": (970, "d1a9a7ca746baaa60e560d4b6e17c856f6988dee9d83612cb443454bd34ae262"),
    "c05": (968, "3bdce7632466a3fb38d187185f7d907b656a4a25230886781446b1552ee3326f"),
    "c09": (1010, "7ca7c2ac2ce7347c8b2879df0864509f849296596b957f8d9a6d21880320ec0c"),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def packet_parts(frame: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    if len(frame) < 54 or frame[12:14] != b"\x08\x00":
        raise ValueError("Only complete Ethernet IPv4/TCP templates are allowed")
    ip = frame[14:]
    ip_length = struct.unpack("!H", ip[2:4])[0]
    ip_header_length = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or ip[9] != 6 or not 20 <= ip_length <= len(ip):
        raise ValueError("Unexpected template IP framing")
    padding = ip[ip_length:]
    if padding and (len(frame) != 60 or padding.strip(b"\0")):
        raise ValueError("Unexpected nonzero or excess Ethernet padding")
    ip = ip[:ip_length]
    if struct.unpack("!H", ip[6:8])[0] & 0x3FFF:
        raise ValueError("Fragmented template is unsupported")
    tcp = ip[ip_header_length:]
    tcp_header_length = (tcp[12] >> 4) * 4
    if ip_header_length != 20 or tcp_header_length != 20:
        raise ValueError("This bounded generator requires option-free templates")
    pseudo = ip[12:20] + b"\0\x06" + struct.pack("!H", len(tcp))
    if checksum(ip[:ip_header_length]) or checksum(pseudo + tcp):
        raise ValueError("Invalid input checksum")
    return frame[:14], ip[:ip_header_length], tcp[:tcp_header_length], tcp[tcp_header_length:]


def parse_pcap(data: bytes) -> list[bytes]:
    if data[:24] != PCAP_HEADER:
        raise ValueError("Expected pinned little-endian microsecond Ethernet PCAP")
    offset = 24
    frames = []
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("Truncated PCAP record header")
        _, micros, captured, original = struct.unpack("<IIII", data[offset:offset + 16])
        offset += 16
        if captured != original or micros >= 1_000_000 or offset + captured > len(data):
            raise ValueError("Truncated or invalid PCAP record")
        frame = data[offset:offset + captured]
        offset += captured
        packet_parts(frame)
        frames.append(frame)
    if offset != len(data):
        raise ValueError("PCAP EOF mismatch")
    return frames


def read_templates(root: pathlib.Path) -> tuple[dict, list]:
    directory = root / "runtime/web-auth-validation-2026-11-25/synthetic-web-catalogue-corpus-01"
    templates = {}
    sources = []
    for case_id, (size, digest) in TEMPLATE_PINS.items():
        path = directory / (case_id + ".synthetic.pcap")
        data = path.read_bytes()
        if (len(data), sha256(data)) != (size, digest):
            raise ValueError("Template identity differs: " + str(path))
        frames = parse_pcap(data)
        if len(frames) != 10:
            raise ValueError("Expected complete ten-frame template")
        flags = [packet_parts(frame)[2][13] for frame in frames]
        if flags != [2, 18, 16, 24, 16, 24, 16, 17, 17, 16]:
            raise ValueError("Unexpected template handshake/teardown")
        request = packet_parts(frames[3])[3]
        response = packet_parts(frames[5])[3]
        if not request.startswith(b"HEAD ") or not request.endswith(b"\r\n\r\n"):
            raise ValueError("Expected one complete body-free HEAD request")
        if b"Content-Length: 0\r\n" not in response or not response.endswith(b"\r\n\r\n"):
            raise ValueError("Expected fabricated body-free HTTP response")
        templates[case_id] = {"frames": frames, "request": request, "response": response}
        sources.append({"path": path.relative_to(root).as_posix(), "bytes": size,
                        "sha256": digest, "data_provenance": "SYNTHETIC"})
    return templates, sources


def rewrite_packet(template: bytes, source_port: int, sequence: int,
                   acknowledgement: int, flags: int, payload: bytes,
                   ip_id: int) -> bytes:
    ethernet, old_ip, old_tcp, _ = packet_parts(template)
    ip = bytearray(old_ip)
    tcp = bytearray(old_tcp)
    if ip[12:16] == CLIENT and ip[16:20] == SERVER:
        struct.pack_into("!HH", tcp, 0, source_port, 80)
    elif ip[12:16] == SERVER and ip[16:20] == CLIENT:
        struct.pack_into("!HH", tcp, 0, 80, source_port)
    else:
        raise ValueError("Template endpoints outside approved synthetic Lab pair")
    struct.pack_into("!II", tcp, 4, sequence, acknowledgement)
    tcp[13] = flags
    tcp[16:18] = b"\0\0"
    struct.pack_into("!H", ip, 2, len(ip) + len(tcp) + len(payload))
    struct.pack_into("!H", ip, 4, ip_id)
    ip[10:12] = b"\0\0"
    struct.pack_into("!H", ip, 10, checksum(bytes(ip)))
    pseudo = bytes(ip[12:20]) + b"\0\x06" + struct.pack("!H", len(tcp) + len(payload))
    struct.pack_into("!H", tcp, 16, checksum(pseudo + bytes(tcp) + payload))
    frame = (ethernet + bytes(ip) + bytes(tcp) + payload).ljust(60, b"\0")
    packet_parts(frame)  # Verify generated lengths and both checksums in memory.
    return frame


def alter_request(request: bytes, *, uri: bytes | None = None,
                  marker_header: bytes | None = None, body: bytes | None = None) -> bytes:
    header, delimiter, old_body = request.partition(b"\r\n\r\n")
    if not delimiter or old_body:
        raise ValueError("Expected body-free input request")
    lines = header.split(b"\r\n")
    method, old_uri, version = lines[0].split(b" ", 2)
    lines[0] = b" ".join((b"POST" if body is not None else method,
                           old_uri if uri is None else uri, version))
    lines = [line for line in lines if not line.lower().startswith(
        (b"x-soc-marker:", b"content-length:", b"content-type:"))]
    if marker_header is not None:
        lines.append(b"X-SOC-Marker: " + marker_header)
    if body is not None:
        lines.extend((b"Content-Type: text/plain", b"Content-Length: " + str(len(body)).encode("ascii")))
    return b"\r\n".join(lines) + b"\r\n\r\n" + (body or b"")


def definitions(templates: dict) -> list[dict]:
    normal = templates["c01"]["request"]
    sql = templates["c03"]["request"]
    xss = templates["c05"]["request"]
    jndi = templates["c09"]["request"]
    marker = b"${jndi:ldap://127.0.0.1:1389/a}"
    return [
        {"case_id": "split_sql", "template": "c03", "request": sql,
         "split_at": sql.index(b"UNION") + 3, "expected": {9100010: 1},
         "purpose": "URI UNION token crosses TCP segments as UNI|ON; one reassembled request"},
        {"case_id": "retrans_sql", "template": "c03", "request": sql,
         "retransmit": True, "expected": {9100010: 1},
         "purpose": "Exact request-frame duplicate at the same SEQ must not create a second selected alert"},
        {"case_id": "split_xss", "template": "c05", "request": xss,
         "split_at": xss.index(b"%3Cscript") + 5, "expected": {9100011: 1},
         "purpose": "Encoded URI script marker crosses TCP segments as %3Csc|ript"},
        {"case_id": "body_only_sql", "template": "c01",
         "request": alter_request(normal, body=b"q=union+select"), "expected": {},
         "purpose": "POST body has SQL marker; benign URI must not match URI-only SQL signature"},
        {"case_id": "header_only_sql", "template": "c01",
         "request": alter_request(normal, marker_header=b"union+select"), "expected": {},
         "purpose": "Header SQL marker with benign URI must not match URI-only SQL signature"},
        {"case_id": "normal_retrans", "template": "c01", "request": normal,
         "retransmit": True, "expected": {},
         "purpose": "Normal request with exact same-SEQ request-frame retransmission"},
        {"case_id": "jndi_uri", "template": "c09",
         "request": alter_request(jndi, uri=b"/?case=jndi_uri&q=" + marker),
         "expected": {9100013: 1},
         "purpose": "Literal inert JNDI marker in URI exercises intended generic HTTP payload scope"},
        {"case_id": "jndi_body", "template": "c09",
         "request": alter_request(jndi, uri=b"/?case=jndi_body", body=marker),
         "expected": {9100013: 1},
         "purpose": "POST body JNDI marker exercises intended generic HTTP payload scope"},
    ]


def build_flow(template: dict, case: dict, number: int) -> tuple[list[bytes], dict]:
    frames = template["frames"]
    request, response = case["request"], template["response"]
    source_port = 43200 + number
    if source_port in range(42001, 42018):
        raise ValueError("Port overlaps original seventeen-case corpus")
    client_isn = 0x25340000 + number * 0x10000
    server_isn = 0x54320000 + number * 0x10000
    client_sequence, server_sequence = client_isn + 1, server_isn + 1
    generated = []

    def emit(index: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
        frame = rewrite_packet(frames[index], source_port, seq, ack, flags, payload,
                               0x9000 + number * 32 + len(generated))
        generated.append(frame)
        return frame

    emit(0, client_isn, 0, 2)
    emit(1, server_isn, client_sequence, 18)
    emit(2, client_sequence, server_sequence, 16)
    split_at = case.get("split_at")
    chunks = [request] if split_at is None else [request[:split_at], request[split_at:]]
    if not all(chunks) or b"".join(chunks) != request:
        raise ValueError("Invalid deterministic split")
    request_frames = []
    for chunk in chunks:
        request_frames.append(len(generated) + 1)
        emit(3, client_sequence, server_sequence, 24, chunk)
        client_sequence += len(chunk)
        emit(4, server_sequence, client_sequence, 16)
    retransmission = None
    if case.get("retransmit"):
        original_index = request_frames[0] - 1
        generated.append(generated[original_index])
        retransmission = {"original_frame": original_index + 1, "duplicate_frame": len(generated),
                          "ethernet_bytes_identical": True, "same_tcp_sequence_and_payload": True}
        emit(4, server_sequence, client_sequence, 16)  # Duplicate ACK does not advance sequence.
    emit(5, server_sequence, client_sequence, 24, response)
    server_sequence += len(response)
    emit(6, client_sequence, server_sequence, 16)
    emit(7, client_sequence, server_sequence, 17)
    client_sequence += 1  # Client FIN consumes exactly one sequence number.
    emit(8, server_sequence, client_sequence, 17)
    server_sequence += 1  # Server FIN consumes exactly one sequence number.
    emit(9, client_sequence, server_sequence, 16)
    for frame in generated:
        packet_parts(frame)
    header, delimiter, body = request.partition(b"\r\n\r\n")
    if not delimiter:
        raise ValueError("Generated HTTP request lacks header terminator")
    if body and b"Content-Length: " + str(len(body)).encode("ascii") not in header.split(b"\r\n"):
        raise ValueError("Generated POST Content-Length differs from body")
    expected = {str(sid): case["expected"].get(sid, 0) for sid in SELECTED_SIDS}
    metadata = {
        "case_id": case["case_id"], "template_case": case["template"],
        "data_provenance": "SYNTHETIC", "real_capture": False,
        "http_response_fabricated": True, "purpose": case["purpose"],
        "source": "10.77.20.20", "destination": "10.77.30.20",
        "source_port": source_port, "destination_port": 80, "protocol": "TCP",
        "pcap_records": len(generated), "request_payload_bytes": len(request),
        "request_payload_sha256": sha256(request), "request_line": header.split(b"\r\n")[0].decode("ascii"),
        "request_body_bytes": len(body), "request_body_sha256": sha256(body),
        "request_segment_frames": request_frames,
        "request_segment_lengths": [len(chunk) for chunk in chunks],
        "split_at_request_offset": split_at, "retransmission": retransmission,
        "expected_selected_alert_count_by_sid": expected,
        "expected_nonzero_selected_sid_tuples": [
            {"sid": sid, "rev": "ROOT_FREEZE_REQUIRED", "count": count,
             "source": "10.77.20.20", "destination": "10.77.30.20",
             "source_port": source_port, "destination_port": 80, "protocol": "TCP"}
            for sid, count in sorted(case["expected"].items())],
        "native_result": "NOT VERIFIED",
        "timestamp_epoch_start": BASE_EPOCH + (number - 1) * INTERVAL_SECONDS,
    }
    return generated, metadata


def pcap_bytes(frames: list[bytes], epoch: int) -> bytes:
    data = bytearray(PCAP_HEADER)
    for ordinal, frame in enumerate(frames):
        total_micros = ordinal * FRAME_STEP_MICROSECONDS
        second_delta, micros = divmod(total_micros, 1_000_000)
        data.extend(struct.pack("<IIII", epoch + second_delta, micros, len(frame), len(frame)))
        data.extend(frame)
    return bytes(data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True,
                        help="NEW child directory under runtime/snort-general-web-2026-11-25")
    args = parser.parse_args()
    script = pathlib.Path(__file__).resolve()
    root = script.parents[2]
    allowed_parent = script.parent
    output = pathlib.Path(args.output_dir)
    if not output.is_absolute():
        output = root / output
    output = output.resolve()
    if output.parent != allowed_parent or output == allowed_parent:
        raise SystemExit("Output must be a direct NEW child of " + str(allowed_parent))
    if output.exists():
        raise SystemExit("Refusing to overwrite existing output directory")
    templates, sources = read_templates(root)
    cases = definitions(templates)
    if len(cases) != 8 or len({case["case_id"] for case in cases}) != 8:
        raise ValueError("Expected exactly eight unique cases")
    pending = {}
    case_metadata = []
    combined_records = []
    first = 1
    for number, case in enumerate(cases, 1):
        frames, metadata = build_flow(templates[case["template"]], case, number)
        data = pcap_bytes(frames, metadata["timestamp_epoch_start"])
        if parse_pcap(data) != frames:
            raise ValueError("Generated PCAP readback mismatch")
        filename = case["case_id"] + ".synthetic.pcap"
        pending[filename] = data
        metadata.update({"path": filename, "bytes": len(data), "sha256": sha256(data),
                         "combined_frame_first": first, "combined_frame_last": first + len(frames) - 1})
        first += len(frames)
        case_metadata.append(metadata)
        combined_records.append(data[24:])
    combined = PCAP_HEADER + b"".join(combined_records)
    combined_frames = parse_pcap(combined)
    if len(combined) > MAX_COMBINED_BYTES or len(combined_frames) > MAX_COMBINED_FRAMES:
        raise ValueError("Combined corpus exceeds frozen byte/frame budget")
    pending["combined.synthetic.pcap"] = combined
    # Re-read all inputs before publishing any output; input identity must remain pinned.
    _, final_sources = read_templates(root)
    if final_sources != sources:
        raise ValueError("Template changed during preparation")
    manifest = {
        "schema_version": 1, "scope": "BOUNDED_SYNTHETIC_OFFLINE_BOUNDARY_FIXTURE_PREPARATION_ONLY",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "generator": {"path": script.relative_to(root).as_posix(), "sha256": sha256(script.read_bytes())},
        "data_provenance": "SYNTHETIC", "real_capture": False, "packets_sent": 0,
        "network_calls": 0, "http_response_fabricated": True,
        "source_clock": {"fixed_epoch": BASE_EPOCH, "year": 2020,
                         "meaning": "Deterministic fabricated packet time; distinct from generator/native execution time"},
        "source_templates": sources, "original_templates_preserved": True,
        "case_count": len(cases), "combined_pcap": "combined.synthetic.pcap",
        "combined_bytes": len(combined), "combined_records": len(combined_frames),
        "combined_sha256": sha256(combined),
        "limits": {"combined_bytes_max": MAX_COMBINED_BYTES, "combined_frames_max": MAX_COMBINED_FRAMES},
        "candidate_rule_binding": "ROOT_FREEZE_REQUIRED: exact candidate rule SHA256 and SID/rev before native execution",
        "expectation_policy": "Pre-native intended selected SID/flow counts. Preserve every mismatch as FAIL; never revise counts to fit observations.",
        "native_detection_results": "NOT VERIFIED", "global_gate_acceptance": "BLOCKED",
        "cases": case_metadata,
        "artifacts": [{"path": name, "bytes": len(data), "sha256": sha256(data)}
                      for name, data in sorted(pending.items())],
        "limits_of_interpretation": [
            "No native IDS execution or real traffic generation is performed by this generator.",
            "HTTP200 responses and all TCP/Ethernet packets are fabricated; no victim/DB/JNDI execution is demonstrated.",
            "JNDI URI/body use a literal loopback marker as bytes only; no endpoint is contacted.",
            "Expected SQL scope is URI only; JNDI scope is generic client HTTP payload as frozen by Root.",
            "Retransmission fixtures duplicate the entire request Ethernet frame with a later synthetic PCAP timestamp.",
            "Selected signature counts do not mean total alerts or general engine equivalence.",
        ],
    }
    pending["manifest.json"] = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    output.mkdir(exist_ok=False)
    for name, data in pending.items():
        with (output / name).open("xb") as stream:
            stream.write(data)
    print(json.dumps({"output_dir": str(output), "cases": len(cases),
                      "combined_bytes": len(combined), "combined_records": len(combined_frames),
                      "combined_sha256": sha256(combined), "data_provenance": "SYNTHETIC",
                      "native_results": "NOT VERIFIED"}, sort_keys=True))


if __name__ == "__main__":
    main()
