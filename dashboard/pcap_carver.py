"""Verified PCAP inspection and packet filtering for the passive SOC lab.

Hash verification establishes file integrity, not live capture provenance. Derived
captures are bounded, process-local downloads and retain their source provenance.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import struct
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any


class PcapIntegrityError(ValueError):
    """A capture has no trusted manifest, was changed, or has an invalid container."""


class PcapUnsupportedError(PcapIntegrityError):
    """The capture format cannot be structurally verified by this implementation."""


class PcapCarverEngine:
    MAX_CAPTURE_BYTES = 16 * 1024 * 1024
    MAX_CARVED_CAPTURES = 32
    MAX_CARVED_BYTES = 32 * 1024 * 1024

    def __init__(self, samples_dir: Path | str | None = None,
                 manifest_path: Path | str | None = None):
        self.samples_dir = Path(samples_dir or "pcaps/samples").resolve()
        self.manifest_path = Path(manifest_path or "pcaps/metadata/pcap_manifest.json").resolve()
        self.scenario_mapping = {
            "ICMP": "PCAP-20260824-ATK-001-ICMP.pcap",
            "SQLI": "PCAP-20260824-ATK-002-SQLI.pcap",
            "SCAN": "PCAP-20260824-ATK-003-SCAN.pcap",
            "LOG4J": "PCAP-20260824-ATK-004-LOG4J.pcap",
            "BRUTEFORCE": "PCAP-20260824-ATK-005-BRUTEFORCE.pcap",
            "SSH": "PCAP-20260824-ATK-005-BRUTEFORCE.pcap",
            "C2": "PCAP-20260824-ATK-006-C2REVERSESHELL.pcap",
            "DNS": "PCAP-20260824-ATK-006-C2REVERSESHELL.pcap",
            "REVERSE": "PCAP-20260824-ATK-006-C2REVERSESHELL.pcap",
        }
        self._carved: OrderedDict[str, tuple[bytes, dict[str, Any]]] = OrderedDict()
        self._cache_lock = threading.Lock()

    @staticmethod
    def _validate_filename(filename: str) -> None:
        if not isinstance(filename, str) or not filename or any(
            part in filename for part in ("/", "\\", "\x00", "..", ":")
        ) or any(ord(char) < 32 or char == '"' for char in filename):
            raise ValueError("Only a PCAP basename is allowed; path traversal is forbidden.")
        if not filename.endswith(".pcap"):
            raise ValueError("Only .pcap files are allowed.")

    def get_safe_path(self, filename: str) -> Path:
        """Resolve an original capture safely. This alone does not verify integrity."""
        self._validate_filename(filename)
        target = (self.samples_dir / filename).resolve()
        if not target.is_relative_to(self.samples_dir):
            raise ValueError("PCAP path is outside the capture directory.")
        if not target.is_file():
            raise FileNotFoundError(f"PCAP file not found: '{filename}'")
        return target

    def calculate_sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(65536):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _provenance(entry: dict[str, Any]) -> str:
        values = [str(entry[key]).strip().upper()
                  for key in ("data_provenance", "data_origin") if key in entry]
        # A preferred field cannot relabel a declared synthetic source as live.
        if "SYNTHETIC" in values:
            return "SYNTHETIC"
        return "RUNTIME" if values and all(value == "RUNTIME" for value in values) else "UNKNOWN"

    def _load_manifest(self) -> dict[str, dict[str, Any]]:
        try:
            entries = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PcapIntegrityError("PCAP manifest is missing or invalid.") from exc
        if not isinstance(entries, list):
            raise PcapIntegrityError("PCAP manifest must contain a list of captures.")
        manifest = {}
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str):
                raise PcapIntegrityError("Invalid PCAP manifest entry.")
            if entry["filename"] in manifest:
                raise PcapIntegrityError("Duplicate PCAP manifest filename.")
            manifest[entry["filename"]] = entry
        return manifest

    @staticmethod
    def _read_records(data: bytes) -> tuple[bytes, list[tuple[bytes, bytes, float]]]:
        """Validate the entire classic Ethernet PCAP, including records beyond UI limits."""
        formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
            b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
            b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
            b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
        }
        if len(data) < 24 or data[:4] not in formats:
            raise PcapIntegrityError("Invalid or unsupported PCAP header.")
        endian, precision = formats[data[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", data[4:24])
        if (major, minor) != (2, 4) or linktype != 1:
            raise PcapUnsupportedError("Only classic PCAP 2.4 with Ethernet link type is supported.")
        if snaplen == 0:
            raise PcapIntegrityError("Invalid zero PCAP snapshot length.")
        records = []
        offset = 24
        while offset < len(data):
            if len(data) - offset < 16:
                raise PcapIntegrityError("Truncated PCAP packet header.")
            record_header = data[offset:offset + 16]
            sec, fraction, captured, original = struct.unpack(endian + "IIII", record_header)
            offset += 16
            if fraction >= precision or captured > snaplen or captured > original:
                raise PcapIntegrityError("Invalid PCAP packet lengths or timestamp.")
            if captured > len(data) - offset:
                raise PcapIntegrityError("Truncated PCAP packet payload.")
            packet = data[offset:offset + captured]
            offset += captured
            records.append((record_header, packet, sec + fraction / precision))
        return data[:24], records

    def get_verified_capture(self, filename: str) -> tuple[bytes, dict[str, Any]]:
        """Return a verified byte snapshot for inspection or download (no TOCTOU reread)."""
        self._validate_filename(filename)
        with self._cache_lock:
            derived = self._carved.get(filename)
        if derived is not None:
            data, metadata = derived
            _, source = self.get_verified_capture(metadata["source_filename"])
            if source["sha256"] != metadata["source_sha256"]:
                raise PcapIntegrityError("The carved capture's source has changed.")
            if hashlib.sha256(data).hexdigest() != metadata["sha256"]:
                raise PcapIntegrityError("Carved PCAP SHA-256 mismatch.")
            self._read_records(data)
            return data, dict(metadata)

        path = self.get_safe_path(filename)
        manifest = self._load_manifest()
        entry = manifest.get(filename, {})
        expected = entry.get("sha256")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
            raise PcapIntegrityError(f"Missing trusted SHA-256 for '{filename}'.")
        if path.stat().st_size > self.MAX_CAPTURE_BYTES:
            raise ValueError("PCAP exceeds the bounded inspection size (16 MiB).")
        data = path.read_bytes()
        if len(data) > self.MAX_CAPTURE_BYTES:
            raise ValueError("PCAP exceeds the bounded inspection size (16 MiB).")
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected.lower():
            raise PcapIntegrityError(f"PCAP SHA-256 mismatch for '{filename}'.")
        self._read_records(data)
        return data, {
            "filename": filename, "sha256": actual, "manifest_sha256": expected.lower(),
            "integrity_verified": True, "integrity_status": "VERIFIED",
            "file_size_bytes": len(data), "data_provenance": self._provenance(entry),
            "data_origin": self._provenance(entry),
            "source_filename": filename, "is_carved": False,
        }

    def list_scenarios(self) -> list[dict[str, Any]]:
        """List originals, retaining failed integrity states without enabling downloads."""
        try:
            manifest = self._load_manifest()
        except PcapIntegrityError:
            manifest = {}
        results = []
        for path in sorted(self.samples_dir.glob("*.pcap")):
            entry = manifest.get(path.name, {})
            result = {
                "filename": path.name, "title": entry.get("scenario", path.stem),
                "file_size_bytes": path.stat().st_size, "sha256": None,
                "manifest_sha256": entry.get("sha256"), "integrity_verified": False,
                "integrity_status": "NOT VERIFIED", "download_url": None,
                "src_ip": entry.get("src_ip"), "dest_ip": entry.get("dest_ip"),
                "primary_sid": entry.get("primary_sid"), "mitre": entry.get("mitre"),
                "data_provenance": self._provenance(entry), "data_origin": self._provenance(entry),
            }
            try:
                _, verified = self.get_verified_capture(path.name)
                result.update(verified)
                result["download_url"] = f"/api/pcap/download/{path.name}"
            except (OSError, ValueError) as exc:
                result["integrity_status"] = "FAIL"
                result["integrity_error"] = str(exc)
                # Observed digests must never be promoted to a trusted manifest.
                try:
                    result["sha256"] = self.calculate_sha256(self.get_safe_path(path.name))
                except (OSError, ValueError):
                    pass
            results.append(result)
        return results

    @staticmethod
    def format_hex_dump(data: bytes, max_bytes: int = 128) -> str:
        lines = []
        for offset in range(0, min(len(data), max_bytes), 16):
            chunk = data[offset:min(offset + 16, max_bytes)]
            hex_part = " ".join(f"{value:02x}" for value in chunk).ljust(48)
            ascii_part = "".join(chr(value) if 32 <= value <= 126 else "." for value in chunk)
            lines.append(f"{offset:04x}   {hex_part}   {ascii_part}")
        if len(data) > max_bytes:
            lines.append(f"... ({len(data) - max_bytes} bytes omitted) ...")
        return "\n".join(lines)

    def _frame(self, packet: bytes, number: int, timestamp: float, first: float) -> dict[str, Any]:
        src_ip = dst_ip = "-"
        src_port = dst_port = None
        transport = protocol = "ETHER"
        payload = b""
        info = f"Length {len(packet)} bytes"
        if len(packet) >= 14:
            eth_type = struct.unpack("!H", packet[12:14])[0]
            offset = 14
            while eth_type in (0x8100, 0x88A8) and len(packet) >= offset + 4:
                eth_type = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
                offset += 4
            ip_data = packet[offset:]
            l4 = b""
            proto = None
            if eth_type == 0x0800 and len(ip_data) >= 20 and ip_data[0] >> 4 == 4:
                ihl = (ip_data[0] & 15) * 4
                total = struct.unpack("!H", ip_data[2:4])[0]
                fragment_offset = struct.unpack("!H", ip_data[6:8])[0] & 0x1FFF
                if ihl >= 20 and total >= ihl and len(ip_data) >= ihl:
                    src_ip = socket.inet_ntoa(ip_data[12:16])
                    dst_ip = socket.inet_ntoa(ip_data[16:20])
                    proto = ip_data[9]
                    if not fragment_offset:
                        l4 = ip_data[ihl:min(total, len(ip_data))]
            elif eth_type == 0x86DD and len(ip_data) >= 40 and ip_data[0] >> 4 == 6:
                src_ip = socket.inet_ntop(socket.AF_INET6, ip_data[8:24])
                dst_ip = socket.inet_ntop(socket.AF_INET6, ip_data[24:40])
                proto = ip_data[6]
                l4 = ip_data[40:40 + struct.unpack("!H", ip_data[4:6])[0]]
            transport = protocol = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPV6"}.get(proto, "IP")
            if proto == 6 and len(l4) >= 20:
                tcp_offset = (l4[12] >> 4) * 4
                if 20 <= tcp_offset <= len(l4):
                    src_port, dst_port = struct.unpack("!HH", l4[:4])
                    payload = l4[tcp_offset:]
                    flags = ",".join(name for mask, name in
                                     ((2, "SYN"), (16, "ACK"), (8, "PSH"), (1, "FIN"), (4, "RST"))
                                     if l4[13] & mask) or "NONE"
                    info = f"{src_port} -> {dst_port} [{flags}] Len={len(payload)}"
                    if payload.startswith((b"GET ", b"POST ", b"HTTP/")):
                        protocol = "HTTP"
                        info = payload.split(b"\r\n", 1)[0].decode(errors="replace")
                    elif payload.startswith(b"SSH-"):
                        protocol = "SSH"
            elif proto == 17 and len(l4) >= 8:
                udp_len = struct.unpack("!H", l4[4:6])[0]
                if udp_len >= 8:
                    src_port, dst_port = struct.unpack("!HH", l4[:4])
                    payload = l4[8:min(udp_len, len(l4))]
                    protocol = "DNS" if 53 in (src_port, dst_port) else "UDP"
                    info = f"{src_port} -> {dst_port} {protocol} Len={len(payload)}"
            elif proto in (1, 58) and len(l4) >= 8:
                payload = l4[8:]
                info = f"Type={l4[0]} Code={l4[1]}"
        return {
            "frame_no": number, "rel_time": f"{timestamp - first:0.6f}",
            "src_ip": src_ip, "dst_ip": dst_ip, "src_port": src_port, "dst_port": dst_port,
            "protocol": protocol, "transport_protocol": transport, "length": len(packet),
            "info": info, "payload_len": len(payload),
            "hex_dump": self.format_hex_dump(packet, max_bytes=160),
            "ascii_preview": "".join(chr(value) if 32 <= value <= 126 else "." for value in payload[:128]),
        }

    def inspect_pcap(self, filename: str, max_packets: int = 50) -> dict[str, Any]:
        if isinstance(max_packets, bool) or not isinstance(max_packets, int) or not 1 <= max_packets <= 1000:
            raise ValueError("max_packets must be between 1 and 1000.")
        data, metadata = self.get_verified_capture(filename)
        _, records = self._read_records(data)
        first = records[0][2] if records else 0
        frames = [self._frame(packet, index, timestamp, first)
                  for index, (_, packet, timestamp) in enumerate(records[:max_packets], 1)]
        return {**metadata, "packet_count": len(frames), "total_packet_count": len(records),
                "truncated": len(frames) < len(records), "frames": frames,
                "download_url": f"/api/pcap/download/{filename}"}

    @staticmethod
    def _filters(query: dict[str, Any]) -> dict[str, Any]:
        filters = {}
        aliases = {"src_ip": ("src_ip",), "dst_ip": ("dest_ip", "dst_ip"),
                   "src_port": ("src_port",), "dst_port": ("dest_port", "dst_port", "port"),
                   "transport_protocol": ("protocol", "proto")}
        for name, keys in aliases.items():
            values = [query[key] for key in keys if query.get(key) not in (None, "")]
            if not values:
                continue
            normalized = []
            for value in values:
                if name.endswith("ip"):
                    try:
                        value = str(ipaddress.ip_address(value))
                    except ValueError as exc:
                        raise ValueError(f"Invalid {name} address.") from exc
                elif name.endswith("port"):
                    if isinstance(value, bool) or not re.fullmatch(r"\d{1,5}", str(value)):
                        raise ValueError(f"Invalid {name}; use an integer from 0 to 65535.")
                    value = int(value)
                    if value > 65535:
                        raise ValueError(f"Invalid {name}; use an integer from 0 to 65535.")
                else:
                    protocol = str(value).upper()
                    value = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPV6",
                             "HTTP": "TCP", "HTTPS": "TCP", "SSH": "TCP", "DNS": "UDP"}.get(protocol, protocol)
                    if value not in ("TCP", "UDP", "ICMP", "ICMPV6"):
                        raise ValueError("Unsupported transport protocol.")
                normalized.append(value)
            if len(set(normalized)) != 1:
                raise ValueError(f"Conflicting aliases for {name}.")
            filters[name] = normalized[0]
        if filters.get("transport_protocol") in ("ICMP", "ICMPV6") and any(
            key.endswith("port") for key in filters
        ):
            raise ValueError("ICMP does not have TCP/UDP ports.")
        return filters

    def _candidate_files(self, query: dict[str, Any], filters: dict[str, Any]) -> list[str]:
        if query.get("filename"):
            self._validate_filename(query["filename"])
            return [query["filename"]]
        text = str(query.get("scenario") or query.get("query") or query.get("signature") or "").upper()
        for keyword, filename in self.scenario_mapping.items():
            if keyword in text:
                return [filename]
        if query.get("scenario"):
            return []
        if filters:
            return [path.name for path in sorted(self.samples_dir.glob("*.pcap"))]
        return []

    def carve_by_query(self, query: dict[str, Any]) -> dict[str, Any]:
        """Filter every record in the selected source, preserving timestamps and bytes."""
        if not isinstance(query, dict):
            raise ValueError("PCAP query must be an object.")
        allowed = {"filename", "scenario", "query", "signature", "sid",
                   "src_ip", "dest_ip", "dst_ip", "src_port", "dest_port", "dst_port",
                   "port", "protocol", "proto", "bidirectional"}
        unsupported = set(query) - allowed
        if unsupported:
            raise ValueError("Unsupported PCAP query fields: " + ", ".join(sorted(map(str, unsupported))))
        filters = self._filters(query)
        bidirectional = query.get("bidirectional", False)
        if not isinstance(bidirectional, bool):
            raise ValueError("bidirectional must be a boolean.")
        candidates = self._candidate_files(query, filters)
        if not filters and not any(query.get(key) for key in ("filename", "scenario", "query", "signature", "sid")):
            raise ValueError("Specify a capture, scenario, or packet filter.")
        for filename in candidates:
            data, metadata = self.get_verified_capture(filename)
            header, records = self._read_records(data)
            if not records:
                continue
            if not filters:
                return {**self.inspect_pcap(filename), "status": "success",
                        "operation": "scenario_inspection", "carved_file": filename,
                        "matched_query": query}
            first = records[0][2] if records else 0
            matched_records = []
            source_frame_numbers = []
            reverse = {"src_ip": "dst_ip", "dst_ip": "src_ip", "src_port": "dst_port",
                       "dst_port": "src_port", "transport_protocol": "transport_protocol"}
            for index, (record_header, packet, timestamp) in enumerate(records, 1):
                frame = self._frame(packet, index, timestamp, first)
                forward_match = all(frame.get(key) == value for key, value in filters.items())
                reverse_match = bidirectional and all(frame.get(reverse[key]) == value for key, value in filters.items())
                if forward_match or reverse_match:
                    matched_records.append(record_header + packet)
                    source_frame_numbers.append(index)
            if not matched_records:
                continue
            carved_data = header + b"".join(matched_records)
            digest = hashlib.sha256(carved_data).hexdigest()
            carved_name = f"carved-{Path(filename).stem}-{digest[:16]}.pcap"
            derived_metadata = {
                "filename": carved_name, "source_filename": filename,
                "source_sha256": metadata["sha256"], "sha256": digest,
                "file_size_bytes": len(carved_data), "integrity_verified": True,
                "integrity_status": "VERIFIED", "is_carved": True,
                "data_provenance": metadata["data_provenance"],
                "data_origin": metadata["data_origin"], "filters": filters,
                "bidirectional": bidirectional, "source_frame_numbers": source_frame_numbers,
            }
            with self._cache_lock:
                self._carved[carved_name] = (carved_data, derived_metadata)
                self._carved.move_to_end(carved_name)
                while (len(self._carved) > self.MAX_CARVED_CAPTURES or
                       sum(len(item[0]) for item in self._carved.values()) > self.MAX_CARVED_BYTES):
                    self._carved.popitem(last=False)
            inspected = self.inspect_pcap(carved_name, max_packets=1000)
            return {**inspected, "status": "success", "operation": "packet_filter",
                    "carved_file": carved_name, "matched_query": query}
        return {"status": "no_match", "operation": "packet_filter" if filters else "scenario_inspection",
                "carved_file": None, "download_url": None, "packet_count": 0,
                "file_size_bytes": 0, "frames": [], "matched_query": query}


pcap_carver_engine = PcapCarverEngine()
