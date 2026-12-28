"""Real packet & telemetry ingestion adapters (PCAP parser, Suricata EVE JSON, HTTP JSON)."""

from __future__ import annotations

import base64
import ipaddress
import struct
from typing import Any, Dict, List

from .models import IngestEventRequest

PORT_TO_PROTOCOL: Dict[int, str] = {
    502: "ModbusTCP",
    20000: "DNP3",
    4840: "OPC-UA",
    9400: "V-Link",
    50051: "gRPC",
    22: "SSH",
    443: "TLS-1.3",
    8443: "TLS-1.3",
}


def decode_ingest_payload(req: IngestEventRequest) -> bytes:
    """Decode raw payload bytes from base64 or UTF-8 text."""
    if req.payload_base64:
        return base64.b64decode(req.payload_base64)
    if req.payload_text:
        return req.payload_text.encode("utf-8")
    return b""


def parse_pcap_bytes(data: bytes, max_packets: int = 500) -> List[IngestEventRequest]:
    """Pure-Python standard PCAP (libpcap magic 0xa1b2c3d4 / 0xd4c3b2a1) parser.

    Extracts real Ethernet + IPv4 + TCP/UDP frames and application payloads without
    requiring libpcap/Npcap C bindings.
    """
    if len(data) < 24:
        raise ValueError("Invalid PCAP file: smaller than 24-byte global header.")

    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
        ts_div = 1_000_000.0
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
        ts_div = 1_000_000.0
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
        ts_div = 1_000_000_000.0
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
        ts_div = 1_000_000_000.0
    else:
        raise ValueError("Unsupported PCAP magic header (expected classic libpcap format).")

    _, _, _, _, _, _, linktype = struct.unpack(f"{endian}IHHiIII", data[:24])
    offset = 24
    events: List[IngestEventRequest] = []
    idx = 0

    while offset + 16 <= len(data) and len(events) < max_packets:
        ts_sec, ts_sub, incl_len, _ = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            break
        frame = data[offset : offset + incl_len]
        offset += incl_len
        idx += 1

        # Linktype 1 = Ethernet, 101 = Raw IP
        ip_offset = 0
        if linktype == 1:
            if len(frame) < 14:
                continue
            eth_type = struct.unpack("!H", frame[12:14])[0]
            if eth_type == 0x8100 and len(frame) >= 18:  # 802.1Q VLAN
                eth_type = struct.unpack("!H", frame[16:18])[0]
                ip_offset = 18
            elif eth_type == 0x0800:
                ip_offset = 14
            else:
                continue
        elif linktype != 101:
            continue

        if len(frame) < ip_offset + 20:
            continue

        ver_ihl = frame[ip_offset]
        version = ver_ihl >> 4
        ihl = (ver_ihl & 0x0F) * 4
        if version != 4 or len(frame) < ip_offset + ihl:
            continue

        ttl = frame[ip_offset + 8]
        ip_proto = frame[ip_offset + 9]
        src_ip = str(ipaddress.IPv4Address(frame[ip_offset + 12 : ip_offset + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[ip_offset + 16 : ip_offset + 20]))
        l4_offset = ip_offset + ihl

        src_port = 0
        dst_port = 0
        flags: List[str] = []
        app_payload = b""

        if ip_proto == 6 and len(frame) >= l4_offset + 20:  # TCP
            src_port, dst_port, _, _, data_off_flags = struct.unpack(
                "!HHIIH", frame[l4_offset : l4_offset + 14]
            )
            tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
            tcp_flags = data_off_flags & 0x3F
            if tcp_flags & 0x02:
                flags.append("SYN")
            if tcp_flags & 0x10:
                flags.append("ACK")
            if tcp_flags & 0x08:
                flags.append("PSH")
            if tcp_flags & 0x04:
                flags.append("RST")
            app_payload = frame[l4_offset + tcp_hdr_len :]
        elif ip_proto == 17 and len(frame) >= l4_offset + 8:  # UDP
            src_port, dst_port, _ = struct.unpack("!HHH", frame[l4_offset : l4_offset + 6])
            flags.append("UDP")
            app_payload = frame[l4_offset + 8 :]
        else:
            continue

        if not app_payload:
            continue

        protocol = (
            PORT_TO_PROTOCOL.get(dst_port)
            or PORT_TO_PROTOCOL.get(src_port)
            or ("QUIC" if ip_proto == 17 and (dst_port == 443 or src_port == 443) else "TCP" if ip_proto == 6 else "UDP")
        )

        events.append(
            IngestEventRequest(
                packet_id=f"PCAP-{idx:05d}",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                payload_base64=base64.b64encode(app_payload).decode("ascii"),
                ttl=ttl,
                flags=flags,
                timestamp=ts_sec + (ts_sub / ts_div),
                source_adapter="pcap-upload",
            )
        )

    return events


def parse_suricata_eve_record(eve: Dict[str, Any]) -> IngestEventRequest:
    """Normalize a Suricata EVE JSON alert/flow record into IngestEventRequest."""
    src_ip = str(eve.get("src_ip") or "0.0.0.0")
    dst_ip = str(eve.get("dest_ip") or eve.get("dst_ip") or "0.0.0.0")
    src_port = int(eve.get("src_port") or 0)
    dst_port = int(eve.get("dest_port") or eve.get("dst_port") or 0)
    proto = str(eve.get("app_proto") or eve.get("proto") or "TCP")
    payload_b64 = eve.get("payload")
    payload_text = eve.get("payload_printable")
    sig = str(eve.get("alert", {}).get("signature_id") or "")
    flow_id = str(eve.get("flow_id") or "")

    return IngestEventRequest(
        packet_id=f"EVE-{flow_id}" if flow_id else None,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto[:32],
        payload_base64=payload_b64 if isinstance(payload_b64, str) else None,
        payload_text=payload_text if isinstance(payload_text, str) and not payload_b64 else None,
        signature=sig,
        source_adapter="suricata-eve",
    )
