#!/usr/bin/env python3
"""Generate deterministic, RFC-compliant .pcap test fixtures and ground-truth manifest."""

from __future__ import annotations

import base64
import json
import math
import socket
import struct
from pathlib import Path

FIXTURES_DIR = Path("build/fixtures")

PCAP_MAGIC_US = 0xA1B2C3D4
PCAP_MAGIC_NS = 0xA1B23C4D
DLT_EN10MB = 1

SRC_MAC = bytes.fromhex("001122334455")
DST_MAC = bytes.fromhex("66778899aabb")


def inet_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def mac_eth(ethertype: int, payload: bytes, vlan_id: int | None = None) -> bytes:
    if vlan_id is None:
        return DST_MAC + SRC_MAC + struct.pack("!H", ethertype) + payload
    return (
        DST_MAC
        + SRC_MAC
        + struct.pack("!HHH", 0x8100, vlan_id & 0x0FFF, ethertype)
        + payload
    )


def build_arp(src_ip: str, dst_ip: str, op: int = 1) -> bytes:
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,       # HTYPE Ethernet
        0x0800,  # PTYPE IPv4
        6,       # HLEN
        4,       # PLEN
        op,
        SRC_MAC,
        socket.inet_aton(src_ip),
        b"\x00" * 6 if op == 1 else DST_MAC,
        socket.inet_aton(dst_ip),
    )
    return mac_eth(0x0806, arp)


def build_ipv4(src_ip: str, dst_ip: str, proto: int, l4_payload: bytes, ident: int = 1) -> bytes:
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    total_len = 20 + len(l4_payload)
    hdr_no_sum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        0x4000,  # DF
        64,
        proto,
        0,
        src_b,
        dst_b,
    )
    csum = inet_checksum(hdr_no_sum)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        0x4000,
        64,
        proto,
        csum,
        src_b,
        dst_b,
    )
    return hdr + l4_payload


def build_tcp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: int,
    payload: bytes = b"",
    seq: int = 1000,
    ack: int = 0,
    vlan_id: int | None = None,
) -> bytes:
    tcp_no_sum = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        0x50,  # data offset = 5 words (20 bytes)
        flags,
        65535,
        0,
        0,
    ) + payload
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, 6, len(tcp_no_sum))
    )
    csum = inet_checksum(pseudo + tcp_no_sum)
    tcp = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        0x50,
        flags,
        65535,
        csum,
        0,
    ) + payload
    return mac_eth(0x0800, build_ipv4(src_ip, dst_ip, 6, tcp), vlan_id=vlan_id)


def build_udp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
    vlan_id: int | None = None,
) -> bytes:
    udp_len = 8 + len(payload)
    udp_no_sum = struct.pack("!HHHH", sport, dport, udp_len, 0) + payload
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, 17, udp_len)
    )
    csum = inet_checksum(pseudo + udp_no_sum) or 0xFFFF
    udp = struct.pack("!HHHH", sport, dport, udp_len, csum) + payload
    return mac_eth(0x0800, build_ipv4(src_ip, dst_ip, 17, udp), vlan_id=vlan_id)


def build_dns_query(qname: str, qtype: int = 1, txid: int = 0x1A2B) -> bytes:
    labels = b"".join(
        bytes([len(seg)]) + seg.encode("ascii") for seg in qname.strip(".").split(".")
    ) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)


def write_pcap(
    path: Path,
    packets: list[tuple[int, bytes]],
    *,
    big_endian: bool = False,
    nanosecond: bool = False,
    trailing_garbage: bytes = b"",
) -> None:
    endian = ">" if big_endian else "<"
    magic = PCAP_MAGIC_NS if nanosecond else PCAP_MAGIC_US
    global_hdr = struct.pack(
        f"{endian}IHHIIII",
        magic,
        2,
        4,
        0,
        0,
        65535,
        DLT_EN10MB,
    )
    chunks = [global_hdr]
    for ts_us, frame in packets:
        ts_sec = ts_us // 1_000_000
        rem_us = ts_us % 1_000_000
        subsec = rem_us * 1000 if nanosecond else rem_us
        rec_hdr = struct.pack(
            f"{endian}IIII",
            ts_sec,
            subsec,
            len(frame),
            len(frame),
        )
        chunks.append(rec_hdr)
        chunks.append(frame)
    if trailing_garbage:
        chunks.append(trailing_garbage)
    path.write_bytes(b"".join(chunks))


def shannon_entropy(text: str) -> float:
    if len(text) <= 1:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def generate_all() -> dict:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, dict] = {"fixtures": {}}

    # 1. Clean traffic (ARP + 802.1Q HTTP GET without creds + normal DNS).
    clean_pkts = [
        (1_700_000_000_000_000, build_arp("10.0.0.1", "10.0.0.2", op=1)),
        (
            1_700_000_000_100_000,
            build_udp("10.0.0.2", "1.1.1.1", 53001, 53, build_dns_query("example.com")),
        ),
        (
            1_700_000_000_250_000,
            build_tcp(
                "10.0.0.2",
                "93.184.216.34",
                54000,
                80,
                0x18,
                b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n",
                vlan_id=10,
            ),
        ),
    ]
    write_pcap(FIXTURES_DIR / "clean_traffic.pcap", clean_pkts)
    manifest["fixtures"]["clean_traffic.pcap"] = {
        "status_code": 0,
        "flags": 0,
        "packet_count": 3,
        "ipv4_count": 2,
        "arp_count": 1,
        "tcp_count": 1,
        "udp_count": 1,
        "dns_count": 1,
        "expected_rules": [],
    }

    # 2. Classic big-endian PCAP.
    write_pcap(FIXTURES_DIR / "classic_be.pcap", clean_pkts, big_endian=True)
    manifest["fixtures"]["classic_be.pcap"] = {
        "status_code": 0,
        "flags": 1,  # bit 0 = big-endian
        "packet_count": 3,
        "ipv4_count": 2,
        "arp_count": 1,
        "tcp_count": 1,
        "udp_count": 1,
        "dns_count": 1,
        "expected_rules": [],
    }

    # 3. SYN port scan (25 unique SYN-only dst ports + 5 SYN-ACKs).
    syn_pkts: list[tuple[int, bytes]] = []
    base_ts = 1_700_000_100_000_000
    for p in range(20, 45):
        syn_pkts.append((base_ts + p * 1000, build_tcp("192.168.10.50", "192.168.10.10", 41000, p, 0x02)))
    for p in range(100, 105):
        syn_pkts.append((base_ts + p * 1000, build_tcp("192.168.10.10", "192.168.10.50", p, 41000, 0x12)))
    write_pcap(FIXTURES_DIR / "syn_scan.pcap", syn_pkts)
    manifest["fixtures"]["syn_scan.pcap"] = {
        "status_code": 0,
        "flags": 0,
        "packet_count": 30,
        "ipv4_count": 30,
        "arp_count": 0,
        "tcp_count": 30,
        "udp_count": 0,
        "dns_count": 0,
        "expected_rules": [1],
        "min_unique_ports": 25,
    }

    # 4. DNS tunneling / exfiltration (high-entropy label + deduplicated retry).
    tunnel_lbl = "a9f4e2c8b1d7063594a2e8c1f7b3d509a4e6z9x8w7"
    assert shannon_entropy(tunnel_lbl) >= 3.5
    dns_pkts = [
        (1_700_000_200_000_000, build_udp("10.1.0.5", "8.8.8.8", 55001, 53, build_dns_query("cdn.example.org"))),
        (1_700_000_200_500_000, build_udp("10.1.0.5", "8.8.8.8", 55002, 53, build_dns_query(f"{tunnel_lbl}.exfil.bad.test", qtype=16))),
        (1_700_000_200_800_000, build_udp("10.1.0.5", "8.8.8.8", 55002, 53, build_dns_query(f"{tunnel_lbl}.exfil.bad.test", qtype=16))),
    ]
    write_pcap(FIXTURES_DIR / "dns_tunnel.pcap", dns_pkts)
    manifest["fixtures"]["dns_tunnel.pcap"] = {
        "status_code": 0,
        "flags": 0,
        "packet_count": 3,
        "ipv4_count": 3,
        "arp_count": 0,
        "tcp_count": 0,
        "udp_count": 3,
        "dns_count": 3,
        "expected_rules": [2],
    }

    # 5. Cleartext credentials (HTTP Basic Auth, Cookie, FTP USER/PASS).
    b64_auth = base64.b64encode(b"dev:Sup3rS3cr3t!").decode("ascii")
    http_payload = (
        f"GET /login HTTP/1.1\r\nHost: app.local\r\n"
        f"Authorization: Basic {b64_auth}\r\n"
        f"Cookie: sid=deadbeef01\r\n\r\n"
    ).encode("ascii")
    cred_pkts = [
        (1_700_000_300_000_000, build_tcp("10.2.0.9", "10.2.0.80", 49100, 80, 0x18, http_payload)),
        (1_700_000_301_000_000, build_tcp("10.2.0.9", "10.2.0.21", 49101, 21, 0x18, b"USER ops\r\n")),
        (1_700_000_301_200_000, build_tcp("10.2.0.9", "10.2.0.21", 49101, 21, 0x18, b"PASS hunter2\r\n")),
    ]
    write_pcap(FIXTURES_DIR / "cleartext_creds.pcap", cred_pkts)
    manifest["fixtures"]["cleartext_creds.pcap"] = {
        "status_code": 0,
        "flags": 0,
        "packet_count": 3,
        "ipv4_count": 3,
        "arp_count": 0,
        "tcp_count": 3,
        "udp_count": 0,
        "dns_count": 0,
        "expected_rules": [3, 3, 3, 3],
    }

    # 6. C2 beaconing in nanosecond LE format (5000ms periodic callbacks + noisy background).
    beacon_pkts: list[tuple[int, bytes]] = []
    b0 = 1_700_000_400_000_000
    for i, jitter_us in enumerate([0, 12_000, -8_000, 5_000, -10_000, 4_000]):
        ts = b0 + i * 5_000_000 + jitter_us
        beacon_pkts.append((ts, build_tcp("172.16.1.44", "198.51.100.77", 52000 + i, 8443, 0x02)))
        beacon_pkts.append((ts + 4_000, build_tcp("172.16.1.44", "198.51.100.77", 52000 + i, 8443, 0x18, b"BEACON")))
    for ts_off in [0, 400_000, 4_100_000, 4_700_000, 12_900_000, 13_600_000]:
        beacon_pkts.append((b0 + ts_off, build_tcp("172.16.1.44", "93.184.216.34", 53000, 443, 0x18, b"GET /")))
    write_pcap(FIXTURES_DIR / "nano_le_beacon.pcap", beacon_pkts, nanosecond=True)
    manifest["fixtures"]["nano_le_beacon.pcap"] = {
        "status_code": 0,
        "flags": 2,  # bit 1 = nanosecond
        "packet_count": 18,
        "ipv4_count": 18,
        "arp_count": 0,
        "tcp_count": 18,
        "udp_count": 0,
        "dns_count": 0,
        "expected_rules": [4],
    }

    # 7. Combined multi-threat nanosecond big-endian PCAP.
    mixed_pkts: list[tuple[int, bytes]] = []
    m0 = 1_700_000_500_000_000
    for p in range(1000, 1018):
        mixed_pkts.append((m0 + p * 500, build_tcp("10.9.0.2", "10.9.0.1", 39000, p, 0x02)))
    mixed_pkts.append((m0 + 1_000_000, build_udp("10.9.0.3", "8.8.4.4", 56000, 53, build_dns_query(f"{tunnel_lbl}.c2.evil.test", qtype=16))))
    mixed_pkts.append((m0 + 1_500_000, build_tcp("10.9.0.4", "10.9.0.80", 48000, 80, 0x18, b"GET / HTTP/1.1\r\nAuthorization: Basic YWRtaW46cGFzczEyMw==\r\n\r\n")))
    for i in range(6):
        mixed_pkts.append((m0 + i * 3_000_000, build_tcp("10.9.0.5", "203.0.113.55", 50100 + i, 4444, 0x18, b"SYNC")))
    mixed_pkts.sort(key=lambda item: item[0])
    write_pcap(FIXTURES_DIR / "mixed_attack_nano_be.pcap", mixed_pkts, big_endian=True, nanosecond=True)
    manifest["fixtures"]["mixed_attack_nano_be.pcap"] = {
        "status_code": 0,
        "flags": 3,  # big-endian + nanosecond
        "packet_count": len(mixed_pkts),
        "ipv4_count": len(mixed_pkts),
        "arp_count": 0,
        "tcp_count": len(mixed_pkts) - 1,
        "udp_count": 1,
        "dns_count": 1,
        "expected_rules": [1, 2, 3, 4],
    }

    # 8. Truncated EOF capture (2 valid packets + partial 16-byte record claiming 200 bytes).
    trunc_hdr = struct.pack("<IIII", 1_700_000_600, 0, 200, 200) + b"\xAA\xBB\xCC"
    write_pcap(FIXTURES_DIR / "truncated_eof.pcap", clean_pkts[:2], trailing_garbage=trunc_hdr)
    manifest["fixtures"]["truncated_eof.pcap"] = {
        "status_code": 1,  # VLC_OK_PARTIAL
        "flags": 4,        # bit 2 = truncated EOF
        "packet_count": 2,
        "ipv4_count": 1,
        "arp_count": 1,
        "tcp_count": 0,
        "udp_count": 1,
        "dns_count": 1,
        "expected_rules": [],
    }

    (FIXTURES_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Generated {len(manifest['fixtures'])} PCAP fixtures in {FIXTURES_DIR}/")
    return manifest


if __name__ == "__main__":
    generate_all()
