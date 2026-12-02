#!/usr/bin/env python3
"""Differential verifier: unpacks CLI --abi binary output per docs/ABI_SPEC.md against fixtures."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ABI_MAGIC = 0x434C4956
ABI_VERSION = 1

HDR_FMT = "<IHHi15IQ"  # 80 bytes
NODE_FMT = "<4s4IHBB"   # 24 bytes
EDGE_FMT = "<4s4sIIHHHH" # 24 bytes
ALERT_FMT = "<4s4sBBHHBBII d 64s"  # 96 bytes

assert struct.calcsize(HDR_FMT) == 80
assert struct.calcsize(NODE_FMT) == 24
assert struct.calcsize(EDGE_FMT) == 24
assert struct.calcsize(ALERT_FMT) == 96


def find_cli_binary() -> Path:
    for candidate in (Path("build/native/vilochan.exe"), Path("build/native/vilochan")):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("Native CLI binary not found in build/native/")


def unpack_abi(raw: bytes) -> dict:
    if len(raw) < 80:
        raise ValueError(f"ABI buffer too small: {len(raw)} bytes")

    vals = struct.unpack_from(HDR_FMT, raw, 0)
    hdr = {
        "magic": vals[0],
        "abi_version": vals[1],
        "flags": vals[2],
        "status_code": vals[3],
        "total_bytes": vals[4],
        "packet_count": vals[5],
        "malformed_count": vals[6],
        "ipv4_count": vals[7],
        "arp_count": vals[8],
        "tcp_count": vals[9],
        "udp_count": vals[10],
        "dns_count": vals[11],
        "node_count": vals[12],
        "edge_count": vals[13],
        "alert_count": vals[14],
        "nodes_offset": vals[15],
        "edges_offset": vals[16],
        "alerts_offset": vals[17],
        "total_result_bytes": vals[18],
        "capture_span_us": vals[19],
    }

    if hdr["magic"] != ABI_MAGIC:
        raise ValueError(f"Bad ABI magic: 0x{hdr['magic']:08x}")
    if hdr["abi_version"] != ABI_VERSION:
        raise ValueError(f"Bad ABI version: {hdr['abi_version']}")

    exp_nodes_off = 80
    exp_edges_off = exp_nodes_off + hdr["node_count"] * 24
    exp_alerts_off = exp_edges_off + hdr["edge_count"] * 24
    exp_total = exp_alerts_off + hdr["alert_count"] * 96

    if (
        hdr["nodes_offset"] != exp_nodes_off
        or hdr["edges_offset"] != exp_edges_off
        or hdr["alerts_offset"] != exp_alerts_off
        or hdr["total_result_bytes"] != exp_total
        or len(raw) != exp_total
    ):
        raise ValueError(f"ABI layout/offset mismatch: hdr={hdr}, actual_len={len(raw)}")

    nodes = []
    for i in range(hdr["node_count"]):
        n = struct.unpack_from(NODE_FMT, raw, hdr["nodes_offset"] + i * 24)
        nodes.append(
            {
                "ip": ".".join(str(b) for b in n[0]),
                "packets_sent": n[1],
                "packets_recv": n[2],
                "bytes_sent": n[3],
                "bytes_recv": n[4],
                "threat_mask": n[5],
                "max_severity": n[6],
            }
        )

    edges = []
    for i in range(hdr["edge_count"]):
        e = struct.unpack_from(EDGE_FMT, raw, hdr["edges_offset"] + i * 24)
        edges.append(
            {
                "src_ip": ".".join(str(b) for b in e[0]),
                "dst_ip": ".".join(str(b) for b in e[1]),
                "packet_count": e[2],
                "byte_count": e[3],
                "proto_mask": e[4],
                "primary_dst_port": e[5],
                "threat_mask": e[6],
            }
        )

    alerts = []
    for i in range(hdr["alert_count"]):
        a = struct.unpack_from(ALERT_FMT, raw, hdr["alerts_offset"] + i * 96)
        ev_len = a[7]
        ev_raw = a[11][:ev_len]
        alerts.append(
            {
                "src_ip": ".".join(str(b) for b in a[0]),
                "dst_ip": ".".join(str(b) for b in a[1]),
                "rule_id": a[2],
                "severity": a[3],
                "src_port": a[4],
                "dst_port": a[5],
                "proto": a[6],
                "evidence_len": ev_len,
                "packet_index": a[8],
                "metric_u32": a[9],
                "metric_f64": a[10],
                "evidence": ev_raw.decode("ascii", errors="replace"),
            }
        )

    return {"header": hdr, "nodes": nodes, "edges": edges, "alerts": alerts}


def verify_all() -> int:
    fixtures_dir = Path("build/fixtures")
    manifest_path = fixtures_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError("Missing build/fixtures/manifest.json; run make fixtures first")

    cli_bin = find_cli_binary()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))["fixtures"]

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_out = Path(tmpdir) / "out.bin"
        for name, expected in manifest.items():
            pcap_path = fixtures_dir / name
            proc = subprocess.run(
                [str(cli_bin), "--abi", str(tmp_out), str(pcap_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                print(f"[FAIL] {name}: CLI exited {proc.returncode}: {proc.stderr}", file=sys.stderr)
                return 1

            parsed = unpack_abi(tmp_out.read_bytes())
            hdr = parsed["header"]

            for field in (
                "status_code",
                "flags",
                "packet_count",
                "ipv4_count",
                "arp_count",
                "tcp_count",
                "udp_count",
                "dns_count",
            ):
                if hdr[field] != expected[field]:
                    print(
                        f"[FAIL] {name}: {field}={hdr[field]} expected={expected[field]}",
                        file=sys.stderr,
                    )
                    return 1

            actual_rules = sorted(a["rule_id"] for a in parsed["alerts"])
            exp_rules = sorted(expected["expected_rules"])
            if actual_rules != exp_rules:
                print(
                    f"[FAIL] {name}: rules={actual_rules} expected={exp_rules}",
                    file=sys.stderr,
                )
                return 1

            if "min_unique_ports" in expected:
                if parsed["alerts"][0]["metric_u32"] < expected["min_unique_ports"]:
                    print(f"[FAIL] {name}: unique ports below expected", file=sys.stderr)
                    return 1

            # Verify node/edge packet conservation and threat annotation parity.
            edge_pkt_sum = sum(e["packet_count"] for e in parsed["edges"])
            if edge_pkt_sum != hdr["ipv4_count"] + hdr["arp_count"]:
                print(f"[FAIL] {name}: edge_pkt_sum={edge_pkt_sum} != L3 count", file=sys.stderr)
                return 1

            node_map = {n["ip"]: n for n in parsed["nodes"]}
            for a in parsed["alerts"]:
                bit = 1 << (a["rule_id"] - 1)
                if (node_map[a["src_ip"]]["threat_mask"] & bit) == 0:
                    print(f"[FAIL] {name}: src node missing threat bit", file=sys.stderr)
                    return 1

            print(
                f"[PASS] {name}: pkts={hdr['packet_count']} nodes={hdr['node_count']} "
                f"edges={hdr['edge_count']} alerts={hdr['alert_count']}"
            )

        # Verify --abi - binary stdout matches file output byte-for-byte.
        mixed_path = fixtures_dir / "mixed_attack_nano_be.pcap"
        subprocess.run([str(cli_bin), "--abi", str(tmp_out), str(mixed_path)], check=True)
        stdout_proc = subprocess.run(
            [str(cli_bin), "--abi", "-", str(mixed_path)],
            capture_output=True,
            check=True,
        )
        if stdout_proc.stdout != tmp_out.read_bytes():
            print("[FAIL] --abi - stdout binary mismatch vs file output", file=sys.stderr)
            return 1
        print("[PASS] --abi - stdout parity verified")

    return 0


if __name__ == "__main__":
    sys.exit(verify_all())
