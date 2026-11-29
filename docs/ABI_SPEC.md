# Vilochan Binary ABI Specification (`v1`)

This document is the single source of truth for the flat packed binary interface shared between:
- **WASM target:** `engine/abi/wasm_exports.c`
- **Native CLI binary dump:** `cli/main.c` (`--abi`)
- **Frontend consumer:** `web/js/pipe.js` (`DataView` / `TypedArray`)
- **Differential verifier:** `tools/diff_verify.py`

> **Hard Invariant:** No JSON serialization inside WASM or C engine. All outputs are flat, naturally aligned, little-endian packed structs in linear memory, verified at compile time with `_Static_assert`.

---

## 1. Endianness & Alignment Rules
1. All multi-byte integer and IEEE-754 floating-point fields in the ABI output buffer are **little-endian**.
2. IPv4 addresses are stored as 4-byte octets in **network order** (`uint8_t ip[4]`, e.g., `192.168.1.10` = `[192, 168, 1, 10]`), avoiding host-endian ambiguity across `DataView.getUint8()` and C.
3. Every record struct size is a multiple of 8 bytes (or 4 bytes for 24-byte records, placed at 8-byte-aligned table offsets) with explicit `reserved` padding bytes set to `0`.

---

## 2. Exported WASM Functions (`engine/abi/wasm_exports.c`)

| Export Symbol | Signature | Description |
| :--- | :--- | :--- |
| `memory` | WASM linear memory | Shared linear memory (initial 4 MiB / 64 pages, bounded growth up to 128 MiB) |
| `vilochan_abi_version` | `() -> u32` | Returns `1` (`VLC_ABI_VERSION`) |
| `vilochan_reset` | `() -> void` | Resets arena bump allocator to heap base in $O(1)$ |
| `vilochan_alloc` | `(u32 size) -> u32` | Allocates `size` bytes (8-byte aligned) in WASM arena; returns `0` on OOM |
| `vilochan_analyze` | `(u32 pcap_ptr, u32 pcap_len) -> i32` | Runs PCAP parse, L2–L7 dissection, and all 4 detectors; returns `status_code` |
| `vilochan_result_ptr` | `() -> u32` | Linear memory byte offset of `VlcAbiHeader` |
| `vilochan_result_len` | `() -> u32` | Total byte length of packed result (`header + nodes + edges + alerts`) |

### Call Sequence (`web/js/pipe.js`)
1. Call `vilochan_reset()`.
2. Call `ptr = vilochan_alloc(pcapBytes.byteLength)`. Abort if `ptr === 0`.
3. Copy `pcapBytes` into `new Uint8Array(memory.buffer, ptr, pcapBytes.byteLength)`.
4. Call `status = vilochan_analyze(ptr, pcapBytes.byteLength)`.
5. Read `resPtr = vilochan_result_ptr()` and `resLen = vilochan_result_len()`.
6. Unpack `VlcAbiHeader` and offset tables via `new DataView(memory.buffer, resPtr, resLen)`.

---

## 3. Status Codes (`int32_t`)

| Value | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `VLC_OK` | Valid PCAP header and all packet records parsed cleanly |
| `1` | `VLC_OK_PARTIAL` | Valid PCAP header; trailing packet record was truncated at EOF (prior packets analyzed) |
| `-1` | `VLC_ERR_NULL` | Null pointer or zero-length buffer |
| `-2` | `VLC_ERR_TOO_SMALL` | Input smaller than 24-byte libpcap global header |
| `-3` | `VLC_ERR_BAD_MAGIC` | Unrecognized PCAP magic number |
| `-4` | `VLC_ERR_UNSUPPORTED_LINK` | Unsupported link-layer type (non-Ethernet II `DLT_EN10MB != 1`) |
| `-5` | `VLC_ERR_OOM` | Arena memory limit exceeded |
| `-6` | `VLC_ERR_CORRUPT_HEADER` | Invalid `snaplen` or unrecoverable PCAP global header |

---

## 4. Packed Result Buffer Layout

```text
+----------------------------------+  offset 0x00
| VlcAbiHeader (80 bytes)          |
+----------------------------------+  offset = nodes_offset (8-byte aligned)
| VlcAbiNode[node_count]           |  24 bytes * node_count
+----------------------------------+  offset = edges_offset (8-byte aligned)
| VlcAbiEdge[edge_count]           |  24 bytes * edge_count
+----------------------------------+  offset = alerts_offset (8-byte aligned)
| VlcAbiAlert[alert_count]         |  96 bytes * alert_count
+----------------------------------+  total = total_result_bytes
```

---

## 5. Exact Struct Layouts

### 5.1 `VlcAbiHeader` — 80 bytes (`0x50`)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u32` | `magic` | `0x434C4956` (`"VILC"` in LE) |
| `0x04` | 2 | `u16` | `abi_version` | `1` |
| `0x06` | 2 | `u16` | `flags` | Bit 0: big-endian PCAP; Bit 1: nanosecond timestamps; Bit 2: truncated EOF |
| `0x08` | 4 | `i32` | `status_code` | Engine status (`VlcStatus`) |
| `0x0C` | 4 | `u32` | `total_bytes` | Input `.pcap` size in bytes |
| `0x10` | 4 | `u32` | `packet_count` | Valid PCAP packet records processed |
| `0x14` | 4 | `u32` | `malformed_count` | Packets failing L2–L7 bounds validation |
| `0x18` | 4 | `u32` | `ipv4_count` | Decoded IPv4 packets |
| `0x1C` | 4 | `u32` | `arp_count` | Decoded ARP packets |
| `0x20` | 4 | `u32` | `tcp_count` | Decoded TCP segments |
| `0x24` | 4 | `u32` | `udp_count` | Decoded UDP datagrams |
| `0x28` | 4 | `u32` | `dns_count` | Decoded DNS messages |
| `0x2C` | 4 | `u32` | `node_count` | Unique IPv4 hosts emitted (`<= 1024`) |
| `0x30` | 4 | `u32` | `edge_count` | Directed host edges emitted (`<= 4096`) |
| `0x34` | 4 | `u32` | `alert_count` | Threat alerts emitted (`<= 512`) |
| `0x38` | 4 | `u32` | `nodes_offset` | Byte offset from header start to `VlcAbiNode[]` |
| `0x3C` | 4 | `u32` | `edges_offset` | Byte offset from header start to `VlcAbiEdge[]` |
| `0x40` | 4 | `u32` | `alerts_offset` | Byte offset from header start to `VlcAbiAlert[]` |
| `0x44` | 4 | `u32` | `total_result_bytes` | Total packed buffer byte length |
| `0x48` | 8 | `u64` | `capture_span_us` | Capture time span (`last_ts_us - first_ts_us`) |

### 5.2 `VlcAbiNode` — 24 bytes (`0x18`)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `ip` | Host IPv4 octets `[a, b, c, d]` |
| `0x04` | 4 | `u32` | `packets_sent` | Packets originating from this IP |
| `0x08` | 4 | `u32` | `packets_recv` | Packets destined to this IP |
| `0x0C` | 4 | `u32` | `bytes_sent` | Total bytes sent |
| `0x10` | 4 | `u32` | `bytes_recv` | Total bytes received |
| `0x14` | 2 | `u16` | `threat_mask` | Bitmask of triggered rules (`1 << (rule_id - 1)`) |
| `0x16` | 1 | `u8` | `max_severity` | Highest alert severity involving this host (`0..4`) |
| `0x17` | 1 | `u8` | `reserved` | `0` |

### 5.3 `VlcAbiEdge` — 24 bytes (`0x18`)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `src_ip` | Source IPv4 octets |
| `0x04` | 4 | `u8[4]` | `dst_ip` | Destination IPv4 octets |
| `0x08` | 4 | `u32` | `packet_count` | Packets observed on `src_ip -> dst_ip` |
| `0x0C` | 4 | `u32` | `byte_count` | Bytes observed on `src_ip -> dst_ip` |
| `0x10` | 2 | `u16` | `proto_mask` | Bit 0: TCP, Bit 1: UDP, Bit 2: DNS, Bit 3: ARP, Bit 4: HTTP/FTP |
| `0x12` | 2 | `u16` | `primary_dst_port` | First/representative destination port (host order) |
| `0x14` | 2 | `u16` | `threat_mask` | Bitmask of threats observed along this edge |
| `0x16` | 2 | `u16` | `reserved` | `0` |

### 5.4 `VlcAbiAlert` — 96 bytes (`0x60`)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `src_ip` | Offending / source IPv4 octets |
| `0x04` | 4 | `u8[4]` | `dst_ip` | Target / destination IPv4 octets |
| `0x08` | 1 | `u8` | `rule_id` | `1`=SYN_SCAN, `2`=DNS_TUNNEL, `3`=CLEARTEXT_CREDS, `4`=C2_BEACON |
| `0x09` | 1 | `u8` | `severity` | `1`=LOW, `2`=MEDIUM, `3`=HIGH, `4`=CRITICAL |
| `0x0A` | 2 | `u16` | `src_port` | Source L4 port (`0` if N/A) |
| `0x0C` | 2 | `u16` | `dst_port` | Destination L4 port (`0` if N/A) |
| `0x0E` | 1 | `u8` | `proto` | IP protocol number (`6`=TCP, `17`=UDP) |
| `0x0F` | 1 | `u8` | `evidence_len` | Byte length of `evidence` string (`0..63`) |
| `0x10` | 4 | `u32` | `packet_index` | 0-based index of triggering packet |
| `0x14` | 4 | `u32` | `metric_u32` | Rule integer metric (unique ports, beacon samples, cred subtype) |
| `0x18` | 8 | `f64` | `metric_f64` | Rule floating-point metric (Shannon entropy, beacon mean/CV) |
| `0x20` | 64 | `char[64]` | `evidence` | Null-terminated printable ASCII forensic evidence snippet |

---

## 6. Hard Output Table Limits
To guarantee deterministic linear-memory bounds against adversarial inputs:
- `VLC_MAX_NODES` = `1024`
- `VLC_MAX_EDGES` = `4096`
- `VLC_MAX_ALERTS` = `512`
