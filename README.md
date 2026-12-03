<div align="center">
  <a href="https://vilochan.onrender.com/">
    <img src="web/assets/logo.svg" alt="Vilochan" width="130" height="130" />
  </a>
  <h1><a href="https://vilochan.onrender.com/">Vilochan</a></h1>
</div>

Client-side PCAP network forensics and threat-detection engine compiled from pure C11 to bare-metal WebAssembly (`wasm32`), native CLI, and `libFuzzer` targets. All packet parsing and analysis run locally in browser linear memory with zero uploads and strict CSP (`connect-src 'none'`).

---

## 1. Overview

Vilochan ingests standard libpcap files (`classic` microsecond and `nanosecond` formats, little-endian and big-endian) and performs bounded L2-L7 dissection and deterministic threat analysis in a single freestanding C11 codebase:

- **Zero external C dependencies:** Compiles under `-std=c11 -ffreestanding -nostdlib` without Emscripten, WASI, libc, or `libm`.
- **Zero frontend frameworks:** Static HTML/CSS and vanilla JS (`web/js/pipe.js`, `web/js/graph.js`) with no React, Node.js, `npm`, or bundlers.
- **Flat binary ABI:** Communication across WASM linear memory (`engine/abi/wasm_exports.c`), native CLI `--abi` dumps (`cli/main.c`), differential tests (`tools/diff_verify.py`), and browser `DataView` unpacking uses fixed-offset little-endian structs specified in `docs/ABI_SPEC.md`. No JSON is serialized inside WASM.
- **Real mathematical detection:** Every alert is derived from wire bytes and mathematical metrics (unique destination port bitsets, Shannon entropy, payload token parsing, and Welford inter-arrival variance).

---

## 2. System Architecture

```text
                        +----------------------------------+
                        |   Pure C11 Core (engine/src/)    |
                        |   pcap_reader | proto_decode     |
                        |   engine      | detect_{scan,    |
                        |               | dns,creds,beacon}|
                        +----------------+-----------------+
                                         |
            +----------------------------+----------------------------+
            |                            |                            |
            v                            v                            v
+-----------------------+   +-------------------------+   +-----------------------+
| Bare-Metal wasm32     |   | Native CLI & Unit Tests |   | libFuzzer Target      |
| engine/abi/           |   | cli/main.c              |   | tests/fuzz/           |
| wasm_mem.c            |   | tests/unit/             |   | fuzz_pcap.c           |
| wasm_exports.c        |   | -Wall -Wextra -Werror   |   | -fsanitize=fuzzer,    |
| -> dist/vilochan.wasm |   | -fsanitize=address,ub   |   |  address,undefined    |
+-----------+-----------+   +------------+------------+   +-----------------------+
            |                            |
            v                            v
+-----------------------+   +-------------------------+
| Browser Frontend      |   | Python 3 Stdlib Tooling |
| web/js/pipe.js        |   | tools/gen_fixtures.py   |
| (DataView ABI reader) |   | tools/diff_verify.py    |
| web/js/graph.js       |   | tests/integration/      |
| (Canvas 2D topology)  |   | tools/dev_server.py     |
+-----------------------+   +-------------------------+
```

### Packet Processing Pipeline

```text
Raw .pcap bytes
  |
  |--[1] pcap_reader.c -----> Validate 24B global header (LE/BE, us/ns, DLT_EN10MB)
  |                           Stream 16B record headers via O(1) zero-copy cursor
  |
  |--[2] proto_decode.c ----> Ethernet II -> 802.1Q/QinQ (max 2 tags)
  |                           -> ARP (28B) | IPv4 (IHL, total_len, frag_off)
  |                           -> TCP (doff, flags) | UDP (len clamp)
  |                           -> DNS UDP/53 & TCP/53 (QNAME + pointer-loop guard)
  |
  |--[3] engine.c ----------> Open-addressing Node (2048) & Edge (8192) hash tables
  |                           Dispatch to 4 detectors + finalize Welford flows
  |
  +--[4] Packed ABI Buffer -> VlcAbiHeader (80B)
                              + VlcAbiNode[N] (24B each)
                              + VlcAbiEdge[E] (24B each)
                              + VlcAbiAlert[A] (96B each)
```

---

## 3. Data Structures & Algorithms

All dynamic engine state allocates sequentially from a single contiguous `VlcArena` bump allocator (`O(1)` aligned alloc and reset, zero heap fragmentation):

| Module | Data Structure / Algorithm | Complexity |
| :--- | :--- | :--- |
| `pcap_reader.c` | Zero-copy sequential cursor with subtraction-based overflow checks | $O(1)$ time, $O(1)$ space per packet |
| `proto_decode.c` | Single-pass offset slicer + bounded DNS QNAME walker (`<= 16` jumps, `<= 128` labels) | $O(1)$ L2-L4, $O(L)$ ($L \le 255$) DNS |
| `engine.c` | Power-of-two open-addressing hash tables (FNV-1a + linear probing, load $\le 0.5$) | $O(1)$ amortized host/edge updates |
| `detect_scan.c` | Open-addressing `(src, dst)` table + lazy `65536`-bit (`8 KiB`) port bitsets | $O(1)$ amortized unique-port tracking |
| `detect_dns.c` | 256-bin byte histogram + freestanding `atanh`-series `log2` + open-addressing dedup (`1024`) | $O(L + 256)$ per query, $O(1)$ dedup |
| `detect_creds.c` | Single-pass line scanner + streaming Base64 decoder + open-addressing dedup (`512`) | $O(\text{payload\_len})$ scan, $O(1)$ dedup |
| `detect_beacon.c` | Open-addressing flow table (`4096`) + Welford online mean/variance + Newton-Raphson `sqrt` | $O(1)$ per packet, $O(F)$ finalize |

---

## 4. Threat Detection Rules

Detailed thresholds and severity mappings are documented in `docs/THREAT_RULES.md`.

| Rule ID | Name | Condition Summary |
| :--- | :--- | :--- |
| `1` | `SYN_SCAN` | `SYN=1, ACK=0` unique destination ports `>= 15` per `(src_ip, dst_ip)` |
| `2` | `DNS_TUNNEL` | Longest label `>= 20` B with $H(X) \ge 3.50$ or QNAME `>= 60` B with $H(X) \ge 3.30$ |
| `3` | `CLEARTEXT_CREDS` | HTTP `Authorization: Basic` (Base64 decoded), `Cookie`/`Set-Cookie`, FTP `USER`/`PASS` |
| `4` | `C2_BEACON` | `delta_count >= 4`, `mean_ms >= 500.0` (sub-100ms bursts filtered), `CV <= 0.15` |

---

## 5. Binary ABI (`v1`)

Full field-by-field byte offsets are specified in `docs/ABI_SPEC.md` and enforced at compile time via `_Static_assert` in `engine/include/vilochan/types.h`:

```text
Offset   Size  Struct         Count
0x00     80B   VlcAbiHeader   1
0x50     24B   VlcAbiNode     node_count  (<= 1024)
...      24B   VlcAbiEdge     edge_count  (<= 4096)
...      96B   VlcAbiAlert    alert_count (<= 512)
```

Every struct size is a multiple of 8 bytes, ensuring natural 8-byte alignment for `uint64_t` and `double` fields across `wasm32`, `x86_64`, and `i686`.

---

## 6. Repository Layout

```text
Vilochan/
|-- .github/workflows/    CI (gcc/clang/wasm32/diff), libFuzzer, release, voxion-bot
|-- cli/main.c            Native CLI executable (--abi binary output & text report)
|-- docs/                 ABI_SPEC.md, ARCHITECTURE.md, THREAT_RULES.md
|-- engine/
|   |-- include/vilochan/ Public C11 freestanding headers
|   |-- src/              Core parser, dissectors, detectors, pipeline
|   +-- abi/              Bare-metal WASM arena (wasm_mem.c) & ABI exports
|-- tests/
|   |-- unit/             C11 unit test runner, parser tests, detector tests
|   |-- fuzz/             LLVMFuzzerTestOneInput target (fuzz_pcap.c)
|   +-- integration/      End-to-end Python unittest suite (test_e2e_cli.py)
|-- tools/                Python 3 stdlib fixture gen, diff verifier, build/dev server
|-- web/                  Static HTML, CSS, SVG assets, pipe.js, graph.js
|-- dist/                 Deployable static output published to Render
|-- Makefile              Multi-target build, test, packaging, and git sync targets
+-- render.yaml           Render free-tier Static Site blueprint
```

---

## 7. Local Build, Test & Packaging Guide

### Prerequisites
- **Native CLI, Unit Tests & Tooling:** `gcc` or `clang`, `make`, and Python 3.10+ (standard library only; `requirements-dev.txt` requires zero external packages).
- **Bare-Metal WASM & libFuzzer:** `clang` with `wasm32` target + `lld` (`wasm-ld`).

### Build & Verification Commands

```sh
# 1. Build and run all C11 unit tests (use SANITIZE=0 on MinGW without libasan)
make test
make test SANITIZE=0

# 2. Build native CLI binary (build/native/vilochan)
make cli
./build/native/vilochan path/to/capture.pcap
./build/native/vilochan --abi out.bin path/to/capture.pcap

# 3. Generate RFC-compliant .pcap test fixtures (build/fixtures/)
make fixtures

# 4. Run differential binary ABI verification against generated fixtures
make diff

# 5. Run end-to-end CLI integration tests
make integration

# 6. Compile bare-metal dist/vilochan.wasm (no Emscripten)
bash tools/build_wasm.sh
# or:
make wasm

# 7. Assemble static web bundle into dist/ and serve locally with strict CSP
make dist
make serve
# Opens on http://127.0.0.1:8080 with Content-Type: application/wasm and connect-src 'none'

# 8. Build and run libFuzzer target
make fuzz
./build/fuzz/fuzz_pcap -max_total_time=60 build/fixtures
```

---

## 8. Deployment (Render Static Site)

`render.yaml` configures an always-on Render Free Tier Static Site (`runtime: static`, `staticPublishPath: ./dist`) with:
- `Content-Type: application/wasm` on `/*.wasm`
- `Content-Security-Policy` enforcing `connect-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'`, `frame-ancestors 'none'`, `object-src 'none'`, and `form-action 'none'`
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `COOP`, and `COEP`

---

## 9. Security & License

- Vulnerability disclosure policy and threat model: [SECURITY.md](SECURITY.md)
- Contribution constraints: [CONTRIBUTING.md](CONTRIBUTING.md)
- License: Apache License 2.0 ([LICENSE](LICENSE))
