# Vilochan Architecture

## 1. Design Philosophy
Vilochan is a **zero-upload, client-side PCAP forensics engine**:
- Capture files never leave the browser (`connect-src 'none'` enforced via Render CSP).
- All binary parsing, protocol dissection, and threat math execute in **one pure C11 codebase (`engine/`)** compiled identically to three targets:
  1. **Bare-metal `wasm32`** (`dist/vilochan.wasm`, compiled with `clang --target=wasm32 -O3 -nostdlib`, no Emscripten/WASI).
  2. **Native CLI & ASan/UBSan Unit Tests** (`cli/main.c`, `tests/unit/`).
  3. **`libFuzzer` Harness** (`tests/fuzz/fuzz_pcap.c`).

---

## 2. Directory & Module Boundaries

```text
engine/
  include/vilochan/   Public C11 headers (freestanding types, PCAP, L2-L7, detectors, ABI)
  src/                Pure C11 parser, decoders, detectors, and pipeline orchestrator
  abi/                Bare-metal WASM arena allocator (wasm_mem.c) & ABI exports (wasm_exports.c)
cli/                  Native CLI wrapper (reads file, calls vlc_engine_run, prints report / --abi dump)
tests/
  unit/               Standalone C11 unit test runner + parser/detector assertions
  fuzz/               LLVMFuzzerTestOneInput harness over untrusted bytes
  integration/        End-to-end Python unittest suite
tools/                Python 3 stdlib fixture generator, differential verifier, dev server
web/                  Static HTML/CSS + dumb-pipe pipe.js + Canvas 2D graph.js (no bundlers/npm)
dist/                 Deployable static bundle served by Render CDN
```

---

## 3. Data Flow Pipeline

```text
Raw .pcap bytes (Uint8Array / FILE*)
   |
   v
[1] pcap_reader.c      Global header (classic/nano, LE/BE) + bounds-checked packet cursor
   |
   v
[2] proto_decode.c     Ethernet II -> (802.1Q) -> IPv4 / ARP -> TCP / UDP -> DNS QNAME
   |
   v
[3] engine.c           Open-addressing Node & Edge hash tables + per-packet dispatch
   |
   +--> detect_scan.c   SYN-only unique port bitset per (src_ip, dst_ip)
   +--> detect_dns.c    Label length + freestanding Shannon entropy H(X)
   +--> detect_creds.c  HTTP Basic Auth, Cookies, FTP USER/PASS streaming scan
   +--> detect_beacon.c Flow inter-arrival delta + Welford online mean/variance
   |
   v
[4] Flat Packed ABI    VlcAbiHeader + VlcAbiNode[] + VlcAbiEdge[] + VlcAbiAlert[]
   |
   +--> WASM: DataView in web/js/pipe.js -> DOM tables + Canvas 2D graph.js
   +--> CLI : Human summary or raw --abi binary output for tools/diff_verify.py
```

---

## 4. Memory & DSA Strategy (Freestanding `wasm32` Ready)
- **Single Contiguous Arena:** No scattered `malloc`/`free` inside hot packet loops. Both `wasm_mem.c` and native callers initialize a bounded `VlcArena` scratch block, making reset $O(1)$ and eliminating heap fragmentation.
- **Zero $O(N^2)$ Scans:**
  - **Host & Flow Tables (`engine.c`):** Power-of-two open-addressing hash tables (FNV-1a 32/64-bit mixing, linear probing) give $O(1)$ amortized lookup/insert for IPv4 nodes and directed `(src_ip, dst_ip)` edges.
  - **SYN Scan Port Tracking (`detect_scan.c`):** Open-addressed `(src_ip, dst_ip)` tracker backed by compact 8 KiB (`65536`-bit) port bitsets allocated from the arena—$O(1)$ unique-port insert and popcount check.
  - **C2 Beaconing (`detect_beacon.c`):** Open-addressed flow table keyed by `(src_ip, dst_ip, dst_port, proto)` storing $O(1)$ Welford running `(count, mean_dt, m2_dt)` without buffering full timestamp arrays.
  - **Cleartext Creds (`detect_creds.c`):** Bounded case-insensitive prefix/token matcher operating directly on TCP payload slices in $O(\text{payload\_len})$.
  - **DNS Entropy (`detect_dns.c`):** 256-entry byte frequency histogram over decoded QNAME bytes ($O(L)$ where $L \le 255$) + freestanding fixed-point/series $\log_2$ (zero `libm` dependency).

---

## 5. Untrusted Input Safety Guarantees
- Every read checks `remaining >= needed` **before** dereferencing or casting fields.
- Integer additions (`offset + incl_len`, `ihl * 4`, `doff * 4`) use overflow-safe subtraction checks (`need <= avail`) rather than `ptr + len <= end`.
- DNS name decompression enforces strict packet bounds, max label count (`128`), max decoded length (`255`), and backward-only / visited-jump cap (`<= 16` jumps) to defeat compression-pointer loops.
- `web/index.html` and `render.yaml` enforce `connect-src 'none'` so no network exfiltration is possible even in principle.
