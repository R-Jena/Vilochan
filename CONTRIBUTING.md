# Contributing to Vilochan

Thank you for contributing to **Vilochan**! Every change must respect the core architecture and zero-dependency constraints.

## Hard Constraints
1. **Engine (`engine/`):** Pure freestanding-compatible **C11** with **zero external libraries**. Compiles cleanly to:
   - Bare-metal `wasm32` (`clang --target=wasm32 -O3 -nostdlib`, **no Emscripten**).
   - Native CLI (`cli/main.c`) & unit tests (`tests/unit/`) under `-Wall -Wextra -Werror -Wpedantic`.
   - `libFuzzer` (`tests/fuzz/fuzz_pcap.c`).
2. **Flat Binary ABI:** `engine/abi/wasm_exports.c` and `web/js/pipe.js` communicate via packed binary structs defined in `docs/ABI_SPEC.md`. **No JSON serialization inside WASM.**
3. **Frontend (`web/`):** Pure static HTML/CSS + minimal vanilla JS (`pipe.js`, `graph.js`). **No React, Node.js, npm, `node_modules`, or bundlers.**
4. **Tooling (`tools/`):** Pure **Python 3 standard library** only.
5. **DSA-First & Memory-Safe:** Prefer contiguous arena-allocated data structures ($O(1)$ / $O(N \log N)$) over naive $O(N^2)$ scans or pointer-heavy heap allocations. Check every buffer offset before reading.

## Development Workflow
```sh
make test          # Build and run C11 unit tests
make cli           # Build native CLI binary
make fixtures      # Generate RFC-compliant .pcap test fixtures
make diff          # Run differential verification against CLI
make integration   # Run end-to-end Python integration tests
make wasm          # Build dist/vilochan.wasm (requires clang + lld)
make dist          # Assemble dist/ static bundle
make serve         # Serve dist/ locally with application/wasm + CSP
```

Format C sources with `.clang-format` before opening a pull request.
