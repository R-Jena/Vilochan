# Security Policy

## Threat Model & Architectural Guarantees
**Vilochan** processes untrusted binary `.pcap` captures entirely client-side inside WebAssembly linear memory:
- **Zero Upload / Offline Processing:** The static site enforces `connect-src 'none'` via Content-Security-Policy; no packet bytes, credentials, or metadata leave the browser.
- **Memory Safety:** The C11 engine (`engine/`) validates every header, packet record, DNS label/compression pointer, and integer arithmetic against buffer bounds.
- **Continuous Verification:** All C code is compiled with `-Wall -Wextra -Werror -Wpedantic` and tested under AddressSanitizer (`ASan`), UndefinedBehaviorSanitizer (`UBSan`), and `libFuzzer` (`tests/fuzz/fuzz_pcap.c`).
- **CI/CD Hardening:** Automated workflows run with least-privilege permissions (`contents: read` for CI/fuzzing; `push`-only guarded triggers for `voxion-bot`).

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for parser out-of-bounds reads/writes, integer overflows, WASM memory corruption, or CSP bypasses.

Report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/R-Jena/Vilochan/security/advisories/new

Include:
1. Affected component (`engine/src/`, `engine/abi/`, `web/`, or CI).
2. Minimal sanitized reproduction `.pcap` or hex payload (never real credentials or production traffic).
3. Compiler target (`gcc`, `clang`, `wasm32`) and sanitizer/fuzzer output if applicable.
