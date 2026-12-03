# Changelog

All notable changes to **Vilochan** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Added
- Repository skeleton and `voxion-bot` commit metadata ledger (`.github/workflows/voxion-bot.yml`).
- Portable `Makefile` with native C11, ASan/UBSan, `libFuzzer`, bare-metal `wasm32`, Python tooling, `dist/` assembly, and `git add`/`rebase`/`commit`/`push` automation.
- CI (`ci.yml`), fuzzing (`fuzz.yml`), release (`release.yml`), Dependabot, and GitHub issue/PR templates.
- Render Free Tier static site deployment config (`render.yaml`) with `application/wasm` MIME type and strict `connect-src 'none'` CSP.
- Architecture, threat rules, and flat packed `v1` binary ABI specifications (`docs/`).
- Freestanding pure C11 forensics engine (`engine/`) with bounds-checked classic/nanosecond LE/BE libpcap reader, L2-L7 Ethernet II/802.1Q/ARP/IPv4/TCP/UDP/DNS dissector, and four real-math detectors (SYN Scan, DNS Tunneling Shannon entropy, HTTP/FTP Cleartext Credentials, and Welford C2 Beaconing).
- Bare-metal `wasm32 -nostdlib` linear-memory arena & ABI exports (`engine/abi/`, `tools/build_wasm.sh`).
- Native CLI (`cli/main.c`), C11 unit test suite (`tests/unit/`), `libFuzzer` target (`tests/fuzz/fuzz_pcap.c`), RFC fixture generator (`tools/gen_fixtures.py`), differential verifier (`tools/diff_verify.py`), and E2E integration tests (`tests/integration/test_e2e_cli.py`).
- Static zero-framework frontend (`web/`) with `DataView` ABI bridge (`pipe.js`), Canvas 2D IP topology visualizer (`graph.js`), and local CSP/WASM dev server (`tools/dev_server.py`).
