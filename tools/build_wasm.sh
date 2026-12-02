#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CLANG="${CLANG:-clang}"
OUT_WASM="${OUT_WASM:-dist/vilochan.wasm}"

mkdir -p "$(dirname "$OUT_WASM")"

ENGINE_SRCS=(
  engine/src/pcap_reader.c
  engine/src/proto_decode.c
  engine/src/detect_scan.c
  engine/src/detect_dns.c
  engine/src/detect_creds.c
  engine/src/detect_beacon.c
  engine/src/engine.c
)

ABI_SRCS=(
  engine/abi/wasm_mem.c
  engine/abi/wasm_exports.c
)

"$CLANG" \
  --target=wasm32 \
  -std=c11 \
  -O3 \
  -ffreestanding \
  -nostdlib \
  -Iengine/include \
  -Wall -Wextra -Werror -Wpedantic \
  -Wl,--no-entry \
  -Wl,--export-dynamic \
  -Wl,--initial-memory=4194304 \
  -Wl,--max-memory=134217728 \
  -Wl,--strip-all \
  "${ENGINE_SRCS[@]}" \
  "${ABI_SRCS[@]}" \
  -o "$OUT_WASM"

BYTES="$(wc -c < "$OUT_WASM" | tr -d ' ')"
echo "Built $OUT_WASM (${BYTES} bytes)"
