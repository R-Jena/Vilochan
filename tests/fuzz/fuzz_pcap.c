#include "vilochan/engine.h"

#include <stddef.h>
#include <stdint.h>

/* Static 8 MiB scratch arena prevents heap churn across fuzzer iterations. */
static uint8_t g_fuzz_arena[8u * 1024u * 1024u];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    VlcArena arena;
    vlc_arena_init(&arena, g_fuzz_arena, sizeof(g_fuzz_arena));

    VlcEngineResult res;
    VlcStatus       st = vlc_engine_analyze(&arena, data, size, &res);

    if (st >= 0 && res.header != NULL) {
        if (res.header->magic != VLC_ABI_MAGIC ||
            res.header->total_result_bytes != res.packed_len ||
            res.header->node_count > VLC_MAX_NODES ||
            res.header->edge_count > VLC_MAX_EDGES ||
            res.header->alert_count > VLC_MAX_ALERTS) {
            __builtin_trap();
        }
    }
    return 0;
}
