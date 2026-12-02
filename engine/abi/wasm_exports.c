#include "vilochan/engine.h"

#if defined(__wasm32__)
#define VLC_WASM_EXPORT(name) __attribute__((visibility("default"), export_name(name)))
#else
#define VLC_WASM_EXPORT(name)
#endif

void     vlc_wasm_bump_reset(void);
uint32_t vlc_wasm_bump_alloc(uint32_t size);
bool     vlc_wasm_build_scratch_arena(VlcArena *arena, size_t min_bytes);

static uint32_t g_result_ptr = 0u;
static uint32_t g_result_len = 0u;

VLC_WASM_EXPORT("vilochan_abi_version")
uint32_t vilochan_abi_version(void) {
    return VLC_ABI_VERSION;
}

VLC_WASM_EXPORT("vilochan_reset")
void vilochan_reset(void) {
    vlc_wasm_bump_reset();
    g_result_ptr = 0u;
    g_result_len = 0u;
}

VLC_WASM_EXPORT("vilochan_alloc")
uint32_t vilochan_alloc(uint32_t size) {
    return vlc_wasm_bump_alloc(size);
}

/* Executes full analysis over caller-staged linear memory and exposes packed ABI slice. */
VLC_WASM_EXPORT("vilochan_analyze")
int32_t vilochan_analyze(uint32_t pcap_ptr, uint32_t pcap_len) {
    g_result_ptr = 0u;
    g_result_len = 0u;

    if (pcap_ptr == 0u || pcap_len == 0u) {
        return (int32_t)VLC_ERR_NULL;
    }

    VlcArena arena;
    size_t   scratch_bytes = vlc_engine_recommended_arena_bytes(0u);
    if (!vlc_wasm_build_scratch_arena(&arena, scratch_bytes)) {
        return (int32_t)VLC_ERR_OOM;
    }

    const uint8_t  *pcap_data = (const uint8_t *)(uintptr_t)pcap_ptr;
    VlcEngineResult res;
    VlcStatus       st = vlc_engine_analyze(&arena, pcap_data, (size_t)pcap_len, &res);

    if (st >= 0 && res.packed_buf != NULL && res.packed_len > 0u) {
        g_result_ptr = (uint32_t)(uintptr_t)res.packed_buf;
        g_result_len = res.packed_len;
    }
    return (int32_t)st;
}

VLC_WASM_EXPORT("vilochan_result_ptr")
uint32_t vilochan_result_ptr(void) {
    return g_result_ptr;
}

VLC_WASM_EXPORT("vilochan_result_len")
uint32_t vilochan_result_len(void) {
    return g_result_len;
}
