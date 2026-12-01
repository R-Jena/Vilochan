#include "vilochan/engine.h"

#define VLC_WASM_PAGE_SIZE 65536u
#define VLC_WASM_MAX_PAGES 2048u /* 128 MiB hard linear-memory ceiling */

#if defined(__wasm32__)
extern unsigned char __heap_base;
#define VLC_WASM_NO_BUILTIN __attribute__((no_builtin("memcpy", "memset", "memcmp")))
#else
static uint8_t vlc_host_stub_mem[4u * 1024u * 1024u];
#define VLC_WASM_NO_BUILTIN
#endif

static size_t g_bump_ptr = 0u;

static size_t wasm_heap_start(void) {
#if defined(__wasm32__)
    size_t base = (size_t)(uintptr_t)&__heap_base;
#else
    size_t base = (size_t)(uintptr_t)vlc_host_stub_mem;
#endif
    return (base + 15u) & ~(size_t)15u;
}

static size_t wasm_memory_limit_bytes(void) {
#if defined(__wasm32__)
    return (size_t)__builtin_wasm_memory_size(0) * VLC_WASM_PAGE_SIZE;
#else
    return (size_t)(uintptr_t)vlc_host_stub_mem + sizeof(vlc_host_stub_mem);
#endif
}

static bool wasm_ensure_end(size_t target_end) {
    size_t cur_end = wasm_memory_limit_bytes();
    if (target_end <= cur_end) {
        return true;
    }

#if defined(__wasm32__)
    size_t deficit = target_end - cur_end;
    size_t add_pages = (deficit + VLC_WASM_PAGE_SIZE - 1u) / VLC_WASM_PAGE_SIZE;
    size_t cur_pages = (size_t)__builtin_wasm_memory_size(0);
    if (add_pages > VLC_WASM_MAX_PAGES || cur_pages > VLC_WASM_MAX_PAGES - add_pages) {
        return false;
    }
    int32_t prev = __builtin_wasm_memory_grow(0, (int32_t)add_pages);
    return prev >= 0;
#else
    return false;
#endif
}

/* O(1) linear-memory bump reset back to 16-byte-aligned __heap_base. */
void vlc_wasm_bump_reset(void) {
    g_bump_ptr = wasm_heap_start();
}

/* O(1) aligned linear-memory bump allocation with bounded page growth; 0 on OOM. */
uint32_t vlc_wasm_bump_alloc(uint32_t size) {
    if (size == 0u) {
        return 0u;
    }
    if (g_bump_ptr == 0u) {
        g_bump_ptr = wasm_heap_start();
    }

    size_t aligned = (g_bump_ptr + 7u) & ~(size_t)7u;
    if ((size_t)size > SIZE_MAX - aligned) {
        return 0u;
    }
    size_t next_end = aligned + (size_t)size;
    if (!wasm_ensure_end(next_end)) {
        return 0u;
    }

    g_bump_ptr = next_end;
    return (uint32_t)aligned;
}

/* Provisions contiguous scratch arena from current bump cursor for vlc_engine_analyze. */
bool vlc_wasm_build_scratch_arena(VlcArena *arena, size_t min_bytes) {
    if (arena == NULL) {
        return false;
    }
    if (g_bump_ptr == 0u) {
        g_bump_ptr = wasm_heap_start();
    }

    size_t aligned = (g_bump_ptr + 7u) & ~(size_t)7u;
    if (min_bytes > SIZE_MAX - aligned) {
        return false;
    }
    if (!wasm_ensure_end(aligned + min_bytes)) {
        return false;
    }

    size_t avail = wasm_memory_limit_bytes() - aligned;
    vlc_arena_init(arena, (void *)(uintptr_t)aligned, avail);
    return true;
}

#if defined(__wasm32__)
/* Freestanding libc memory primitives required by clang -O3 -nostdlib. */
VLC_WASM_NO_BUILTIN void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t       *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0u; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

VLC_WASM_NO_BUILTIN void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t  v = (uint8_t)c;
    for (size_t i = 0u; i < n; ++i) {
        d[i] = v;
    }
    return dst;
}

VLC_WASM_NO_BUILTIN int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0u; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}
#endif
