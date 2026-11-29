#ifndef VILOCHAN_ENGINE_H
#define VILOCHAN_ENGINE_H

#include "vilochan/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Result view pointing directly into the packed ABI buffer inside the arena. */
typedef struct {
    uint8_t      *packed_buf;
    uint32_t      packed_len;
    VlcAbiHeader *header;
    VlcAbiNode   *nodes;
    VlcAbiEdge   *edges;
    VlcAbiAlert  *alerts;
} VlcEngineResult;

/* Freestanding memory primitives (zero libc dependency for bare-metal wasm32). */
void *vlc_memcpy(void *dst, const void *src, size_t n);
void *vlc_memset(void *dst, int c, size_t n);
int   vlc_memcmp(const void *a, const void *b, size_t n);

/* Contiguous bump arena management: O(1) init, reset, and aligned allocation. */
void  vlc_arena_init(VlcArena *arena, void *backing_buf, size_t capacity);
void  vlc_arena_reset(VlcArena *arena);
void *vlc_arena_alloc(VlcArena *arena, size_t size, size_t align);
void *vlc_arena_calloc(VlcArena *arena, size_t count, size_t elem_size, size_t align);

/* Returns recommended scratch arena byte capacity for a given PCAP buffer size. */
size_t vlc_engine_recommended_arena_bytes(size_t pcap_len);

/*
 * Executes full bounds-checked PCAP ingestion, L2-L7 dissection, topology
 * aggregation, and all four threat detectors using only arena memory.
 * Populates `out` with a contiguous packed ABI buffer matching docs/ABI_SPEC.md.
 */
VlcStatus vlc_engine_analyze(VlcArena *arena,
                             const uint8_t *pcap_data,
                             size_t pcap_len,
                             VlcEngineResult *out);

#ifdef __cplusplus
}
#endif

#endif /* VILOCHAN_ENGINE_H */
