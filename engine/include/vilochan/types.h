#ifndef VILOCHAN_TYPES_H
#define VILOCHAN_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Binary ABI constants (must match docs/ABI_SPEC.md). */
#define VLC_ABI_MAGIC   0x434C4956u /* "VILC" in little-endian */
#define VLC_ABI_VERSION 1u

#define VLC_MAX_NODES   1024u
#define VLC_MAX_EDGES   4096u
#define VLC_MAX_ALERTS  512u
#define VLC_EVIDENCE_MAX 64u

/* Header flags bitmask (VlcAbiHeader.flags). */
#define VLC_FLAG_BIG_ENDIAN    (1u << 0)
#define VLC_FLAG_NANOSECOND    (1u << 1)
#define VLC_FLAG_TRUNCATED_EOF (1u << 2)

/* Protocol bitmask (VlcAbiEdge.proto_mask). */
#define VLC_PROTO_TCP       (1u << 0)
#define VLC_PROTO_UDP       (1u << 1)
#define VLC_PROTO_DNS       (1u << 2)
#define VLC_PROTO_ARP       (1u << 3)
#define VLC_PROTO_CLEARTEXT (1u << 4)

typedef enum {
    VLC_OK                   = 0,
    VLC_OK_PARTIAL           = 1,
    VLC_ERR_NULL             = -1,
    VLC_ERR_TOO_SMALL        = -2,
    VLC_ERR_BAD_MAGIC        = -3,
    VLC_ERR_UNSUPPORTED_LINK = -4,
    VLC_ERR_OOM              = -5,
    VLC_ERR_CORRUPT_HEADER   = -6
} VlcStatus;

typedef enum {
    VLC_RULE_SYN_SCAN        = 1,
    VLC_RULE_DNS_TUNNEL      = 2,
    VLC_RULE_CLEARTEXT_CREDS = 3,
    VLC_RULE_C2_BEACON       = 4
} VlcRuleId;

typedef enum {
    VLC_SEV_NONE     = 0,
    VLC_SEV_LOW      = 1,
    VLC_SEV_MEDIUM   = 2,
    VLC_SEV_HIGH     = 3,
    VLC_SEV_CRITICAL = 4
} VlcSeverity;

typedef enum {
    VLC_CRED_HTTP_BASIC  = 1,
    VLC_CRED_HTTP_COOKIE = 2,
    VLC_CRED_FTP         = 3
} VlcCredSubtype;

/* Flat packed binary ABI header (80 bytes, naturally aligned). */
typedef struct {
    uint32_t magic;
    uint16_t abi_version;
    uint16_t flags;
    int32_t  status_code;
    uint32_t total_bytes;
    uint32_t packet_count;
    uint32_t malformed_count;
    uint32_t ipv4_count;
    uint32_t arp_count;
    uint32_t tcp_count;
    uint32_t udp_count;
    uint32_t dns_count;
    uint32_t node_count;
    uint32_t edge_count;
    uint32_t alert_count;
    uint32_t nodes_offset;
    uint32_t edges_offset;
    uint32_t alerts_offset;
    uint32_t total_result_bytes;
    uint64_t capture_span_us;
} VlcAbiHeader;

/* Flat packed topology host node (24 bytes). */
typedef struct {
    uint8_t  ip[4];
    uint32_t packets_sent;
    uint32_t packets_recv;
    uint32_t bytes_sent;
    uint32_t bytes_recv;
    uint16_t threat_mask;
    uint8_t  max_severity;
    uint8_t  reserved;
} VlcAbiNode;

/* Flat packed directed host edge (24 bytes). */
typedef struct {
    uint8_t  src_ip[4];
    uint8_t  dst_ip[4];
    uint32_t packet_count;
    uint32_t byte_count;
    uint16_t proto_mask;
    uint16_t primary_dst_port;
    uint16_t threat_mask;
    uint16_t reserved;
} VlcAbiEdge;

/* Flat packed forensic threat alert (96 bytes). */
typedef struct {
    uint8_t  src_ip[4];
    uint8_t  dst_ip[4];
    uint8_t  rule_id;
    uint8_t  severity;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint8_t  evidence_len;
    uint32_t packet_index;
    uint32_t metric_u32;
    double   metric_f64;
    char     evidence[VLC_EVIDENCE_MAX];
} VlcAbiAlert;

/* Compile-time verification against docs/ABI_SPEC.md byte offsets and sizes. */
_Static_assert(sizeof(VlcAbiHeader) == 80, "VlcAbiHeader must be 80 bytes");
_Static_assert(offsetof(VlcAbiHeader, status_code) == 0x08, "status_code offset mismatch");
_Static_assert(offsetof(VlcAbiHeader, nodes_offset) == 0x38, "nodes_offset mismatch");
_Static_assert(offsetof(VlcAbiHeader, capture_span_us) == 0x48, "capture_span_us offset mismatch");

_Static_assert(sizeof(VlcAbiNode) == 24, "VlcAbiNode must be 24 bytes");
_Static_assert(offsetof(VlcAbiNode, threat_mask) == 0x14, "VlcAbiNode.threat_mask mismatch");

_Static_assert(sizeof(VlcAbiEdge) == 24, "VlcAbiEdge must be 24 bytes");
_Static_assert(offsetof(VlcAbiEdge, proto_mask) == 0x10, "VlcAbiEdge.proto_mask mismatch");

_Static_assert(sizeof(VlcAbiAlert) == 96, "VlcAbiAlert must be 96 bytes");
_Static_assert(offsetof(VlcAbiAlert, metric_f64) == 0x18, "VlcAbiAlert.metric_f64 mismatch");
_Static_assert(offsetof(VlcAbiAlert, evidence) == 0x20, "VlcAbiAlert.evidence mismatch");

/* Linear bump-allocator arena: O(1) alloc/reset, zero fragmentation. */
typedef struct {
    uint8_t *base;
    size_t   capacity;
    size_t   offset;
} VlcArena;

static inline uint16_t vlc_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint16_t vlc_read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t vlc_read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint32_t vlc_read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint32_t vlc_ipv4_to_u32(const uint8_t ip[4]) {
    return vlc_read_u32_be(ip);
}

static inline void vlc_u32_to_ipv4(uint32_t ip_host, uint8_t out[4]) {
    out[0] = (uint8_t)((ip_host >> 24) & 0xFFu);
    out[1] = (uint8_t)((ip_host >> 16) & 0xFFu);
    out[2] = (uint8_t)((ip_host >> 8) & 0xFFu);
    out[3] = (uint8_t)(ip_host & 0xFFu);
}

/* FNV-1a 32-bit hash for open-addressing hash tables across engine/. */
static inline uint32_t vlc_hash_u32(uint32_t v) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 4; ++i) {
        h ^= (v & 0xFFu);
        h *= 16777619u;
        v >>= 8;
    }
    return h;
}

static inline uint32_t vlc_hash_u64(uint64_t v) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 8; ++i) {
        h ^= (uint32_t)(v & 0xFFu);
        h *= 16777619u;
        v >>= 8;
    }
    return h;
}

#ifdef __cplusplus
}
#endif

#endif /* VILOCHAN_TYPES_H */
