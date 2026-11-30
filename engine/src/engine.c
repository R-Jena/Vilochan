#include "vilochan/detectors.h"
#include "vilochan/engine.h"

#define VLC_NODE_HASH_CAP 2048u /* power of 2 for <= 1024 nodes (load <= 0.5) */
#define VLC_EDGE_HASH_CAP 8192u /* power of 2 for <= 4096 edges (load <= 0.5) */

void *vlc_memcpy(void *dst, const void *src, size_t n) {
    uint8_t       *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == NULL || s == NULL || n == 0u) {
        return dst;
    }
    for (size_t i = 0u; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

void *vlc_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    if (d == NULL || n == 0u) {
        return dst;
    }
    uint8_t v = (uint8_t)c;
    for (size_t i = 0u; i < n; ++i) {
        d[i] = v;
    }
    return dst;
}

int vlc_memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0u; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

void vlc_arena_init(VlcArena *arena, void *backing_buf, size_t capacity) {
    if (arena == NULL) {
        return;
    }
    arena->base     = (uint8_t *)backing_buf;
    arena->capacity = (backing_buf != NULL) ? capacity : 0u;
    arena->offset   = 0u;
}

void vlc_arena_reset(VlcArena *arena) {
    if (arena != NULL) {
        arena->offset = 0u;
    }
}

/* Aligned O(1) bump allocator with overflow-safe bounds checks. */
void *vlc_arena_alloc(VlcArena *arena, size_t size, size_t align) {
    if (arena == NULL || arena->base == NULL || size == 0u) {
        return NULL;
    }
    if (align == 0u || (align & (align - 1u)) != 0u) {
        align = 8u;
    }

    size_t mask = align - 1u;
    if (arena->offset > SIZE_MAX - mask) {
        return NULL;
    }
    size_t aligned = (arena->offset + mask) & ~mask;
    if (aligned > arena->capacity || size > arena->capacity - aligned) {
        return NULL;
    }

    void *ptr = arena->base + aligned;
    arena->offset = aligned + size;
    return ptr;
}

void *vlc_arena_calloc(VlcArena *arena, size_t count, size_t elem_size, size_t align) {
    if (count == 0u || elem_size == 0u || count > SIZE_MAX / elem_size) {
        return NULL;
    }
    size_t total = count * elem_size;
    void  *ptr   = vlc_arena_alloc(arena, total, align);
    if (ptr != NULL) {
        vlc_memset(ptr, 0, total);
    }
    return ptr;
}

size_t vlc_engine_recommended_arena_bytes(size_t pcap_len) {
    /* 6 MiB covers full node/edge/alert tables + 512 SYN bitsets + detector state. */
    size_t base_scratch = 6u * 1024u * 1024u;
    if (pcap_len > SIZE_MAX - base_scratch) {
        return SIZE_MAX;
    }
    return base_scratch + pcap_len;
}

void vlc_alert_set_evidence(VlcAbiAlert *alert, const char *evidence) {
    if (alert == NULL) {
        return;
    }
    vlc_memset(alert->evidence, 0, VLC_EVIDENCE_MAX);
    if (evidence == NULL) {
        alert->evidence_len = 0u;
        return;
    }
    size_t n = 0u;
    while (n < (VLC_EVIDENCE_MAX - 1u) && evidence[n] != '\0') {
        uint8_t ch = (uint8_t)evidence[n];
        alert->evidence[n] = (ch >= 0x20u && ch <= 0x7Eu) ? (char)ch : '.';
        n += 1u;
    }
    alert->evidence[n]  = '\0';
    alert->evidence_len = (uint8_t)n;
}

int32_t vlc_alert_emit(VlcAlertSink  *sink,
                       const uint8_t  src_ip[4],
                       const uint8_t  dst_ip[4],
                       VlcRuleId      rule_id,
                       VlcSeverity    severity,
                       uint16_t       src_port,
                       uint16_t       dst_port,
                       uint8_t        proto,
                       uint32_t       packet_index,
                       uint32_t       metric_u32,
                       double         metric_f64,
                       const char    *evidence) {
    if (sink == NULL || sink->alerts == NULL || sink->count >= sink->capacity) {
        return -1;
    }

    uint32_t     idx = sink->count++;
    VlcAbiAlert *a   = &sink->alerts[idx];
    vlc_memset(a, 0, sizeof(*a));

    if (src_ip != NULL) {
        vlc_memcpy(a->src_ip, src_ip, 4u);
    }
    if (dst_ip != NULL) {
        vlc_memcpy(a->dst_ip, dst_ip, 4u);
    }
    a->rule_id      = (uint8_t)rule_id;
    a->severity     = (uint8_t)severity;
    a->src_port     = src_port;
    a->dst_port     = dst_port;
    a->proto        = proto;
    a->packet_index = packet_index;
    a->metric_u32   = metric_u32;
    a->metric_f64   = metric_f64;
    vlc_alert_set_evidence(a, evidence);
    return (int32_t)idx;
}

/* Open-addressing hash tables (FNV-1a + linear probing): O(1) amortized node/edge updates. */
typedef struct {
    int32_t    *node_buckets;
    VlcAbiNode *nodes;
    uint32_t    node_count;

    int32_t    *edge_buckets;
    VlcAbiEdge *edges;
    uint32_t    edge_count;
} VlcTopoTable;

static bool topo_init(VlcTopoTable *t, VlcArena *arena) {
    t->node_buckets = (int32_t *)vlc_arena_alloc(arena, VLC_NODE_HASH_CAP * sizeof(int32_t), 4u);
    t->nodes        = (VlcAbiNode *)vlc_arena_calloc(arena, VLC_MAX_NODES, sizeof(VlcAbiNode), 8u);
    t->edge_buckets = (int32_t *)vlc_arena_alloc(arena, VLC_EDGE_HASH_CAP * sizeof(int32_t), 4u);
    t->edges        = (VlcAbiEdge *)vlc_arena_calloc(arena, VLC_MAX_EDGES, sizeof(VlcAbiEdge), 8u);

    if (t->node_buckets == NULL || t->nodes == NULL ||
        t->edge_buckets == NULL || t->edges == NULL) {
        return false;
    }

    for (uint32_t i = 0u; i < VLC_NODE_HASH_CAP; ++i) {
        t->node_buckets[i] = -1;
    }
    for (uint32_t i = 0u; i < VLC_EDGE_HASH_CAP; ++i) {
        t->edge_buckets[i] = -1;
    }
    t->node_count = 0u;
    t->edge_count = 0u;
    return true;
}

static VlcAbiNode *topo_find_node(VlcTopoTable *t, const uint8_t ip[4], bool create) {
    uint32_t key  = vlc_ipv4_to_u32(ip);
    uint32_t mask = VLC_NODE_HASH_CAP - 1u;
    uint32_t slot = vlc_hash_u32(key) & mask;

    for (uint32_t probe = 0u; probe < VLC_NODE_HASH_CAP; ++probe) {
        int32_t idx = t->node_buckets[slot];
        if (idx < 0) {
            if (!create || t->node_count >= VLC_MAX_NODES) {
                return NULL;
            }
            uint32_t    new_idx = t->node_count++;
            VlcAbiNode *node    = &t->nodes[new_idx];
            vlc_memcpy(node->ip, ip, 4u);
            t->node_buckets[slot] = (int32_t)new_idx;
            return node;
        }
        if (vlc_memcmp(t->nodes[idx].ip, ip, 4u) == 0) {
            return &t->nodes[idx];
        }
        slot = (slot + 1u) & mask;
    }
    return NULL;
}

static VlcAbiEdge *topo_find_edge(VlcTopoTable  *t,
                                  const uint8_t  src[4],
                                  const uint8_t  dst[4],
                                  bool           create) {
    uint64_t key  = ((uint64_t)vlc_ipv4_to_u32(src) << 32) | (uint64_t)vlc_ipv4_to_u32(dst);
    uint32_t mask = VLC_EDGE_HASH_CAP - 1u;
    uint32_t slot = vlc_hash_u64(key) & mask;

    for (uint32_t probe = 0u; probe < VLC_EDGE_HASH_CAP; ++probe) {
        int32_t idx = t->edge_buckets[slot];
        if (idx < 0) {
            if (!create || t->edge_count >= VLC_MAX_EDGES) {
                return NULL;
            }
            uint32_t    new_idx = t->edge_count++;
            VlcAbiEdge *edge    = &t->edges[new_idx];
            vlc_memcpy(edge->src_ip, src, 4u);
            vlc_memcpy(edge->dst_ip, dst, 4u);
            t->edge_buckets[slot] = (int32_t)new_idx;
            return edge;
        }
        VlcAbiEdge *e = &t->edges[idx];
        if (vlc_memcmp(e->src_ip, src, 4u) == 0 && vlc_memcmp(e->dst_ip, dst, 4u) == 0) {
            return e;
        }
        slot = (slot + 1u) & mask;
    }
    return NULL;
}

static uint16_t packet_proto_mask(const VlcDecodedPacket *pkt) {
    uint16_t m = 0u;
    if (pkt->has_tcp) {
        m |= VLC_PROTO_TCP;
    }
    if (pkt->has_udp) {
        m |= VLC_PROTO_UDP;
    }
    if (pkt->has_dns) {
        m |= VLC_PROTO_DNS;
    }
    if (pkt->has_arp) {
        m |= VLC_PROTO_ARP;
    }
    return m;
}

static void topo_record_packet(VlcTopoTable *t, const VlcDecodedPacket *pkt, uint32_t bytes) {
    if (!pkt->has_ipv4 && !pkt->has_arp) {
        return;
    }

    VlcAbiNode *src = topo_find_node(t, pkt->src_ip, true);
    if (src != NULL) {
        src->packets_sent += 1u;
        src->bytes_sent += bytes;
    }

    VlcAbiNode *dst = topo_find_node(t, pkt->dst_ip, true);
    if (dst != NULL) {
        dst->packets_recv += 1u;
        dst->bytes_recv += bytes;
    }

    VlcAbiEdge *edge = topo_find_edge(t, pkt->src_ip, pkt->dst_ip, true);
    if (edge != NULL) {
        edge->packet_count += 1u;
        edge->byte_count += bytes;
        edge->proto_mask |= packet_proto_mask(pkt);
        if (edge->primary_dst_port == 0u && (pkt->has_tcp || pkt->has_udp)) {
            edge->primary_dst_port = pkt->dst_port;
        }
    }
}

static void topo_annotate_alerts(VlcTopoTable *t, const VlcAlertSink *sink) {
    for (uint32_t i = 0u; i < sink->count; ++i) {
        const VlcAbiAlert *a    = &sink->alerts[i];
        uint16_t           bit  = (a->rule_id >= 1u && a->rule_id <= 15u)
                                      ? (uint16_t)(1u << (a->rule_id - 1u))
                                      : 0u;
        VlcAbiNode        *src  = topo_find_node(t, a->src_ip, false);
        VlcAbiNode        *dst  = topo_find_node(t, a->dst_ip, false);
        VlcAbiEdge        *edge = topo_find_edge(t, a->src_ip, a->dst_ip, false);

        if (src != NULL) {
            src->threat_mask |= bit;
            if (a->severity > src->max_severity) {
                src->max_severity = a->severity;
            }
        }
        if (dst != NULL) {
            dst->threat_mask |= bit;
            if (a->severity > dst->max_severity) {
                dst->max_severity = a->severity;
            }
        }
        if (edge != NULL) {
            edge->threat_mask |= bit;
            if (a->rule_id == VLC_RULE_CLEARTEXT_CREDS) {
                edge->proto_mask |= VLC_PROTO_CLEARTEXT;
            }
        }
    }
}

VlcStatus vlc_engine_analyze(VlcArena       *arena,
                             const uint8_t  *pcap_data,
                             size_t          pcap_len,
                             VlcEngineResult *out) {
    if (arena == NULL || out == NULL || pcap_data == NULL || pcap_len == 0u) {
        return VLC_ERR_NULL;
    }
    vlc_memset(out, 0, sizeof(*out));

    VlcPcapReader reader;
    VlcStatus     open_status = vlc_pcap_open(&reader, pcap_data, pcap_len);
    if (open_status != VLC_OK) {
        return open_status;
    }

    VlcTopoTable topo;
    if (!topo_init(&topo, arena)) {
        return VLC_ERR_OOM;
    }

    VlcAlertSink sink;
    sink.alerts   = (VlcAbiAlert *)vlc_arena_calloc(arena, VLC_MAX_ALERTS, sizeof(VlcAbiAlert), 8u);
    sink.count    = 0u;
    sink.capacity = VLC_MAX_ALERTS;
    if (sink.alerts == NULL) {
        return VLC_ERR_OOM;
    }

    VlcScanDetector   scan_det;
    VlcDnsDetector    dns_det;
    VlcCredDetector   cred_det;
    VlcBeaconDetector beacon_det;

    if (!vlc_detect_scan_init(&scan_det, arena) ||
        !vlc_detect_dns_init(&dns_det, arena) ||
        !vlc_detect_creds_init(&cred_det, arena) ||
        !vlc_detect_beacon_init(&beacon_det, arena)) {
        return VLC_ERR_OOM;
    }

    VlcAbiHeader hdr;
    vlc_memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = VLC_ABI_MAGIC;
    hdr.abi_version = VLC_ABI_VERSION;
    hdr.total_bytes = (pcap_len <= UINT32_MAX) ? (uint32_t)pcap_len : UINT32_MAX;
    if (reader.big_endian) {
        hdr.flags |= VLC_FLAG_BIG_ENDIAN;
    }
    if (reader.nanosecond) {
        hdr.flags |= VLC_FLAG_NANOSECOND;
    }

    uint64_t       first_ts_us = 0u;
    uint64_t       last_ts_us  = 0u;
    bool           have_ts     = false;
    VlcPcapPacket  raw_pkt;
    VlcStatus      step_status = VLC_OK;

    while (vlc_pcap_next(&reader, &raw_pkt, &step_status) == 1) {
        hdr.packet_count += 1u;

        if (!have_ts) {
            first_ts_us = raw_pkt.ts_us;
            last_ts_us  = raw_pkt.ts_us;
            have_ts     = true;
        } else {
            if (raw_pkt.ts_us < first_ts_us) {
                first_ts_us = raw_pkt.ts_us;
            }
            if (raw_pkt.ts_us > last_ts_us) {
                last_ts_us = raw_pkt.ts_us;
            }
        }

        VlcDecodedPacket dec;
        vlc_decode_packet(&raw_pkt, &dec);

        if (dec.malformed) {
            hdr.malformed_count += 1u;
        }
        if (dec.has_ipv4) {
            hdr.ipv4_count += 1u;
        }
        if (dec.has_arp) {
            hdr.arp_count += 1u;
        }
        if (dec.has_tcp) {
            hdr.tcp_count += 1u;
        }
        if (dec.has_udp) {
            hdr.udp_count += 1u;
        }
        if (dec.has_dns) {
            hdr.dns_count += 1u;
        }

        topo_record_packet(&topo, &dec, raw_pkt.incl_len);

        if (dec.has_ipv4) {
            vlc_detect_scan_feed(&scan_det, &dec, &sink);
            vlc_detect_dns_feed(&dns_det, &dec, &sink);
            vlc_detect_creds_feed(&cred_det, &dec, &sink);
            vlc_detect_beacon_feed(&beacon_det, &dec);
        }
    }

    vlc_detect_beacon_finalize(&beacon_det, &sink);
    topo_annotate_alerts(&topo, &sink);

    if (step_status == VLC_OK_PARTIAL) {
        hdr.flags |= VLC_FLAG_TRUNCATED_EOF;
    }

    hdr.status_code     = (int32_t)step_status;
    hdr.node_count      = topo.node_count;
    hdr.edge_count      = topo.edge_count;
    hdr.alert_count     = sink.count;
    hdr.capture_span_us = have_ts ? (last_ts_us - first_ts_us) : 0u;

    /* Pack contiguous ABI result buffer matching docs/ABI_SPEC.md. */
    size_t hdr_bytes    = sizeof(VlcAbiHeader);
    size_t nodes_bytes  = (size_t)hdr.node_count * sizeof(VlcAbiNode);
    size_t edges_bytes  = (size_t)hdr.edge_count * sizeof(VlcAbiEdge);
    size_t alerts_bytes = (size_t)hdr.alert_count * sizeof(VlcAbiAlert);

    hdr.nodes_offset       = (uint32_t)hdr_bytes;
    hdr.edges_offset       = (uint32_t)(hdr_bytes + nodes_bytes);
    hdr.alerts_offset      = (uint32_t)(hdr_bytes + nodes_bytes + edges_bytes);
    hdr.total_result_bytes = (uint32_t)(hdr_bytes + nodes_bytes + edges_bytes + alerts_bytes);

    uint8_t *packed = (uint8_t *)vlc_arena_alloc(arena, hdr.total_result_bytes, 8u);
    if (packed == NULL) {
        return VLC_ERR_OOM;
    }

    vlc_memcpy(packed, &hdr, hdr_bytes);
    if (nodes_bytes > 0u) {
        vlc_memcpy(packed + hdr.nodes_offset, topo.nodes, nodes_bytes);
    }
    if (edges_bytes > 0u) {
        vlc_memcpy(packed + hdr.edges_offset, topo.edges, edges_bytes);
    }
    if (alerts_bytes > 0u) {
        vlc_memcpy(packed + hdr.alerts_offset, sink.alerts, alerts_bytes);
    }

    out->packed_buf = packed;
    out->packed_len = hdr.total_result_bytes;
    out->header     = (VlcAbiHeader *)packed;
    out->nodes      = (VlcAbiNode *)(packed + hdr.nodes_offset);
    out->edges      = (VlcAbiEdge *)(packed + hdr.edges_offset);
    out->alerts     = (VlcAbiAlert *)(packed + hdr.alerts_offset);

    return step_status;
}
