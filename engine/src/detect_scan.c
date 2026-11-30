#include "vilochan/detectors.h"
#include "vilochan/engine.h"

static size_t append_str(char *dst, size_t pos, size_t cap, const char *s) {
    while (pos + 1u < cap && *s != '\0') {
        dst[pos++] = *s++;
    }
    dst[pos] = '\0';
    return pos;
}

static size_t append_u32(char *dst, size_t pos, size_t cap, uint32_t v) {
    char   rev[12];
    size_t n = 0u;
    do {
        rev[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v > 0u && n < sizeof(rev));

    while (n > 0u && pos + 1u < cap) {
        dst[pos++] = rev[--n];
    }
    dst[pos] = '\0';
    return pos;
}

static void format_scan_evidence(char *buf, size_t cap, uint32_t unique_ports, uint32_t probes) {
    size_t pos = 0u;
    buf[0]     = '\0';
    pos        = append_str(buf, pos, cap, "SYN scan: ");
    pos        = append_u32(buf, pos, cap, unique_ports);
    pos        = append_str(buf, pos, cap, " unique dst ports (");
    pos        = append_u32(buf, pos, cap, probes);
    (void)append_str(buf, pos, cap, " probes)");
}

static VlcSeverity scan_severity(uint32_t unique_ports) {
    if (unique_ports >= 200u) {
        return VLC_SEV_CRITICAL;
    }
    if (unique_ports >= 50u) {
        return VLC_SEV_HIGH;
    }
    return VLC_SEV_MEDIUM;
}

/* Open-addressing hash table + 65536-bit port bitset: O(1) amortized lookup & port tracking. */
bool vlc_detect_scan_init(VlcScanDetector *det, VlcArena *arena) {
    if (det == NULL || arena == NULL) {
        return false;
    }
    det->buckets = (int32_t *)vlc_arena_alloc(arena, VLC_SCAN_HASH_CAP * sizeof(int32_t), 4u);
    det->entries = (VlcScanEntry *)vlc_arena_calloc(
        arena, VLC_SCAN_ENTRY_CAP, sizeof(VlcScanEntry), 8u);
    if (det->buckets == NULL || det->entries == NULL) {
        return false;
    }

    for (uint32_t i = 0u; i < VLC_SCAN_HASH_CAP; ++i) {
        det->buckets[i] = -1;
    }
    det->entry_count = 0u;
    det->arena       = arena;
    det->oom         = false;
    return true;
}

static VlcScanEntry *scan_find_or_insert(VlcScanDetector *det,
                                         uint32_t         src_ip,
                                         uint32_t         dst_ip,
                                         uint32_t         pkt_idx) {
    uint64_t key  = ((uint64_t)src_ip << 32) | (uint64_t)dst_ip;
    uint32_t mask = VLC_SCAN_HASH_CAP - 1u;
    uint32_t slot = vlc_hash_u64(key) & mask;

    for (uint32_t probe = 0u; probe < VLC_SCAN_HASH_CAP; ++probe) {
        int32_t idx = det->buckets[slot];
        if (idx < 0) {
            if (det->oom || det->entry_count >= VLC_SCAN_ENTRY_CAP) {
                return NULL;
            }
            uint64_t *bitset = (uint64_t *)vlc_arena_calloc(
                det->arena, VLC_PORT_BITSET_U64, sizeof(uint64_t), 8u);
            if (bitset == NULL) {
                det->oom = true;
                return NULL;
            }
            uint32_t      new_idx = det->entry_count++;
            VlcScanEntry *e       = &det->entries[new_idx];
            e->src_ip             = src_ip;
            e->dst_ip             = dst_ip;
            e->first_pkt_idx      = pkt_idx;
            e->probe_count        = 0u;
            e->unique_ports       = 0u;
            e->alert_idx          = -1;
            e->port_bitset        = bitset;
            det->buckets[slot]    = (int32_t)new_idx;
            return e;
        }
        VlcScanEntry *existing = &det->entries[idx];
        if (existing->src_ip == src_ip && existing->dst_ip == dst_ip) {
            return existing;
        }
        slot = (slot + 1u) & mask;
    }
    return NULL;
}

void vlc_detect_scan_feed(VlcScanDetector *det, const VlcDecodedPacket *pkt, VlcAlertSink *sink) {
    if (det == NULL || pkt == NULL || sink == NULL) {
        return;
    }
    if (!pkt->has_ipv4 || !pkt->has_tcp) {
        return;
    }
    if ((pkt->tcp_flags & (VLC_TCP_SYN | VLC_TCP_ACK)) != VLC_TCP_SYN) {
        return;
    }

    uint32_t      src_u32 = vlc_ipv4_to_u32(pkt->src_ip);
    uint32_t      dst_u32 = vlc_ipv4_to_u32(pkt->dst_ip);
    VlcScanEntry *entry   = scan_find_or_insert(det, src_u32, dst_u32, pkt->packet_index);
    if (entry == NULL) {
        return;
    }

    entry->probe_count += 1u;
    uint32_t word_idx = (uint32_t)pkt->dst_port >> 6;
    uint64_t bit_mask = 1ULL << ((uint32_t)pkt->dst_port & 63u);

    if ((entry->port_bitset[word_idx] & bit_mask) == 0ULL) {
        entry->port_bitset[word_idx] |= bit_mask;
        entry->unique_ports += 1u;
    }

    if (entry->unique_ports < VLC_SCAN_PORT_THRESHOLD) {
        return;
    }

    char evidence[VLC_EVIDENCE_MAX];
    format_scan_evidence(evidence, sizeof(evidence), entry->unique_ports, entry->probe_count);
    VlcSeverity sev = scan_severity(entry->unique_ports);

    if (entry->alert_idx < 0) {
        entry->alert_idx = vlc_alert_emit(sink,
                                          pkt->src_ip,
                                          pkt->dst_ip,
                                          VLC_RULE_SYN_SCAN,
                                          sev,
                                          pkt->src_port,
                                          pkt->dst_port,
                                          VLC_IP_PROTO_TCP,
                                          entry->first_pkt_idx,
                                          entry->unique_ports,
                                          (double)entry->probe_count,
                                          evidence);
    } else if ((uint32_t)entry->alert_idx < sink->count) {
        VlcAbiAlert *a = &sink->alerts[entry->alert_idx];
        a->severity    = (uint8_t)sev;
        a->metric_u32  = entry->unique_ports;
        a->metric_f64  = (double)entry->probe_count;
        vlc_alert_set_evidence(a, evidence);
    }
}
