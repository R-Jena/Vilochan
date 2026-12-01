#include "vilochan/detectors.h"
#include "vilochan/engine.h"

/* Freestanding IEEE-754 sqrt(x) via power-of-4 scaling + Newton-Raphson (zero libm). */
static double freestanding_sqrt(double x) {
    if (x <= 0.0) {
        return 0.0;
    }

    double scale = 1.0;
    while (x >= 4.0) {
        x *= 0.25;
        scale *= 2.0;
    }
    while (x < 0.25) {
        x *= 4.0;
        scale *= 0.5;
    }

    double g = 0.5 * (x + 1.0);
    for (uint32_t i = 0u; i < 8u; ++i) {
        g = 0.5 * (g + x / g);
    }
    return g * scale;
}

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

static void format_beacon_evidence(char    *buf,
                                   size_t   cap,
                                   double   mean_ms,
                                   double   cv,
                                   uint32_t delta_count) {
    uint32_t mean_int   = (mean_ms >= 0.0) ? (uint32_t)(mean_ms + 0.5) : 0u;
    uint32_t cv_milli   = (cv >= 0.0) ? (uint32_t)(cv * 1000.0 + 0.5) : 0u;
    uint32_t cv_whole   = cv_milli / 1000u;
    uint32_t cv_frac    = cv_milli % 1000u;

    size_t pos = 0u;
    buf[0]     = '\0';
    pos        = append_str(buf, pos, cap, "Beacon: mean=");
    pos        = append_u32(buf, pos, cap, mean_int);
    pos        = append_str(buf, pos, cap, "ms cv=");
    pos        = append_u32(buf, pos, cap, cv_whole);
    pos        = append_str(buf, pos, cap, ".");
    if (pos + 1u < cap) {
        buf[pos++] = (char)('0' + (cv_frac / 100u));
        buf[pos]   = '\0';
    }
    if (pos + 1u < cap) {
        buf[pos++] = (char)('0' + ((cv_frac / 10u) % 10u));
        buf[pos]   = '\0';
    }
    if (pos + 1u < cap) {
        buf[pos++] = (char)('0' + (cv_frac % 10u));
        buf[pos]   = '\0';
    }
    pos = append_str(buf, pos, cap, " (n=");
    pos = append_u32(buf, pos, cap, delta_count);
    (void)append_str(buf, pos, cap, ")");
}

static uint32_t beacon_hash(uint32_t src_ip, uint32_t dst_ip, uint16_t dst_port, uint8_t proto) {
    uint32_t h = 2166136261u;
    uint32_t parts[4] = {src_ip, dst_ip, (uint32_t)dst_port, (uint32_t)proto};
    for (uint32_t p = 0u; p < 4u; ++p) {
        uint32_t v = parts[p];
        for (uint32_t b = 0u; b < 4u; ++b) {
            h ^= (v & 0xFFu);
            h *= 16777619u;
            v >>= 8;
        }
    }
    return h;
}

/* Open-addressing flow table + online Welford variance: O(1) time & space per packet. */
bool vlc_detect_beacon_init(VlcBeaconDetector *det, VlcArena *arena) {
    if (det == NULL || arena == NULL) {
        return false;
    }
    det->buckets = (int32_t *)vlc_arena_alloc(arena, VLC_BEACON_HASH_CAP * sizeof(int32_t), 4u);
    det->flows   = (VlcBeaconFlow *)vlc_arena_calloc(
        arena, VLC_BEACON_ENTRY_CAP, sizeof(VlcBeaconFlow), 8u);
    if (det->buckets == NULL || det->flows == NULL) {
        return false;
    }

    for (uint32_t i = 0u; i < VLC_BEACON_HASH_CAP; ++i) {
        det->buckets[i] = -1;
    }
    det->flow_count = 0u;
    return true;
}

static VlcBeaconFlow *beacon_find_or_insert(VlcBeaconDetector *det,
                                            uint32_t           src_ip,
                                            uint32_t           dst_ip,
                                            uint16_t           dst_port,
                                            uint8_t            proto,
                                            uint64_t           ts_us,
                                            uint32_t           pkt_idx) {
    uint32_t mask = VLC_BEACON_HASH_CAP - 1u;
    uint32_t slot = beacon_hash(src_ip, dst_ip, dst_port, proto) & mask;

    for (uint32_t probe = 0u; probe < VLC_BEACON_HASH_CAP; ++probe) {
        int32_t idx = det->buckets[slot];
        if (idx < 0) {
            if (det->flow_count >= VLC_BEACON_ENTRY_CAP) {
                return NULL;
            }
            uint32_t       new_idx = det->flow_count++;
            VlcBeaconFlow *f       = &det->flows[new_idx];
            f->src_ip              = src_ip;
            f->dst_ip              = dst_ip;
            f->dst_port            = dst_port;
            f->proto               = proto;
            f->reserved            = 0u;
            f->last_ts_us          = ts_us;
            f->first_pkt_idx       = pkt_idx;
            f->delta_count         = 0u;
            f->mean_ms             = 0.0;
            f->m2_ms2              = 0.0;
            det->buckets[slot]     = (int32_t)new_idx;
            return f;
        }
        VlcBeaconFlow *f = &det->flows[idx];
        if (f->src_ip == src_ip && f->dst_ip == dst_ip &&
            f->dst_port == dst_port && f->proto == proto) {
            return f;
        }
        slot = (slot + 1u) & mask;
    }
    return NULL;
}

void vlc_detect_beacon_feed(VlcBeaconDetector *det, const VlcDecodedPacket *pkt) {
    if (det == NULL || det->buckets == NULL || det->flows == NULL || pkt == NULL) {
        return;
    }
    if (!pkt->has_ipv4 || (!pkt->has_tcp && !pkt->has_udp)) {
        return;
    }

    if (pkt->has_tcp) {
        bool is_syn_only = ((pkt->tcp_flags & (VLC_TCP_SYN | VLC_TCP_ACK)) == VLC_TCP_SYN);
        if (!is_syn_only && pkt->l7_len == 0u) {
            return;
        }
    }

    uint32_t       src_u32 = vlc_ipv4_to_u32(pkt->src_ip);
    uint32_t       dst_u32 = vlc_ipv4_to_u32(pkt->dst_ip);
    VlcBeaconFlow *flow    = beacon_find_or_insert(
        det, src_u32, dst_u32, pkt->dst_port, pkt->ip_proto, pkt->ts_us, pkt->packet_index);
    if (flow == NULL) {
        return;
    }

    if (pkt->ts_us <= flow->last_ts_us) {
        return;
    }

    uint64_t dt_us = pkt->ts_us - flow->last_ts_us;
    if (dt_us < VLC_BEACON_MIN_GAP_US) {
        /* Ignore sub-100ms multi-packet handshake/payload bursts within one callback. */
        return;
    }

    flow->last_ts_us = pkt->ts_us;
    flow->delta_count += 1u;

    double dt_ms = (double)dt_us / 1000.0;
    double delta = dt_ms - flow->mean_ms;
    flow->mean_ms += delta / (double)flow->delta_count;
    double delta2 = dt_ms - flow->mean_ms;
    flow->m2_ms2 += delta * delta2;
}

void vlc_detect_beacon_finalize(VlcBeaconDetector *det, VlcAlertSink *sink) {
    if (det == NULL || det->flows == NULL || sink == NULL) {
        return;
    }

    for (uint32_t i = 0u; i < det->flow_count; ++i) {
        const VlcBeaconFlow *f = &det->flows[i];
        if (f->delta_count < VLC_BEACON_MIN_DELTAS || f->mean_ms < VLC_BEACON_MIN_MEAN_MS) {
            continue;
        }

        double variance = f->m2_ms2 / (double)(f->delta_count - 1u);
        double stddev   = freestanding_sqrt(variance);
        double cv       = stddev / f->mean_ms;
        if (cv > VLC_BEACON_MAX_CV) {
            continue;
        }

        VlcSeverity sev = VLC_SEV_MEDIUM;
        if (cv <= 0.03 && f->delta_count >= 8u) {
            sev = VLC_SEV_CRITICAL;
        } else if (cv <= 0.08) {
            sev = VLC_SEV_HIGH;
        }

        uint8_t src_ip[4];
        uint8_t dst_ip[4];
        vlc_u32_to_ipv4(f->src_ip, src_ip);
        vlc_u32_to_ipv4(f->dst_ip, dst_ip);

        char evidence[VLC_EVIDENCE_MAX];
        format_beacon_evidence(evidence, sizeof(evidence), f->mean_ms, cv, f->delta_count);

        (void)vlc_alert_emit(sink,
                             src_ip,
                             dst_ip,
                             VLC_RULE_C2_BEACON,
                             sev,
                             0u,
                             f->dst_port,
                             f->proto,
                             f->first_pkt_idx,
                             f->delta_count,
                             f->mean_ms,
                             evidence);
    }
}
