#include "vilochan/detectors.h"
#include "vilochan/engine.h"

#define VLC_INV_LN2 1.44269504088896340736

/* Freestanding log2(x) for x > 0 via range reduction + atanh series (zero libm). */
static double freestanding_log2(double x) {
    if (x <= 0.0) {
        return 0.0;
    }

    int32_t exp2 = 0;
    while (x >= 2.0) {
        x *= 0.5;
        exp2 += 1;
    }
    while (x < 1.0) {
        x *= 2.0;
        exp2 -= 1;
    }

    double y  = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double sum = y;
    double term = y;
    for (uint32_t k = 3u; k <= 13u; k += 2u) {
        term *= y2;
        sum += term / (double)k;
    }

    return (double)exp2 + (2.0 * sum * VLC_INV_LN2);
}

/* Byte-histogram Shannon entropy H(X): O(L + 256) time, O(1) stack space. */
double vlc_shannon_entropy(const uint8_t *data, size_t len) {
    if (data == NULL || len <= 1u) {
        return 0.0;
    }

    uint32_t counts[256];
    for (uint32_t i = 0u; i < 256u; ++i) {
        counts[i] = 0u;
    }
    for (size_t i = 0u; i < len; ++i) {
        counts[data[i]] += 1u;
    }

    double inv_len = 1.0 / (double)len;
    double entropy = 0.0;
    for (uint32_t i = 0u; i < 256u; ++i) {
        if (counts[i] > 0u) {
            double p = (double)counts[i] * inv_len;
            entropy -= p * freestanding_log2(p);
        }
    }
    return (entropy < 0.0) ? 0.0 : entropy;
}

static uint64_t dns_dedup_key(uint32_t src_ip, const char *qname, uint16_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (uint32_t i = 0u; i < 4u; ++i) {
        h ^= (uint64_t)((src_ip >> (i * 8u)) & 0xFFu);
        h *= 1099511628211ULL;
    }
    for (uint16_t i = 0u; i < len; ++i) {
        uint8_t ch = (uint8_t)qname[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = (uint8_t)(ch + ('a' - 'A'));
        }
        h ^= (uint64_t)ch;
        h *= 1099511628211ULL;
    }
    return h;
}

/* Open-addressing dedup table keyed by (src_ip, qname) hash: O(1) lookup/insert. */
bool vlc_detect_dns_init(VlcDnsDetector *det, VlcArena *arena) {
    if (det == NULL || arena == NULL) {
        return false;
    }
    det->seen = (VlcDnsSeenSlot *)vlc_arena_calloc(
        arena, VLC_DNS_DEDUP_CAP, sizeof(VlcDnsSeenSlot), 8u);
    return det->seen != NULL;
}

static bool dns_seen_insert(VlcDnsDetector *det, uint64_t key, int32_t alert_idx) {
    uint32_t mask = VLC_DNS_DEDUP_CAP - 1u;
    uint32_t slot = (uint32_t)(key ^ (key >> 32)) & mask;

    for (uint32_t probe = 0u; probe < VLC_DNS_DEDUP_CAP; ++probe) {
        VlcDnsSeenSlot *s = &det->seen[slot];
        if (!s->used) {
            s->used      = true;
            s->key       = key;
            s->alert_idx = alert_idx;
            return true;
        }
        if (s->key == key) {
            return false;
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

static bool dns_seen_contains(const VlcDnsDetector *det, uint64_t key) {
    uint32_t mask = VLC_DNS_DEDUP_CAP - 1u;
    uint32_t slot = (uint32_t)(key ^ (key >> 32)) & mask;

    for (uint32_t probe = 0u; probe < VLC_DNS_DEDUP_CAP; ++probe) {
        const VlcDnsSeenSlot *s = &det->seen[slot];
        if (!s->used) {
            return false;
        }
        if (s->key == key) {
            return true;
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

void vlc_detect_dns_feed(VlcDnsDetector *det, const VlcDecodedPacket *pkt, VlcAlertSink *sink) {
    if (det == NULL || det->seen == NULL || pkt == NULL || sink == NULL) {
        return;
    }
    if (!pkt->has_ipv4 || !pkt->has_dns || pkt->dns_qname_len == 0u) {
        return;
    }

    const char *qname = pkt->dns_qname;
    size_t      qlen  = (size_t)pkt->dns_qname_len;

    /* Locate longest single label in O(L). */
    const char *best_lbl     = qname;
    size_t      best_lbl_len = 0u;
    size_t      start        = 0u;
    for (size_t i = 0u; i <= qlen; ++i) {
        if (i == qlen || qname[i] == '.') {
            size_t seg_len = i - start;
            if (seg_len > best_lbl_len) {
                best_lbl_len = seg_len;
                best_lbl     = qname + start;
            }
            start = i + 1u;
        }
    }

    double h_label = vlc_shannon_entropy((const uint8_t *)best_lbl, best_lbl_len);
    double h_qname = vlc_shannon_entropy((const uint8_t *)qname, qlen);

    bool label_hit = (best_lbl_len >= VLC_DNS_LABEL_MIN_LEN && h_label >= VLC_DNS_LABEL_ENTROPY);
    bool qname_hit = (qlen >= VLC_DNS_QNAME_MIN_LEN && h_qname >= VLC_DNS_QNAME_ENTROPY);
    if (!label_hit && !qname_hit) {
        return;
    }

    uint32_t src_u32 = vlc_ipv4_to_u32(pkt->src_ip);
    uint64_t dkey    = dns_dedup_key(src_u32, qname, pkt->dns_qname_len);
    if (dns_seen_contains(det, dkey)) {
        return;
    }

    double      best_h = (h_label > h_qname) ? h_label : h_qname;
    VlcSeverity sev    = VLC_SEV_MEDIUM;
    if (best_h >= 4.20 || qlen >= 100u) {
        sev = VLC_SEV_CRITICAL;
    } else if (best_h >= 3.80 || qlen >= 75u) {
        sev = VLC_SEV_HIGH;
    }

    int32_t idx = vlc_alert_emit(sink,
                                 pkt->src_ip,
                                 pkt->dst_ip,
                                 VLC_RULE_DNS_TUNNEL,
                                 sev,
                                 pkt->src_port,
                                 pkt->dst_port,
                                 pkt->ip_proto,
                                 pkt->packet_index,
                                 (uint32_t)qlen,
                                 best_h,
                                 qname);
    if (idx >= 0) {
        (void)dns_seen_insert(det, dkey, idx);
    }
}
