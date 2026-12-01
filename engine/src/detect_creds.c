#include "vilochan/detectors.h"
#include "vilochan/engine.h"

static inline uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static bool starts_with_ci(const uint8_t *buf, size_t len, const char *prefix, size_t *out_adv) {
    size_t i = 0u;
    while (prefix[i] != '\0') {
        if (i >= len || ascii_lower(buf[i]) != ascii_lower((uint8_t)prefix[i])) {
            return false;
        }
        i += 1u;
    }
    if (out_adv != NULL) {
        *out_adv = i;
    }
    return true;
}

static size_t skip_ows(const uint8_t *buf, size_t pos, size_t len) {
    while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) {
        pos += 1u;
    }
    return pos;
}

static int b64_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c - 'A');
    }
    if (c >= 'a' && c <= 'z') {
        return 26 + (int)(c - 'a');
    }
    if (c >= '0' && c <= '9') {
        return 52 + (int)(c - '0');
    }
    if (c == '+' || c == '-') {
        return 62;
    }
    if (c == '/' || c == '_') {
        return 63;
    }
    return -1;
}

/* Freestanding Base64 decoder for HTTP Basic Auth tokens: O(min(len, cap)). */
static size_t decode_b64_snippet(const uint8_t *src, size_t len, char *dst, size_t cap) {
    if (cap == 0u) {
        return 0u;
    }
    size_t out_pos = 0u;
    uint32_t acc   = 0u;
    uint32_t bits  = 0u;

    for (size_t i = 0u; i < len && out_pos + 1u < cap; ++i) {
        uint8_t c = src[i];
        if (c == '=' || c == ' ' || c == '\t') {
            break;
        }
        int v = b64_val(c);
        if (v < 0) {
            return 0u;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6u;
        if (bits >= 8u) {
            bits -= 8u;
            uint8_t ch = (uint8_t)((acc >> bits) & 0xFFu);
            dst[out_pos++] = (ch >= 0x20u && ch <= 0x7Eu) ? (char)ch : '.';
        }
    }
    dst[out_pos] = '\0';
    return out_pos;
}

static void format_cred_evidence(char          *out,
                                 size_t         cap,
                                 const char    *tag,
                                 const uint8_t *val,
                                 size_t         val_len) {
    size_t pos = 0u;
    while (pos + 1u < cap && tag[pos] != '\0') {
        out[pos] = tag[pos];
        pos += 1u;
    }
    for (size_t i = 0u; i < val_len && pos + 1u < cap; ++i) {
        uint8_t ch = val[i];
        out[pos++] = (ch >= 0x20u && ch <= 0x7Eu) ? (char)ch : '.';
    }
    out[pos] = '\0';
}

static uint64_t cred_dedup_key(uint32_t src_ip,
                               uint32_t dst_ip,
                               uint32_t subtype,
                               const char *ev) {
    uint64_t h = 14695981039346656037ULL;
    uint32_t parts[3] = {src_ip, dst_ip, subtype};
    for (uint32_t p = 0u; p < 3u; ++p) {
        for (uint32_t b = 0u; b < 4u; ++b) {
            h ^= (uint64_t)((parts[p] >> (b * 8u)) & 0xFFu);
            h *= 1099511628211ULL;
        }
    }
    for (size_t i = 0u; i < VLC_EVIDENCE_MAX && ev[i] != '\0'; ++i) {
        h ^= (uint64_t)(uint8_t)ev[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* Open-addressing dedup table keyed by (src, dst, subtype, evidence): O(1) lookup/insert. */
bool vlc_detect_creds_init(VlcCredDetector *det, VlcArena *arena) {
    if (det == NULL || arena == NULL) {
        return false;
    }
    det->seen = (VlcCredSeenSlot *)vlc_arena_calloc(
        arena, VLC_CRED_DEDUP_CAP, sizeof(VlcCredSeenSlot), 8u);
    return det->seen != NULL;
}

static bool cred_seen_add(VlcCredDetector *det, uint64_t key) {
    uint32_t mask = VLC_CRED_DEDUP_CAP - 1u;
    uint32_t slot = (uint32_t)(key ^ (key >> 32)) & mask;

    for (uint32_t probe = 0u; probe < VLC_CRED_DEDUP_CAP; ++probe) {
        VlcCredSeenSlot *s = &det->seen[slot];
        if (!s->used) {
            s->used = true;
            s->key  = key;
            return true;
        }
        if (s->key == key) {
            return false;
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

static void emit_cred(VlcCredDetector        *det,
                      const VlcDecodedPacket *pkt,
                      VlcAlertSink           *sink,
                      VlcCredSubtype          subtype,
                      VlcSeverity             sev,
                      size_t                  line_offset,
                      const char             *evidence) {
    uint32_t src_u32 = vlc_ipv4_to_u32(pkt->src_ip);
    uint32_t dst_u32 = vlc_ipv4_to_u32(pkt->dst_ip);
    uint64_t key     = cred_dedup_key(src_u32, dst_u32, (uint32_t)subtype, evidence);

    if (!cred_seen_add(det, key)) {
        return;
    }
    (void)vlc_alert_emit(sink,
                         pkt->src_ip,
                         pkt->dst_ip,
                         VLC_RULE_CLEARTEXT_CREDS,
                         sev,
                         pkt->src_port,
                         pkt->dst_port,
                         VLC_IP_PROTO_TCP,
                         pkt->packet_index,
                         (uint32_t)subtype,
                         (double)line_offset,
                         evidence);
}

static bool contains_byte(const uint8_t *buf, size_t len, uint8_t needle) {
    for (size_t i = 0u; i < len; ++i) {
        if (buf[i] == needle) {
            return true;
        }
    }
    return false;
}

/* Single-pass O(L) line scanner for HTTP Basic Auth, Cookies, and FTP USER/PASS. */
void vlc_detect_creds_feed(VlcCredDetector *det, const VlcDecodedPacket *pkt, VlcAlertSink *sink) {
    if (det == NULL || det->seen == NULL || pkt == NULL || sink == NULL) {
        return;
    }
    if (!pkt->has_ipv4 || !pkt->has_tcp || pkt->l7_data == NULL || pkt->l7_len == 0u) {
        return;
    }

    const uint8_t *data = pkt->l7_data;
    size_t         len  = (size_t)pkt->l7_len;
    bool           is_ftp_port = (pkt->dst_port == VLC_FTP_PORT || pkt->src_port == VLC_FTP_PORT);

    size_t pos = 0u;
    while (pos < len) {
        size_t line_start = pos;
        size_t line_end   = pos;
        while (line_end < len && data[line_end] != '\n') {
            line_end += 1u;
        }
        bool has_crlf = (line_end < len && line_end > line_start && data[line_end - 1u] == '\r');
        pos           = (line_end < len) ? (line_end + 1u) : len;

        size_t trimmed_end = line_end;
        while (trimmed_end > line_start &&
               (data[trimmed_end - 1u] == '\r' || data[trimmed_end - 1u] == ' ' ||
                data[trimmed_end - 1u] == '\t')) {
            trimmed_end -= 1u;
        }
        size_t cur = skip_ows(data, line_start, trimmed_end);
        if (cur >= trimmed_end) {
            continue;
        }

        const uint8_t *line     = data + cur;
        size_t         line_len = trimmed_end - cur;
        size_t         adv      = 0u;

        if (starts_with_ci(line, line_len, "Authorization:", &adv)) {
            size_t vpos = skip_ows(line, adv, line_len);
            size_t badv = 0u;
            if (starts_with_ci(line + vpos, line_len - vpos, "Basic", &badv)) {
                size_t tpos = skip_ows(line, vpos + badv, line_len);
                if (tpos > vpos + badv && tpos < line_len) {
                    char decoded[VLC_EVIDENCE_MAX];
                    char evidence[VLC_EVIDENCE_MAX];
                    size_t dlen = decode_b64_snippet(
                        line + tpos, line_len - tpos, decoded, sizeof(decoded));
                    if (dlen > 0u) {
                        format_cred_evidence(evidence,
                                             sizeof(evidence),
                                             "HTTP Basic ",
                                             (const uint8_t *)decoded,
                                             dlen);
                    } else {
                        format_cred_evidence(
                            evidence, sizeof(evidence), "HTTP Basic ", line + tpos, line_len - tpos);
                    }
                    emit_cred(det,
                              pkt,
                              sink,
                              VLC_CRED_HTTP_BASIC,
                              VLC_SEV_CRITICAL,
                              line_start,
                              evidence);
                }
            }
            continue;
        }

        if (starts_with_ci(line, line_len, "Cookie:", &adv)) {
            size_t vpos = skip_ows(line, adv, line_len);
            if (vpos < line_len && contains_byte(line + vpos, line_len - vpos, '=')) {
                char evidence[VLC_EVIDENCE_MAX];
                format_cred_evidence(
                    evidence, sizeof(evidence), "HTTP Cookie: ", line + vpos, line_len - vpos);
                emit_cred(det,
                          pkt,
                          sink,
                          VLC_CRED_HTTP_COOKIE,
                          VLC_SEV_MEDIUM,
                          line_start,
                          evidence);
            }
            continue;
        }

        if (starts_with_ci(line, line_len, "Set-Cookie:", &adv)) {
            size_t vpos = skip_ows(line, adv, line_len);
            if (vpos < line_len && contains_byte(line + vpos, line_len - vpos, '=')) {
                char evidence[VLC_EVIDENCE_MAX];
                format_cred_evidence(
                    evidence, sizeof(evidence), "HTTP Set-Cookie: ", line + vpos, line_len - vpos);
                emit_cred(det,
                          pkt,
                          sink,
                          VLC_CRED_HTTP_COOKIE,
                          VLC_SEV_MEDIUM,
                          line_start,
                          evidence);
            }
            continue;
        }

        if (is_ftp_port || has_crlf) {
            if (starts_with_ci(line, line_len, "PASS ", &adv)) {
                size_t vpos = skip_ows(line, adv, line_len);
                if (vpos < line_len) {
                    char evidence[VLC_EVIDENCE_MAX];
                    format_cred_evidence(
                        evidence, sizeof(evidence), "FTP PASS ", line + vpos, line_len - vpos);
                    emit_cred(
                        det, pkt, sink, VLC_CRED_FTP, VLC_SEV_CRITICAL, line_start, evidence);
                }
                continue;
            }
            if (starts_with_ci(line, line_len, "USER ", &adv)) {
                size_t vpos = skip_ows(line, adv, line_len);
                if (vpos < line_len) {
                    char evidence[VLC_EVIDENCE_MAX];
                    format_cred_evidence(
                        evidence, sizeof(evidence), "FTP USER ", line + vpos, line_len - vpos);
                    emit_cred(det, pkt, sink, VLC_CRED_FTP, VLC_SEV_HIGH, line_start, evidence);
                }
                continue;
            }
        }
    }
}
