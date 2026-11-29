#include "vilochan/net.h"

#define VLC_MAX_VLAN_TAGS 2u

static inline void proto_copy4(uint8_t dst[4], const uint8_t src[4]) {
    dst[0] = src[0];
    dst[1] = src[1];
    dst[2] = src[2];
    dst[3] = src[3];
}

static void proto_reset_decoded(VlcDecodedPacket *out) {
    out->ts_us           = 0u;
    out->packet_index    = 0u;
    out->wire_len        = 0u;
    out->ethertype       = 0u;
    out->has_ipv4        = false;
    out->has_arp         = false;
    out->has_tcp         = false;
    out->has_udp         = false;
    out->has_dns         = false;
    out->malformed       = false;
    out->src_ip[0]       = 0u;
    out->src_ip[1]       = 0u;
    out->src_ip[2]       = 0u;
    out->src_ip[3]       = 0u;
    out->dst_ip[0]       = 0u;
    out->dst_ip[1]       = 0u;
    out->dst_ip[2]       = 0u;
    out->dst_ip[3]       = 0u;
    out->ip_proto        = 0u;
    out->tcp_flags       = 0u;
    out->src_port        = 0u;
    out->dst_port        = 0u;
    out->l7_data         = NULL;
    out->l7_len          = 0u;
    out->dns_is_response = false;
    out->dns_qdcount     = 0u;
    out->dns_qtype       = 0u;
    out->dns_qname_len   = 0u;
    out->dns_qname[0]    = '\0';
}

/* L4/L7 hooks populated in Sub-phases 4.2 and 4.3. */
static bool decode_l4(VlcDecodedPacket *out, const uint8_t *l4, size_t l4_len) {
    (void)out;
    (void)l4;
    (void)l4_len;
    return true;
}

static bool decode_arp(VlcDecodedPacket *out, const uint8_t *l3, size_t avail) {
    if (avail < VLC_ARP_MIN_LEN) {
        out->malformed = true;
        return false;
    }

    uint16_t htype = vlc_read_u16_be(l3 + 0u);
    uint16_t ptype = vlc_read_u16_be(l3 + 2u);
    uint8_t  hlen  = l3[4];
    uint8_t  plen  = l3[5];

    if (htype != 1u || ptype != VLC_ETH_TYPE_IPV4 || hlen != 6u || plen != 4u) {
        return false;
    }

    out->has_arp = true;
    proto_copy4(out->src_ip, l3 + 14u);
    proto_copy4(out->dst_ip, l3 + 24u);
    return true;
}

static bool decode_ipv4(const VlcPcapPacket *pkt,
                        VlcDecodedPacket    *out,
                        const uint8_t       *l3,
                        size_t               avail) {
    if (avail < VLC_IPV4_MIN_LEN) {
        out->malformed = true;
        return false;
    }

    uint8_t version   = (uint8_t)(l3[0] >> 4);
    size_t  ihl_bytes = (size_t)(l3[0] & 0x0Fu) * 4u;
    if (version != 4u || ihl_bytes < VLC_IPV4_MIN_LEN || ihl_bytes > avail) {
        out->malformed = true;
        return false;
    }

    uint16_t total_len = vlc_read_u16_be(l3 + 2u);
    if ((size_t)total_len < ihl_bytes) {
        out->malformed = true;
        return false;
    }

    /* Strip trailing L2 padding via min(total_len, avail); flag non-snaplen truncation. */
    size_t ip_avail = avail;
    if ((size_t)total_len < avail) {
        ip_avail = (size_t)total_len;
    } else if ((size_t)total_len > avail && pkt->incl_len >= pkt->orig_len) {
        out->malformed = true;
    }

    out->has_ipv4 = true;
    out->ip_proto = l3[9];
    proto_copy4(out->src_ip, l3 + 12u);
    proto_copy4(out->dst_ip, l3 + 16u);

    uint16_t frag_off = (uint16_t)(vlc_read_u16_be(l3 + 6u) & 0x1FFFu);
    if (frag_off != 0u) {
        /* Non-initial IP fragments lack L4 headers; keep L3 accounting intact. */
        return true;
    }

    const uint8_t *l4     = l3 + ihl_bytes;
    size_t         l4_len = ip_avail - ihl_bytes;
    return decode_l4(out, l4, l4_len);
}

/* Zero-copy single-pass L2/L3 protocol dissector: O(1) time & O(1) space per packet. */
bool vlc_decode_packet(const VlcPcapPacket *pkt, VlcDecodedPacket *out) {
    if (out == NULL) {
        return false;
    }
    proto_reset_decoded(out);

    if (pkt == NULL || pkt->payload == NULL) {
        out->malformed = true;
        return false;
    }

    out->ts_us        = pkt->ts_us;
    out->packet_index = pkt->index;
    out->wire_len     = pkt->orig_len;

    if (pkt->incl_len < VLC_ETH_HDR_LEN) {
        out->malformed = true;
        return false;
    }

    size_t   offset    = VLC_ETH_HDR_LEN;
    uint16_t ethertype = vlc_read_u16_be(pkt->payload + 12u);

    for (uint32_t tag = 0u; tag < VLC_MAX_VLAN_TAGS; ++tag) {
        if (ethertype != VLC_ETH_TYPE_VLAN && ethertype != VLC_ETH_TYPE_QINQ) {
            break;
        }
        if ((size_t)pkt->incl_len - offset < 4u) {
            out->malformed = true;
            return false;
        }
        ethertype = vlc_read_u16_be(pkt->payload + offset + 2u);
        offset += 4u;
    }

    out->ethertype = ethertype;
    const uint8_t *l3    = pkt->payload + offset;
    size_t         avail = (size_t)pkt->incl_len - offset;

    if (ethertype == VLC_ETH_TYPE_IPV4) {
        return decode_ipv4(pkt, out, l3, avail);
    }
    if (ethertype == VLC_ETH_TYPE_ARP) {
        return decode_arp(out, l3, avail);
    }

    return true;
}
