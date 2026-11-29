#ifndef VILOCHAN_NET_H
#define VILOCHAN_NET_H

#include "vilochan/pcap.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VLC_ETH_HDR_LEN   14u
#define VLC_ETH_TYPE_IPV4 0x0800u
#define VLC_ETH_TYPE_ARP  0x0806u
#define VLC_ETH_TYPE_VLAN 0x8100u
#define VLC_ETH_TYPE_QINQ 0x88A8u

#define VLC_ARP_MIN_LEN   28u
#define VLC_IPV4_MIN_LEN  20u

#define VLC_IP_PROTO_ICMP 1u
#define VLC_IP_PROTO_TCP  6u
#define VLC_IP_PROTO_UDP  17u

#define VLC_TCP_MIN_LEN 20u
#define VLC_UDP_HDR_LEN 8u

#define VLC_TCP_FIN 0x01u
#define VLC_TCP_SYN 0x02u
#define VLC_TCP_RST 0x04u
#define VLC_TCP_PSH 0x08u
#define VLC_TCP_ACK 0x10u
#define VLC_TCP_URG 0x20u

#define VLC_DNS_HDR_LEN   12u
#define VLC_DNS_QNAME_MAX 256u
#define VLC_DNS_PORT      53u
#define VLC_FTP_PORT      21u
#define VLC_HTTP_PORT     80u

/* Zero-allocation decoded view of Ethernet II -> IPv4/ARP -> TCP/UDP -> DNS. */
typedef struct {
    uint64_t       ts_us;
    uint32_t       packet_index;
    uint32_t       wire_len;
    uint16_t       ethertype;
    bool           has_ipv4;
    bool           has_arp;
    bool           has_tcp;
    bool           has_udp;
    bool           has_dns;
    bool           malformed;
    uint8_t        src_ip[4];
    uint8_t        dst_ip[4];
    uint8_t        ip_proto;
    uint8_t        tcp_flags;
    uint16_t       src_port;
    uint16_t       dst_port;
    const uint8_t *l7_data;
    uint32_t       l7_len;
    bool           dns_is_response;
    uint16_t       dns_qdcount;
    uint16_t       dns_qtype;
    uint16_t       dns_qname_len;
    char           dns_qname[VLC_DNS_QNAME_MAX];
} VlcDecodedPacket;

/*
 * Decodes L2-L7 layers from a raw PCAP packet slice using strict bounds checks.
 * Returns true if L2/L3 parsed validly; sets `out->malformed` on truncated or
 * invalid inner headers without risking out-of-bounds reads.
 */
bool vlc_decode_packet(const VlcPcapPacket *pkt, VlcDecodedPacket *out);

/*
 * Safely decodes a DNS wire-format QNAME starting at `offset` inside `dns_msg`
 * with compression-pointer cycle protection (bounded jumps & output length).
 */
bool vlc_decode_dns_qname(const uint8_t *dns_msg,
                          size_t         dns_len,
                          size_t         offset,
                          char          *out_name,
                          size_t         out_cap,
                          uint16_t      *out_len,
                          size_t        *next_offset);

#ifdef __cplusplus
}
#endif

#endif /* VILOCHAN_NET_H */
