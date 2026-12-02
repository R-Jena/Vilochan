#include "vilochan/net.h"
#include "vilochan/pcap.h"

#include <string.h>

void vlc_test_fail_msg(const char *file, int line, const char *expr);
void vlc_test_run_case(const char *name, void (*fn)(void));

#define CHECK(expr)                                                  \
    do {                                                             \
        if (!(expr)) {                                               \
            vlc_test_fail_msg(__FILE__, __LINE__, #expr);            \
            return;                                                  \
        }                                                            \
    } while (0)

static void put_u16(uint8_t *p, uint16_t v, bool be) {
    if (be) {
        p[0] = (uint8_t)(v >> 8);
        p[1] = (uint8_t)(v & 0xFFu);
    } else {
        p[0] = (uint8_t)(v & 0xFFu);
        p[1] = (uint8_t)(v >> 8);
    }
}

static void put_u32(uint8_t *p, uint32_t v, bool be) {
    if (be) {
        p[0] = (uint8_t)((v >> 24) & 0xFFu);
        p[1] = (uint8_t)((v >> 16) & 0xFFu);
        p[2] = (uint8_t)((v >> 8) & 0xFFu);
        p[3] = (uint8_t)(v & 0xFFu);
    } else {
        p[0] = (uint8_t)(v & 0xFFu);
        p[1] = (uint8_t)((v >> 8) & 0xFFu);
        p[2] = (uint8_t)((v >> 16) & 0xFFu);
        p[3] = (uint8_t)((v >> 24) & 0xFFu);
    }
}

static void write_global_hdr(uint8_t *buf, uint32_t magic, uint16_t maj, uint32_t snap,
                             uint32_t net, bool be) {
    put_u32(buf + 0u, magic, be);
    put_u16(buf + 4u, maj, be);
    put_u16(buf + 6u, 4u, be);
    put_u32(buf + 8u, 0u, be);
    put_u32(buf + 12u, 0u, be);
    put_u32(buf + 16u, snap, be);
    put_u32(buf + 20u, net, be);
}

static void write_rec_hdr(uint8_t *buf, uint32_t sec, uint32_t sub, uint32_t incl,
                          uint32_t orig, bool be) {
    put_u32(buf + 0u, sec, be);
    put_u32(buf + 4u, sub, be);
    put_u32(buf + 8u, incl, be);
    put_u32(buf + 12u, orig, be);
}

static void test_pcap_rejects_null_and_small(void) {
    VlcPcapReader r;
    uint8_t       tiny[10] = {0};

    CHECK(vlc_pcap_open(NULL, tiny, sizeof(tiny)) == VLC_ERR_NULL);
    CHECK(vlc_pcap_open(&r, NULL, 24u) == VLC_ERR_NULL);
    CHECK(vlc_pcap_open(&r, tiny, 0u) == VLC_ERR_NULL);
    CHECK(vlc_pcap_open(&r, tiny, sizeof(tiny)) == VLC_ERR_TOO_SMALL);
}

static void test_pcap_rejects_bad_headers(void) {
    VlcPcapReader r;
    uint8_t       hdr[24];

    write_global_hdr(hdr, 0xDEADBEEFu, 2u, 65535u, 1u, false);
    CHECK(vlc_pcap_open(&r, hdr, sizeof(hdr)) == VLC_ERR_BAD_MAGIC);

    write_global_hdr(hdr, VLC_PCAP_MAGIC_US_HOST, 1u, 65535u, 1u, false);
    CHECK(vlc_pcap_open(&r, hdr, sizeof(hdr)) == VLC_ERR_CORRUPT_HEADER);

    write_global_hdr(hdr, VLC_PCAP_MAGIC_US_HOST, 2u, 0u, 1u, false);
    CHECK(vlc_pcap_open(&r, hdr, sizeof(hdr)) == VLC_ERR_CORRUPT_HEADER);

    write_global_hdr(hdr, VLC_PCAP_MAGIC_US_HOST, 2u, 65535u, 101u, false);
    CHECK(vlc_pcap_open(&r, hdr, sizeof(hdr)) == VLC_ERR_UNSUPPORTED_LINK);
}

static void test_pcap_classic_le_and_be(void) {
    bool modes[2] = {false, true};
    for (int m = 0; m < 2; ++m) {
        bool    be = modes[m];
        uint8_t buf[24u + 16u + 4u + 16u + 6u];
        memset(buf, 0, sizeof(buf));

        write_global_hdr(buf, VLC_PCAP_MAGIC_US_HOST, 2u, 65535u, VLC_DLT_EN10MB, be);
        write_rec_hdr(buf + 24u, 100u, 250u, 4u, 4u, be);
        buf[40] = 0xAAu;
        write_rec_hdr(buf + 44u, 101u, 500u, 6u, 12u, be);
        buf[60] = 0xBBu;

        VlcPcapReader r;
        CHECK(vlc_pcap_open(&r, buf, sizeof(buf)) == VLC_OK);
        CHECK(r.big_endian == be);
        CHECK(r.nanosecond == false);

        VlcPcapPacket pkt;
        VlcStatus     st = VLC_ERR_NULL;
        CHECK(vlc_pcap_next(&r, &pkt, &st) == 1);
        CHECK(st == VLC_OK);
        CHECK(pkt.ts_us == 100000250ULL);
        CHECK(pkt.incl_len == 4u && pkt.orig_len == 4u && pkt.index == 0u);
        CHECK(pkt.payload[0] == 0xAAu);

        CHECK(vlc_pcap_next(&r, &pkt, &st) == 1);
        CHECK(st == VLC_OK);
        CHECK(pkt.ts_us == 101000500ULL);
        CHECK(pkt.incl_len == 6u && pkt.orig_len == 12u && pkt.index == 1u);
        CHECK(pkt.payload[0] == 0xBBu);

        CHECK(vlc_pcap_next(&r, &pkt, &st) == 0);
        CHECK(st == VLC_OK);
    }
}

static void test_pcap_nanosecond_le_and_be(void) {
    bool modes[2] = {false, true};
    for (int m = 0; m < 2; ++m) {
        bool    be = modes[m];
        uint8_t buf[24u + 16u + 4u];
        memset(buf, 0, sizeof(buf));

        write_global_hdr(buf, VLC_PCAP_MAGIC_NS_HOST, 2u, 65535u, VLC_DLT_EN10MB, be);
        write_rec_hdr(buf + 24u, 42u, 987654321u, 4u, 4u, be);

        VlcPcapReader r;
        CHECK(vlc_pcap_open(&r, buf, sizeof(buf)) == VLC_OK);
        CHECK(r.big_endian == be);
        CHECK(r.nanosecond == true);

        VlcPcapPacket pkt;
        VlcStatus     st = VLC_ERR_NULL;
        CHECK(vlc_pcap_next(&r, &pkt, &st) == 1);
        CHECK(pkt.ts_us == 42987654ULL);
        CHECK(vlc_pcap_next(&r, &pkt, &st) == 0);
        CHECK(st == VLC_OK);
    }
}

static void test_pcap_truncated_eof(void) {
    uint8_t buf[24u + 16u + 4u + 16u + 3u];
    memset(buf, 0, sizeof(buf));
    write_global_hdr(buf, VLC_PCAP_MAGIC_US_HOST, 2u, 65535u, VLC_DLT_EN10MB, false);
    write_rec_hdr(buf + 24u, 1u, 0u, 4u, 4u, false);
    /* Second record claims incl_len=100 while only 3 bytes remain. */
    write_rec_hdr(buf + 44u, 2u, 0u, 100u, 100u, false);

    VlcPcapReader r;
    CHECK(vlc_pcap_open(&r, buf, sizeof(buf)) == VLC_OK);

    VlcPcapPacket pkt;
    VlcStatus     st = VLC_ERR_NULL;
    CHECK(vlc_pcap_next(&r, &pkt, &st) == 1);
    CHECK(st == VLC_OK);
    CHECK(vlc_pcap_next(&r, &pkt, &st) == 0);
    CHECK(st == VLC_OK_PARTIAL);

    /* Truncated 8-byte trailing record header. */
    CHECK(vlc_pcap_open(&r, buf, 24u + 16u + 4u + 8u) == VLC_OK);
    CHECK(vlc_pcap_next(&r, &pkt, &st) == 1);
    CHECK(vlc_pcap_next(&r, &pkt, &st) == 0);
    CHECK(st == VLC_OK_PARTIAL);
}

static void test_proto_vlan_arp_and_dns_loop_guard(void) {
    /* 802.1Q VLAN-tagged IPv4 + UDP + DNS query for "a.com". */
    static const uint8_t frame[] = {
        /* Eth II (14B) with TPID 0x8100 */
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0x00,
        /* 802.1Q tag (4B): VLAN 10, inner EtherType 0x0800 */
        0x00, 0x0A, 0x08, 0x00,
        /* IPv4 (20B): total_len=51, proto=17, 10.0.0.1 -> 8.8.8.8 */
        0x45, 0x00, 0x00, 51, 0, 1, 0, 0, 64, 17, 0, 0,
        10, 0, 0, 1, 8, 8, 8, 8,
        /* UDP (8B): 12345 -> 53, len=31 */
        0x30, 0x39, 0x00, 53, 0, 31, 0, 0,
        /* DNS (23B): id=1, qdcount=1, QNAME="a.com", QTYPE=1, QCLASS=1 */
        0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 'a', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1
    };

    VlcPcapPacket pkt = {
        .ts_us = 1000ULL,
        .orig_len = (uint32_t)sizeof(frame),
        .incl_len = (uint32_t)sizeof(frame),
        .index = 0u,
        .payload = frame
    };
    VlcDecodedPacket dec;
    CHECK(vlc_decode_packet(&pkt, &dec));
    CHECK(dec.has_ipv4 && dec.has_udp && dec.has_dns && !dec.malformed);
    CHECK(dec.src_ip[0] == 10u && dec.dst_ip[0] == 8u);
    CHECK(dec.dst_port == 53u);
    CHECK(strcmp(dec.dns_qname, "a.com") == 0);
    CHECK(dec.dns_qtype == 1u);

    /* Adversarial DNS compression self-loop at offset 12 -> 0xC0 0x0C. */
    uint8_t loop_dns[16] = {0};
    loop_dns[12]         = 0xC0u;
    loop_dns[13]         = 0x0Cu;
    char     qname[VLC_DNS_QNAME_MAX];
    uint16_t qlen = 0u;
    size_t   next = 0u;
    CHECK(!vlc_decode_dns_qname(loop_dns, sizeof(loop_dns), 12u, qname, sizeof(qname), &qlen, &next));
}

void vlc_run_pcap_reader_tests(void) {
    vlc_test_run_case("pcap_rejects_null_and_small", test_pcap_rejects_null_and_small);
    vlc_test_run_case("pcap_rejects_bad_headers", test_pcap_rejects_bad_headers);
    vlc_test_run_case("pcap_classic_le_and_be", test_pcap_classic_le_and_be);
    vlc_test_run_case("pcap_nanosecond_le_and_be", test_pcap_nanosecond_le_and_be);
    vlc_test_run_case("pcap_truncated_eof", test_pcap_truncated_eof);
    vlc_test_run_case("proto_vlan_arp_and_dns_loop_guard", test_proto_vlan_arp_and_dns_loop_guard);
}
