#include "vilochan/detectors.h"
#include "vilochan/engine.h"

#include <stdlib.h>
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

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} TestPcapBuf;

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void buf_init(TestPcapBuf *b, size_t cap) {
    b->data = (uint8_t *)calloc(1u, cap);
    b->len  = 24u;
    b->cap  = cap;
    /* Classic microsecond little-endian PCAP global header. */
    put_le32(b->data + 0u, 0xA1B2C3D4u);
    put_le16(b->data + 4u, 2u);
    put_le16(b->data + 6u, 4u);
    put_le32(b->data + 16u, 65535u);
    put_le32(b->data + 20u, 1u);
}

static void buf_append_pkt(TestPcapBuf   *b,
                           uint64_t       ts_us,
                           const uint8_t *frame,
                           size_t         frame_len) {
    if (b->len + 16u + frame_len > b->cap) {
        return;
    }
    uint8_t *rec = b->data + b->len;
    put_le32(rec + 0u, (uint32_t)(ts_us / 1000000ULL));
    put_le32(rec + 4u, (uint32_t)(ts_us % 1000000ULL));
    put_le32(rec + 8u, (uint32_t)frame_len);
    put_le32(rec + 12u, (uint32_t)frame_len);
    memcpy(rec + 16u, frame, frame_len);
    b->len += 16u + frame_len;
}

static void append_tcp_pkt(TestPcapBuf   *b,
                           uint64_t       ts_us,
                           const uint8_t  src_ip[4],
                           const uint8_t  dst_ip[4],
                           uint16_t       sport,
                           uint16_t       dport,
                           uint8_t        flags,
                           const uint8_t *payload,
                           size_t         plen) {
    uint8_t frame[14u + 20u + 20u + 1024u];
    memset(frame, 0, sizeof(frame));
    if (plen > 1024u) {
        plen = 1024u;
    }

    frame[12] = 0x08u;
    frame[13] = 0x00u;

    uint8_t *ip = frame + 14u;
    ip[0]       = 0x45u;
    put_be16(ip + 2u, (uint16_t)(20u + 20u + plen));
    ip[8] = 64u;
    ip[9] = 6u;
    memcpy(ip + 12u, src_ip, 4u);
    memcpy(ip + 16u, dst_ip, 4u);

    uint8_t *tcp = ip + 20u;
    put_be16(tcp + 0u, sport);
    put_be16(tcp + 2u, dport);
    tcp[12] = 0x50u;
    tcp[13] = flags;
    if (plen > 0u && payload != NULL) {
        memcpy(tcp + 20u, payload, plen);
    }

    buf_append_pkt(b, ts_us, frame, 14u + 20u + 20u + plen);
}

static void append_dns_pkt(TestPcapBuf  *b,
                           uint64_t      ts_us,
                           const uint8_t src_ip[4],
                           const uint8_t dst_ip[4],
                           const char   *qname) {
    uint8_t frame[14u + 20u + 8u + 12u + 300u];
    memset(frame, 0, sizeof(frame));

    uint8_t *dns  = frame + 14u + 20u + 8u;
    size_t   dpos = 12u;
    put_be16(dns + 0u, 0x1234u);
    put_be16(dns + 2u, 0x0100u);
    put_be16(dns + 4u, 1u);

    size_t i = 0u;
    size_t qlen = strlen(qname);
    while (i < qlen) {
        size_t dot = i;
        while (dot < qlen && qname[dot] != '.') {
            dot += 1u;
        }
        size_t seg = dot - i;
        dns[dpos++] = (uint8_t)seg;
        memcpy(dns + dpos, qname + i, seg);
        dpos += seg;
        i = dot + 1u;
    }
    dns[dpos++] = 0u;
    put_be16(dns + dpos, 16u); /* TXT */
    dpos += 2u;
    put_be16(dns + dpos, 1u);  /* IN */
    dpos += 2u;

    frame[12] = 0x08u;
    frame[13] = 0x00u;

    uint8_t *ip = frame + 14u;
    ip[0]       = 0x45u;
    put_be16(ip + 2u, (uint16_t)(20u + 8u + dpos));
    ip[8] = 64u;
    ip[9] = 17u;
    memcpy(ip + 12u, src_ip, 4u);
    memcpy(ip + 16u, dst_ip, 4u);

    uint8_t *udp = ip + 20u;
    put_be16(udp + 0u, 55123u);
    put_be16(udp + 2u, 53u);
    put_be16(udp + 4u, (uint16_t)(8u + dpos));

    buf_append_pkt(b, ts_us, frame, 14u + 20u + 8u + dpos);
}

static VlcStatus run_engine_on_buf(const TestPcapBuf *b,
                                   uint8_t          **arena_mem_out,
                                   VlcEngineResult   *res_out) {
    size_t   cap = vlc_engine_recommended_arena_bytes(0u);
    uint8_t *mem = (uint8_t *)malloc(cap);
    if (mem == NULL) {
        return VLC_ERR_OOM;
    }
    VlcArena arena;
    vlc_arena_init(&arena, mem, cap);
    *arena_mem_out = mem;
    return vlc_engine_analyze(&arena, b->data, b->len, res_out);
}

static void test_shannon_entropy_math(void) {
    const uint8_t zero_str[] = "aaaaaaaaaaaaaaaa";
    double        h0         = vlc_shannon_entropy(zero_str, sizeof(zero_str) - 1u);
    CHECK(h0 >= 0.0 && h0 < 0.001);

    const uint8_t two_bit[] = "abcdabcdabcdabcd";
    double        h2        = vlc_shannon_entropy(two_bit, sizeof(two_bit) - 1u);
    CHECK(h2 > 1.999 && h2 < 2.001);

    const uint8_t tunnel_lbl[] = "9f8e7d6c5b4a392817263544z9y8x7w6v5";
    double        ht           = vlc_shannon_entropy(tunnel_lbl, sizeof(tunnel_lbl) - 1u);
    CHECK(ht > 3.5);
}

static void test_detect_syn_scan(void) {
    const uint8_t src[4] = {10, 0, 0, 50};
    const uint8_t dst[4] = {10, 0, 0, 10};

    /* 14 SYN-only ports + 10 SYN-ACKs must NOT trigger (threshold is 15). */
    TestPcapBuf b;
    buf_init(&b, 16384u);
    for (uint16_t p = 1000u; p < 1014u; ++p) {
        append_tcp_pkt(&b, 1000000ULL + p, src, dst, 40000u, p, VLC_TCP_SYN, NULL, 0u);
    }
    for (uint16_t p = 2000u; p < 2010u; ++p) {
        append_tcp_pkt(
            &b, 1000050ULL + p, src, dst, 40000u, p, VLC_TCP_SYN | VLC_TCP_ACK, NULL, 0u);
    }

    uint8_t        *mem = NULL;
    VlcEngineResult res;
    CHECK(run_engine_on_buf(&b, &mem, &res) == VLC_OK);
    CHECK(res.header->alert_count == 0u);
    free(mem);

    /* Add 6 more distinct SYN-only ports + duplicate probes -> 20 unique ports -> 1 alert. */
    for (uint16_t p = 1014u; p < 1020u; ++p) {
        append_tcp_pkt(&b, 1000100ULL + p, src, dst, 40000u, p, VLC_TCP_SYN, NULL, 0u);
        append_tcp_pkt(&b, 1000200ULL + p, src, dst, 40001u, p, VLC_TCP_SYN, NULL, 0u);
    }

    CHECK(run_engine_on_buf(&b, &mem, &res) == VLC_OK);
    CHECK(res.header->alert_count == 1u);
    CHECK(res.alerts[0].rule_id == VLC_RULE_SYN_SCAN);
    CHECK(res.alerts[0].severity == VLC_SEV_MEDIUM);
    CHECK(res.alerts[0].metric_u32 == 20u);
    CHECK(res.nodes[0].threat_mask != 0u);
    CHECK(res.edges[0].threat_mask != 0u);

    free(mem);
    free(b.data);
}

static void test_detect_dns_tunnel(void) {
    const uint8_t src[4] = {192, 168, 1, 25};
    const uint8_t dst[4] = {1, 1, 1, 1};

    TestPcapBuf b;
    buf_init(&b, 16384u);
    append_dns_pkt(&b, 1000000ULL, src, dst, "www.example.com");
    append_dns_pkt(&b, 2000000ULL, src, dst, "9f8e7d6c5b4a392817263544z9y8x7w6v5.c2.bad.test");
    /* Duplicate retry should be deduplicated to a single alert. */
    append_dns_pkt(&b, 2500000ULL, src, dst, "9f8e7d6c5b4a392817263544z9y8x7w6v5.c2.bad.test");

    uint8_t        *mem = NULL;
    VlcEngineResult res;
    CHECK(run_engine_on_buf(&b, &mem, &res) == VLC_OK);
    CHECK(res.header->dns_count == 3u);
    CHECK(res.header->alert_count == 1u);
    CHECK(res.alerts[0].rule_id == VLC_RULE_DNS_TUNNEL);
    CHECK(res.alerts[0].metric_f64 >= 3.5);
    CHECK(strstr(res.alerts[0].evidence, "9f8e7d6c5b4a3928") != NULL);

    free(mem);
    free(b.data);
}

static void test_detect_cleartext_creds(void) {
    const uint8_t cli[4] = {10, 10, 0, 5};
    const uint8_t srv[4] = {10, 10, 0, 80};

    const char *http_req =
        "GET /admin HTTP/1.1\r\n"
        "Host: intranet.local\r\n"
        "Authorization: Basic YWRtaW46UzNjcjN0IQ==\r\n"
        "Cookie: session=abc123xyz\r\n\r\n";
    const char *ftp_user = "USER deploy\r\n";
    const char *ftp_pass = "PASS rootpass\r\n";

    TestPcapBuf b;
    buf_init(&b, 16384u);
    append_tcp_pkt(
        &b, 1000000ULL, cli, srv, 50001u, 80u, VLC_TCP_ACK | VLC_TCP_PSH,
        (const uint8_t *)http_req, strlen(http_req));
    append_tcp_pkt(
        &b, 2000000ULL, cli, srv, 50002u, 21u, VLC_TCP_ACK | VLC_TCP_PSH,
        (const uint8_t *)ftp_user, strlen(ftp_user));
    append_tcp_pkt(
        &b, 2100000ULL, cli, srv, 50002u, 21u, VLC_TCP_ACK | VLC_TCP_PSH,
        (const uint8_t *)ftp_pass, strlen(ftp_pass));

    uint8_t        *mem = NULL;
    VlcEngineResult res;
    CHECK(run_engine_on_buf(&b, &mem, &res) == VLC_OK);
    CHECK(res.header->alert_count == 4u);
    CHECK(res.alerts[0].rule_id == VLC_RULE_CLEARTEXT_CREDS);
    CHECK(res.alerts[0].severity == VLC_SEV_CRITICAL);
    CHECK(strstr(res.alerts[0].evidence, "admin:S3cr3t!") != NULL);
    CHECK(strstr(res.alerts[1].evidence, "session=abc123xyz") != NULL);
    CHECK(strstr(res.alerts[2].evidence, "FTP USER deploy") != NULL);
    CHECK(strstr(res.alerts[3].evidence, "FTP PASS rootpass") != NULL);

    free(mem);
    free(b.data);
}

static void test_detect_c2_beacon(void) {
    const uint8_t implant[4] = {172, 16, 0, 12};
    const uint8_t c2[4]      = {203, 0, 113, 99};
    const uint8_t normal[4]  = {93, 184, 216, 34};
    const uint8_t ping[4]    = {'P', 'I', 'N', 'G'};

    TestPcapBuf b;
    buf_init(&b, 32768u);

    /* Periodic 5000ms C2 beacon across 6 events (plus sub-10ms burst packet filtered out). */
    const uint64_t beacon_ts[6] = {
        1000000ULL, 6010000ULL, 11000000ULL, 15990000ULL, 21005000ULL, 26000000ULL
    };
    for (int i = 0; i < 6; ++i) {
        append_tcp_pkt(&b, beacon_ts[i], implant, c2, 49000u + (uint16_t)i, 443u,
                       VLC_TCP_SYN, NULL, 0u);
        append_tcp_pkt(&b, beacon_ts[i] + 5000ULL, implant, c2, 49000u + (uint16_t)i, 443u,
                       VLC_TCP_ACK | VLC_TCP_PSH, ping, sizeof(ping));
    }

    /* High-jitter benign flow must NOT trigger beaconing. */
    const uint64_t jitter_ts[6] = {
        1000000ULL, 1500000ULL, 5500000ULL, 6100000ULL, 15100000ULL, 15900000ULL
    };
    for (int i = 0; i < 6; ++i) {
        append_tcp_pkt(&b, jitter_ts[i], implant, normal, 51000u, 8080u,
                       VLC_TCP_ACK | VLC_TCP_PSH, ping, sizeof(ping));
    }

    uint8_t        *mem = NULL;
    VlcEngineResult res;
    CHECK(run_engine_on_buf(&b, &mem, &res) == VLC_OK);
    CHECK(res.header->alert_count == 1u);
    CHECK(res.alerts[0].rule_id == VLC_RULE_C2_BEACON);
    CHECK(res.alerts[0].dst_ip[0] == 203u && res.alerts[0].dst_port == 443u);
    CHECK(res.alerts[0].metric_u32 == 5u);
    CHECK(res.alerts[0].metric_f64 > 4900.0 && res.alerts[0].metric_f64 < 5100.0);

    free(mem);
    free(b.data);
}

void vlc_run_detector_tests(void) {
    vlc_test_run_case("shannon_entropy_math", test_shannon_entropy_math);
    vlc_test_run_case("detect_syn_scan", test_detect_syn_scan);
    vlc_test_run_case("detect_dns_tunnel", test_detect_dns_tunnel);
    vlc_test_run_case("detect_cleartext_creds", test_detect_cleartext_creds);
    vlc_test_run_case("detect_c2_beacon", test_detect_c2_beacon);
}
