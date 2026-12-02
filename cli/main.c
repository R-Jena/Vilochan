#include "vilochan/engine.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#define VLC_CLI_MAX_INPUT (128u * 1024u * 1024u)

static const char *status_name(VlcStatus st) {
    switch (st) {
    case VLC_OK:
        return "VLC_OK";
    case VLC_OK_PARTIAL:
        return "VLC_OK_PARTIAL";
    case VLC_ERR_NULL:
        return "VLC_ERR_NULL";
    case VLC_ERR_TOO_SMALL:
        return "VLC_ERR_TOO_SMALL";
    case VLC_ERR_BAD_MAGIC:
        return "VLC_ERR_BAD_MAGIC";
    case VLC_ERR_UNSUPPORTED_LINK:
        return "VLC_ERR_UNSUPPORTED_LINK";
    case VLC_ERR_OOM:
        return "VLC_ERR_OOM";
    case VLC_ERR_CORRUPT_HEADER:
        return "VLC_ERR_CORRUPT_HEADER";
    default:
        return "VLC_ERR_UNKNOWN";
    }
}

static const char *rule_name(uint8_t rule_id) {
    switch ((VlcRuleId)rule_id) {
    case VLC_RULE_SYN_SCAN:
        return "SYN_SCAN";
    case VLC_RULE_DNS_TUNNEL:
        return "DNS_TUNNEL";
    case VLC_RULE_CLEARTEXT_CREDS:
        return "CLEARTEXT_CREDS";
    case VLC_RULE_C2_BEACON:
        return "C2_BEACON";
    default:
        return "UNKNOWN";
    }
}

static const char *sev_name(uint8_t sev) {
    switch ((VlcSeverity)sev) {
    case VLC_SEV_LOW:
        return "LOW";
    case VLC_SEV_MEDIUM:
        return "MEDIUM";
    case VLC_SEV_HIGH:
        return "HIGH";
    case VLC_SEV_CRITICAL:
        return "CRITICAL";
    default:
        return "NONE";
    }
}

static bool read_file_bytes(const char *path, uint8_t **out_buf, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "vilochan: cannot open '%s': %s\n", path, strerror(errno));
        return false;
    }

    size_t   cap = 65536u;
    size_t   len = 0u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (buf == NULL) {
        fclose(fp);
        return false;
    }

    for (;;) {
        if (len == cap) {
            if (cap >= VLC_CLI_MAX_INPUT) {
                fprintf(stderr, "vilochan: input exceeds 128 MiB limit\n");
                free(buf);
                fclose(fp);
                return false;
            }
            size_t   next_cap = (cap <= VLC_CLI_MAX_INPUT / 2u) ? (cap * 2u) : VLC_CLI_MAX_INPUT;
            uint8_t *nbuf     = (uint8_t *)realloc(buf, next_cap);
            if (nbuf == NULL) {
                free(buf);
                fclose(fp);
                return false;
            }
            buf = nbuf;
            cap = next_cap;
        }

        size_t nread = fread(buf + len, 1u, cap - len, fp);
        len += nread;
        if (nread == 0u) {
            if (ferror(fp)) {
                fprintf(stderr, "vilochan: read error on '%s'\n", path);
                free(buf);
                fclose(fp);
                return false;
            }
            break;
        }
    }

    fclose(fp);
    *out_buf = buf;
    *out_len = len;
    return true;
}

static bool write_abi_binary(const char *out_path, const uint8_t *data, size_t len) {
    if (strcmp(out_path, "-") == 0) {
#ifdef _WIN32
        (void)_setmode(1, _O_BINARY);
#endif
        size_t written = fwrite(data, 1u, len, stdout);
        fflush(stdout);
        return written == len;
    }

    FILE *fp = fopen(out_path, "wb");
    if (fp == NULL) {
        fprintf(stderr, "vilochan: cannot write ABI output '%s': %s\n", out_path, strerror(errno));
        return false;
    }
    size_t written = fwrite(data, 1u, len, fp);
    fclose(fp);
    return written == len;
}

static void print_u64_decimal(uint64_t v) {
    char   buf[24];
    size_t n = 0u;
    do {
        buf[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v > 0u && n < sizeof(buf));
    while (n > 0u) {
        putchar(buf[--n]);
    }
}

static void print_report(const VlcEngineResult *res) {
    const VlcAbiHeader *h = res->header;
    printf("Vilochan Forensics Report (ABI v%u)\n", (unsigned)h->abi_version);
    printf("Status: %s (%d) | Flags: 0x%04x\n",
           status_name((VlcStatus)h->status_code),
           (int)h->status_code,
           (unsigned)h->flags);
    printf("Bytes: %u | Packets: %u | Malformed: %u | Span(us): ",
           (unsigned)h->total_bytes,
           (unsigned)h->packet_count,
           (unsigned)h->malformed_count);
    print_u64_decimal(h->capture_span_us);
    putchar('\n');
    printf("Protocols: IPv4=%u ARP=%u TCP=%u UDP=%u DNS=%u\n",
           (unsigned)h->ipv4_count,
           (unsigned)h->arp_count,
           (unsigned)h->tcp_count,
           (unsigned)h->udp_count,
           (unsigned)h->dns_count);
    printf("Topology: Nodes=%u Edges=%u | Alerts=%u\n",
           (unsigned)h->node_count,
           (unsigned)h->edge_count,
           (unsigned)h->alert_count);

    for (uint32_t i = 0u; i < h->alert_count; ++i) {
        const VlcAbiAlert *a = &res->alerts[i];
        printf("[ALERT %u] rule=%s sev=%s src=%u.%u.%u.%u:%u dst=%u.%u.%u.%u:%u "
               "proto=%u pkt=%u m_u32=%u m_f64=%.3f evidence=\"%s\"\n",
               (unsigned)i,
               rule_name(a->rule_id),
               sev_name(a->severity),
               (unsigned)a->src_ip[0],
               (unsigned)a->src_ip[1],
               (unsigned)a->src_ip[2],
               (unsigned)a->src_ip[3],
               (unsigned)a->src_port,
               (unsigned)a->dst_ip[0],
               (unsigned)a->dst_ip[1],
               (unsigned)a->dst_ip[2],
               (unsigned)a->dst_ip[3],
               (unsigned)a->dst_port,
               (unsigned)a->proto,
               (unsigned)a->packet_index,
               (unsigned)a->metric_u32,
               a->metric_f64,
               a->evidence);
    }
}

static void print_usage(const char *prog) {
    printf("Usage: %s [--abi <out.bin|->] <capture.pcap>\n", prog);
}

int main(int argc, char **argv) {
    const char *pcap_path = NULL;
    const char *abi_path  = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--abi") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "vilochan: --abi requires an output path\n");
                return 2;
            }
            abi_path = argv[++i];
            continue;
        }
        if (argv[i][0] == '-') {
            fprintf(stderr, "vilochan: unknown option '%s'\n", argv[i]);
            return 2;
        }
        if (pcap_path != NULL) {
            fprintf(stderr, "vilochan: unexpected extra argument '%s'\n", argv[i]);
            return 2;
        }
        pcap_path = argv[i];
    }

    if (pcap_path == NULL) {
        print_usage(argv[0]);
        return 2;
    }

    uint8_t *pcap_buf = NULL;
    size_t   pcap_len = 0u;
    if (!read_file_bytes(pcap_path, &pcap_buf, &pcap_len)) {
        return 3;
    }

    size_t   arena_cap = vlc_engine_recommended_arena_bytes(0u);
    uint8_t *arena_mem = (uint8_t *)malloc(arena_cap);
    if (arena_mem == NULL) {
        free(pcap_buf);
        fprintf(stderr, "vilochan: failed to allocate engine arena\n");
        return 3;
    }

    VlcArena arena;
    vlc_arena_init(&arena, arena_mem, arena_cap);

    VlcEngineResult res;
    VlcStatus       st = vlc_engine_analyze(&arena, pcap_buf, pcap_len, &res);
    if (st < 0) {
        fprintf(stderr, "vilochan: analysis failed: %s (%d)\n", status_name(st), (int)st);
        free(arena_mem);
        free(pcap_buf);
        return 1;
    }

    int exit_code = 0;
    if (abi_path != NULL) {
        if (!write_abi_binary(abi_path, res.packed_buf, res.packed_len)) {
            exit_code = 3;
        }
    } else {
        print_report(&res);
    }

    free(arena_mem);
    free(pcap_buf);
    return exit_code;
}
