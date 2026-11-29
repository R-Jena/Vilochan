#ifndef VILOCHAN_DETECTORS_H
#define VILOCHAN_DETECTORS_H

#include "vilochan/net.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Tunable thresholds matching docs/THREAT_RULES.md. */
#define VLC_SCAN_PORT_THRESHOLD   15u
#define VLC_DNS_LABEL_MIN_LEN     20u
#define VLC_DNS_LABEL_ENTROPY     3.50
#define VLC_DNS_QNAME_MIN_LEN     60u
#define VLC_DNS_QNAME_ENTROPY     3.30
#define VLC_BEACON_MIN_DELTAS     4u
#define VLC_BEACON_MIN_GAP_US     100000ULL /* ignore sub-100ms packet bursts */
#define VLC_BEACON_MIN_MEAN_MS    500.0
#define VLC_BEACON_MAX_CV         0.15

/* Fixed-capacity alert sink backed by the arena-allocated ABI alert array. */
typedef struct {
    VlcAbiAlert *alerts;
    uint32_t     count;
    uint32_t     capacity;
} VlcAlertSink;

/* Emits a new alert if capacity remains; returns alert index or -1 if full. */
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
                       const char    *evidence);

void vlc_alert_set_evidence(VlcAbiAlert *alert, const char *evidence);

/* --- Detector 1: SYN Port Scan (open-addressing table + 65536-bit bitsets) --- */
#define VLC_SCAN_HASH_CAP  2048u /* power of 2 */
#define VLC_SCAN_ENTRY_CAP 512u
#define VLC_PORT_BITSET_U64 1024u /* 1024 * 64 = 65536 bits (8 KiB) */

typedef struct {
    uint32_t  src_ip;
    uint32_t  dst_ip;
    uint32_t  first_pkt_idx;
    uint32_t  probe_count;
    uint32_t  unique_ports;
    int32_t   alert_idx;
    uint64_t *port_bitset;
} VlcScanEntry;

typedef struct {
    int32_t      *buckets; /* VLC_SCAN_HASH_CAP slots (-1 = empty) */
    VlcScanEntry *entries;
    uint32_t      entry_count;
    VlcArena     *arena;
    bool          oom;
} VlcScanDetector;

bool vlc_detect_scan_init(VlcScanDetector *det, VlcArena *arena);
void vlc_detect_scan_feed(VlcScanDetector *det, const VlcDecodedPacket *pkt, VlcAlertSink *sink);

/* --- Detector 2: DNS Tunneling (byte histogram + freestanding Shannon entropy) --- */
#define VLC_DNS_DEDUP_CAP 1024u /* power of 2 open-addressing set */

typedef struct {
    uint64_t key; /* FNV-1a mix of (src_ip, qname) */
    int32_t  alert_idx;
    bool     used;
} VlcDnsSeenSlot;

typedef struct {
    VlcDnsSeenSlot *seen;
} VlcDnsDetector;

bool   vlc_detect_dns_init(VlcDnsDetector *det, VlcArena *arena);
void   vlc_detect_dns_feed(VlcDnsDetector *det, const VlcDecodedPacket *pkt, VlcAlertSink *sink);
double vlc_shannon_entropy(const uint8_t *data, size_t len);

/* --- Detector 3: Cleartext Credentials (O(L) payload scan + dedup table) --- */
#define VLC_CRED_DEDUP_CAP 512u /* power of 2 open-addressing set */

typedef struct {
    uint64_t key;
    bool     used;
} VlcCredSeenSlot;

typedef struct {
    VlcCredSeenSlot *seen;
} VlcCredDetector;

bool vlc_detect_creds_init(VlcCredDetector *det, VlcArena *arena);
void vlc_detect_creds_feed(VlcCredDetector *det, const VlcDecodedPacket *pkt, VlcAlertSink *sink);

/* --- Detector 4: C2 Beaconing (open-addressing flow table + Welford variance) --- */
#define VLC_BEACON_HASH_CAP  4096u /* power of 2 */
#define VLC_BEACON_ENTRY_CAP 2048u

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t dst_port;
    uint8_t  proto;
    uint8_t  reserved;
    uint64_t last_ts_us;
    uint32_t first_pkt_idx;
    uint32_t delta_count;
    double   mean_ms;
    double   m2_ms2;
} VlcBeaconFlow;

typedef struct {
    int32_t       *buckets; /* VLC_BEACON_HASH_CAP slots (-1 = empty) */
    VlcBeaconFlow *flows;
    uint32_t       flow_count;
} VlcBeaconDetector;

bool vlc_detect_beacon_init(VlcBeaconDetector *det, VlcArena *arena);
void vlc_detect_beacon_feed(VlcBeaconDetector *det, const VlcDecodedPacket *pkt);
void vlc_detect_beacon_finalize(VlcBeaconDetector *det, VlcAlertSink *sink);

#ifdef __cplusplus
}
#endif

#endif /* VILOCHAN_DETECTORS_H */
