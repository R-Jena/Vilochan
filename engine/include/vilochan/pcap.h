#ifndef VILOCHAN_PCAP_H
#define VILOCHAN_PCAP_H

#include "vilochan/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Classic microsecond and nanosecond libpcap global magic numbers (RFC/libpcap). */
#define VLC_PCAP_MAGIC_US_HOST    0xA1B2C3D4u
#define VLC_PCAP_MAGIC_US_SWAPPED 0xD4C3B2A1u
#define VLC_PCAP_MAGIC_NS_HOST    0xA1B23C4Du
#define VLC_PCAP_MAGIC_NS_SWAPPED 0x4D3CB2A1u

#define VLC_PCAP_GLOBAL_HDR_LEN 24u
#define VLC_PCAP_REC_HDR_LEN    16u
#define VLC_DLT_EN10MB          1u

/* Bounds-checked sequential cursor over an in-memory libpcap buffer. */
typedef struct {
    const uint8_t *data;
    size_t         len;
    size_t         offset;
    uint32_t       snaplen;
    uint32_t       network;
    uint32_t       packet_index;
    bool           big_endian;
    bool           nanosecond;
} VlcPcapReader;

/* Single parsed PCAP packet slice referencing into the caller's PCAP buffer. */
typedef struct {
    uint64_t       ts_us;
    uint32_t       orig_len;
    uint32_t       incl_len;
    uint32_t       index;
    const uint8_t *payload;
} VlcPcapPacket;

/*
 * Validates the 24-byte libpcap global header (endianness, micro/nanosecond
 * resolution, DLT_EN10MB link type) and positions `reader` at record 0.
 */
VlcStatus vlc_pcap_open(VlcPcapReader *reader, const uint8_t *data, size_t len);

/*
 * Advances to the next bounded packet record.
 * Returns 1 if a packet was populated in `out`, 0 on EOF (with `status_out`
 * set to VLC_OK for clean EOF or VLC_OK_PARTIAL for truncated trailing bytes).
 */
int vlc_pcap_next(VlcPcapReader *reader, VlcPcapPacket *out, VlcStatus *status_out);

#ifdef __cplusplus
}
#endif

#endif /* VILOCHAN_PCAP_H */
