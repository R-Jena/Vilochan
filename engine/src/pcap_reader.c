#include "vilochan/pcap.h"

static inline uint16_t pcap_u16(const uint8_t *p, bool big_endian) {
    return big_endian ? vlc_read_u16_be(p) : vlc_read_u16_le(p);
}

static inline uint32_t pcap_u32(const uint8_t *p, bool big_endian) {
    return big_endian ? vlc_read_u32_be(p) : vlc_read_u32_le(p);
}

/* Zero-copy sequential cursor over libpcap buffer: O(1) time & O(1) space per record. */
VlcStatus vlc_pcap_open(VlcPcapReader *reader, const uint8_t *data, size_t len) {
    if (reader == NULL || data == NULL || len == 0u) {
        return VLC_ERR_NULL;
    }
    if (len < VLC_PCAP_GLOBAL_HDR_LEN) {
        return VLC_ERR_TOO_SMALL;
    }

    uint32_t magic = vlc_read_u32_le(data);
    bool big_endian = false;
    bool nanosecond = false;

    switch (magic) {
    case VLC_PCAP_MAGIC_US_HOST:
        big_endian = false;
        nanosecond = false;
        break;
    case VLC_PCAP_MAGIC_US_SWAPPED:
        big_endian = true;
        nanosecond = false;
        break;
    case VLC_PCAP_MAGIC_NS_HOST:
        big_endian = false;
        nanosecond = true;
        break;
    case VLC_PCAP_MAGIC_NS_SWAPPED:
        big_endian = true;
        nanosecond = true;
        break;
    default:
        return VLC_ERR_BAD_MAGIC;
    }

    uint16_t ver_major = pcap_u16(data + 4u, big_endian);
    uint32_t snaplen   = pcap_u32(data + 16u, big_endian);
    uint32_t network   = pcap_u32(data + 20u, big_endian);

    if (ver_major != 2u || snaplen == 0u) {
        return VLC_ERR_CORRUPT_HEADER;
    }
    if (network != VLC_DLT_EN10MB) {
        return VLC_ERR_UNSUPPORTED_LINK;
    }

    reader->data         = data;
    reader->len          = len;
    reader->offset       = VLC_PCAP_GLOBAL_HDR_LEN;
    reader->snaplen      = snaplen;
    reader->network      = network;
    reader->packet_index = 0u;
    reader->big_endian   = big_endian;
    reader->nanosecond   = nanosecond;

    return VLC_OK;
}

/* Overflow-safe bounded record advance: O(1) per packet without copying payload bytes. */
int vlc_pcap_next(VlcPcapReader *reader, VlcPcapPacket *out, VlcStatus *status_out) {
    if (status_out != NULL) {
        *status_out = VLC_OK;
    }
    if (reader == NULL || out == NULL || reader->data == NULL) {
        if (status_out != NULL) {
            *status_out = VLC_ERR_NULL;
        }
        return -1;
    }
    if (reader->offset >= reader->len) {
        return 0;
    }

    size_t avail = reader->len - reader->offset;
    if (avail < VLC_PCAP_REC_HDR_LEN) {
        reader->offset = reader->len;
        if (status_out != NULL) {
            *status_out = VLC_OK_PARTIAL;
        }
        return 0;
    }

    const uint8_t *hdr = reader->data + reader->offset;
    uint32_t ts_sec    = pcap_u32(hdr + 0u, reader->big_endian);
    uint32_t ts_subsec = pcap_u32(hdr + 4u, reader->big_endian);
    uint32_t incl_len  = pcap_u32(hdr + 8u, reader->big_endian);
    uint32_t orig_len  = pcap_u32(hdr + 12u, reader->big_endian);

    size_t body_avail = avail - VLC_PCAP_REC_HDR_LEN;
    if ((size_t)incl_len > body_avail) {
        reader->offset = reader->len;
        if (status_out != NULL) {
            *status_out = VLC_OK_PARTIAL;
        }
        return 0;
    }

    uint64_t sub_us = reader->nanosecond ? (uint64_t)(ts_subsec / 1000u) : (uint64_t)ts_subsec;
    out->ts_us      = (uint64_t)ts_sec * 1000000ULL + sub_us;
    out->orig_len   = orig_len;
    out->incl_len   = incl_len;
    out->index      = reader->packet_index;
    out->payload    = hdr + VLC_PCAP_REC_HDR_LEN;

    reader->packet_index += 1u;
    reader->offset += VLC_PCAP_REC_HDR_LEN + (size_t)incl_len;
    return 1;
}
