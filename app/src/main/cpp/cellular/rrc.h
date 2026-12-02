#pragma once
#include <stdint.h>

static inline int cellular_le16(const uint8_t *p) {
    return p[0] | (p[1] << 8);
}

// A complete PDU must fit one RAW IPv4/UDP/GSMTAP frame; never truncate.
enum { RRC_V30_HEADER = 12 + 24, RRC_MAX_PDU = 65535 - 20 - 8 - 16 };
// DCI log header (12) followed by the validated v30 header (24).
// Only BCCH-DL-SCH, never PCCH, dedicated channels or segmented PDUs.
enum rrc_result { RRC_OK, RRC_LENGTH, RRC_VERSION, RRC_CHANNEL, RRC_SEGMENT };
static inline enum rrc_result cellular_check_rrc(const uint8_t *p, int size) {
    if (!p || size <= RRC_V30_HEADER || size > RRC_V30_HEADER + RRC_MAX_PDU || cellular_le16(p) != size ||
        cellular_le16(p + 2) != 0xb0c0) return RRC_LENGTH;
    const uint8_t *body = p + 12;
    if (body[0] != 30) return RRC_VERSION;
    if (body[14] != 3) return RRC_CHANNEL;
    if (body[23] != 0) return RRC_SEGMENT;
    return cellular_le16(body + 19) == size - RRC_V30_HEADER ? RRC_OK : RRC_LENGTH;
}
static inline int cellular_allowed_rrc(const uint8_t *p, int size) {
    return cellular_check_rrc(p, size) == RRC_OK;
}
