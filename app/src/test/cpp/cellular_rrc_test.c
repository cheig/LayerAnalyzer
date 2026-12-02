#include "../../main/cpp/cellular/rrc.h"
#include <assert.h>

int main(void) {
    uint8_t log[64] = { [0] = 64, [2] = 0xc0, [3] = 0xb0, [12] = 30,
                        [26] = 3, [31] = 28 };
    assert(cellular_allowed_rrc(log, sizeof(log)));
    assert(!cellular_allowed_rrc(0, 64));
    for (int n = 0; n < 64; ++n) assert(!cellular_allowed_rrc(log, n));
    assert(!cellular_allowed_rrc(log, 65536));
    // Only firmware v30 channel 3 is admitted, including when another ID also means broadcast.
    for (int id = 0; id <= 255; ++id) {
        log[26] = (uint8_t)id;
        assert(!!cellular_allowed_rrc(log, sizeof(log)) == (id == 3));
    }
    log[26] = 3;
    // Check both little-endian lengths at the exact IPv4 limit and one byte over.
    static uint8_t large[65535];
    for (int n = RRC_MAX_PDU; n <= RRC_MAX_PDU + 1; ++n) {
        int size = RRC_V30_HEADER + n;
        large[0] = (uint8_t)size; large[1] = (uint8_t)(size >> 8);
        large[2] = 0xc0; large[3] = 0xb0; large[12] = 30; large[26] = 3;
        large[31] = (uint8_t)n; large[32] = (uint8_t)(n >> 8);
        assert(!!cellular_allowed_rrc(large, size) == (n == RRC_MAX_PDU));
        large[32] ^= 1;
        assert(!cellular_allowed_rrc(large, size));
    }
    const uint8_t fields[] = { 0, 2, 12, 26, 31, 35 };
    const uint8_t invalid[] = { 63, 0x6e, 31, 7, 0, 1 };
    const enum rrc_result reasons[] = { RRC_LENGTH, RRC_LENGTH, RRC_VERSION, RRC_CHANNEL, RRC_LENGTH, RRC_SEGMENT };
    for (unsigned i = 0; i < sizeof(fields); ++i) {
        uint8_t old = log[fields[i]];
        log[fields[i]] = invalid[i];
        assert(cellular_check_rrc(log, sizeof(log)) == reasons[i]);
        log[fields[i]] = old;
    }
}
