// CELL-08 lab only. One bounded window; never forward an identity-bearing message.
#include "session.h"
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <unistd.h>

const uint16_t eps_codes[4] = {0xb0e2, 0xb0e3, 0xb0ec, 0xb0ed}; // ESM DL/UL, EMM DL/UL
int eps_config(unsigned slot, int enable);
static atomic_uint received[4], first[4];

static void observe(uint8_t *p, int n) {
    if (!p || n < 12 || n > 65535 || (p[0] | p[1] << 8) != n) return;
    unsigned slot = 0;
    while (slot < 4 && eps_codes[slot] != (p[2] | p[3] << 8)) ++slot;
    if (slot == 4) return;
    atomic_fetch_add(&received[slot], 1);
    // Candidate v1 NAS log: 12-byte DCI envelope, then version + 3 release bytes.
    // Exact lengths exclude optional IEs, trailers and protected NAS containers.
    if ((n != 18 && n != 19) || p[12] != 1) return;
    const uint8_t *nas = p + 16;
    if (slot < 2) {
        // ESM information request/response, unassigned bearer, test PTI 1, no IEs.
        if (n != 19 || nas[0] != 2 || nas[1] != 1 || nas[2] != (slot ? 0xda : 0xd9)) return;
    } else {
        // DL authentication reject; UL TAU complete or GUTI reallocation complete.
        if (n != 18 || nas[0] != 7 || !(slot == 2 ? nas[1] == 0x54 :
                (nas[1] == 0x4a || nas[1] == 0x51))) return;
    }
    unsigned empty = 0, sample = ((unsigned)(n - 16) << 24) | (nas[0] << 16) |
        (nas[1] << 8) | (n == 19 ? nas[2] : 0);
    atomic_compare_exchange_strong(&first[slot], &empty, sample);
}

static void be32(uint8_t *p, uint32_t x) {
    for (int i = 3; i >= 0; --i, x >>= 8) p[i] = (uint8_t)x;
}

int eps_acceptance(int control, int output) {
    struct pollfd parent = {.fd = control, .events = POLLIN};
    uint8_t start;
    if (poll(&parent, 1, 5000) != 1 || read(control, &start, 1) != 1 || start != 'E') return 20;
    // The parent may disappear inside a vendor call; a wedged call must not leave an
    // unbounded root process. A watchdog exit is never accepted as verified cleanup.
    signal(SIGALRM, SIG_DFL);
    alarm(15);
    int opened = backend_open(observe) == 0;
    unsigned mask = 0;
    for (unsigned i = 0; opened && i < 4; ++i)
        if (eps_config(i, 1) == DCI_OK) mask |= 1u << i;
    // Timeout is normal. Early control input/EOF cancels without emitting samples.
    alarm(75);
    int elapsed = mask && poll(&parent, 1, 60000) == 0;
    alarm(15);
    int clean = 1;
    for (unsigned i = 0; i < 4; ++i)
        if ((mask & (1u << i)) && eps_config(i, 0) != DCI_OK) clean = 0;
    if (backend_close() != 0 || !clean) return 21;
    if (!elapsed) return 22;
    uint8_t report[5 + 4 * 8] = {'E', 'P', 'S', 1, (uint8_t)mask};
    for (unsigned i = 0; i < 4; ++i) if (mask & (1u << i)) {
        be32(report + 5 + 8*i, atomic_load(&received[i]));
        be32(report + 9 + 8*i, atomic_load(&first[i]));
    }
    return write(output, report, sizeof(report)) == (ssize_t)sizeof(report) ? 0 : 23;
}
