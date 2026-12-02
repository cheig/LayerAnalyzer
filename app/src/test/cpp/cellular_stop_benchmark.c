// Host-only deterministic backpressure fixture. Include the selected revision's real
// session so we can observe ring occupancy without changing either IPC contract.
#include "session.c"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

static int control_write;
static uint64_t stop_ns;
static unsigned peak;
static dci_callback deliver;

int backend_open(dci_callback cb) { deliver = cb; return 0; }
int backend_close(void) { return 0; }
int backend_config(int bit, int enable) {
    if (enable && bit == IMS) {
        // LTE is subscribed; the consumer is still registering IMS. Deliver a
        // reproducible burst before it can drain even one record, then request Stop.
        uint8_t p[40] = {40, 0, 0xc0, 0xb0};
        p[12] = 30; p[26] = 3; p[31] = 4;
        for (int i = 0; i < 10000; ++i) {
            deliver(p, sizeof(p));
            if (count > peak) peak = count;
        }
        stop_ns = now_ns();
        assert(write(control_write, "\0", 1) == 1);
    }
    return DCI_OK;
}

int main(void) {
    int control[2];
    assert(pipe(control) == 0);
    control_write = control[1];
    assert(write(control_write, "\3", 1) == 1);
    FILE *output = tmpfile();
    assert(output);
    assert(cellular_session(control[0], fileno(output), 1) == STOP);
    uint64_t elapsed = now_ns() - stop_ns;
    uint64_t drops = atomic_load(&counts[DROPPED]), emitted = atomic_load(&counts[EMITTED]);
    assert(peak == SLOTS && emitted == peak && drops + emitted == 10000);
    printf("peak=%u dropped=%" PRIu64 " emitted=%" PRIu64 " stop_us=%" PRIu64 "\n",
           peak, drops, emitted, elapsed / 1000);
    fclose(output); close(control[0]); close(control[1]);
}
