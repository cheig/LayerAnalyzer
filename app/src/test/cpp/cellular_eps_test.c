// Host-only replay of the exact acceptance callback/session. No device, no root.
#include <assert.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>
static int cancel_window;
static int test_poll(struct pollfd *p, nfds_t n, int ms) {
    (void)p; assert(n == 1);
    if (ms == 5000) return 1;
    assert(ms == 60000); return cancel_window;
}
#define poll test_poll
#include "../../androidTest/cpp/eps_acceptance.c"
#undef poll

static dci_callback deliver;
static unsigned subscriptions, removed, allowed = 15;
static int fail_close;
static void inject(unsigned i, const uint8_t *pdu, int size, int version) {
    uint8_t rec[48] = {(uint8_t)(16+size), 0, eps_codes[i] & 255, eps_codes[i] >> 8};
    rec[12] = version;
    memcpy(rec+16, pdu, size);
    deliver(rec, 16+size);
}
int backend_open(dci_callback cb) { deliver = cb; return 0; }
int backend_close(void) { return fail_close ? -1 : 0; }
int eps_config(unsigned i, int enable) {
    if (!enable) { assert(subscriptions & (1u << i)); removed |= 1u << i; return DCI_OK; }
    if (!(allowed & (1u << i))) return -1;
    subscriptions |= 1u << i;
    uint8_t pdu[16] = {2, 1, i == 0 ? 0xd9 : 0xda};
    int n = i < 2 ? 3 : 2;
    if (i >= 2) { pdu[0] = 7; pdu[1] = i == 2 ? 0x54 : 0x4a; }
    memcpy(pdu+n, "SECRET", 6);
    inject(i, pdu, n+6, 1); // appended IE
    inject(i, pdu, n, 2);   // unknown layout
    inject(i, pdu, n-1, 1); // truncated
    pdu[0] ^= 0x10; inject(i, pdu, n, 1); pdu[0] ^= 0x10;
    inject(i ^ 1, pdu, n, 1); // wrong direction
    assert(atomic_load(&first[i]) == 0);
    inject(i, pdu, n, 1);
    return DCI_OK;
}
static void run(unsigned mask, int cancelled, int cleanup_error, int expected) {
    allowed = mask; cancel_window = cancelled; fail_close = cleanup_error;
    subscriptions = removed = 0;
    for (int i = 0; i < 4; i++) { atomic_store(&first[i], 0); atomic_store(&received[i], 0); }
    int in[2], out[2]; assert(pipe(in) == 0 && pipe(out) == 0);
    assert(write(in[1], "E", 1) == 1);
    assert(eps_acceptance(in[0], out[1]) == expected);
    assert(subscriptions == mask && removed == mask);
    close(out[1]); uint8_t report[64]; ssize_t n = read(out[0], report, sizeof(report));
    if (expected != 0) assert(n == 0);
    else {
        const uint8_t samples[][4] = {{3,2,1,0xd9},{3,2,1,0xda},{2,7,0x54,0},{2,7,0x4a,0}};
        assert(n == 37 && memcmp(report, "EPS\1", 4) == 0 && report[4] == mask);
        for (int i=0; i<4; ++i) {
            uint8_t row[8] = {0};
            if (mask & (1u << i)) {
                row[3] = 5 + !!(mask & (1u << (i ^ 1)));
                memcpy(row+4, samples[i], 4);
            }
            assert(memcmp(report+5+8*i, row, 8) == 0);
        }
    }
    close(in[0]); close(in[1]); close(out[0]);
}
int main(void) {
    run(15,0,0,0); run(5,0,0,0); run(0,0,0,22); run(3,1,0,22); run(1,0,1,21);
    return 0;
}
